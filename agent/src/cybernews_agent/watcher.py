import asyncio
import logging
import time

import httpx

from .config import Settings
from .digest import maybe_run_digest
from .discord import notify_error
from .pipeline import public_error, run_once

log = logging.getLogger('cybernews.watcher')

BOT_RESTART_MIN_S = 5.0
BOT_RESTART_MAX_S = 300.0
BOT_STABLE_S = 300.0  # une connexion qui a tenu ce temps remet le backoff à zéro


async def watch(settings: Settings, *, max_cycles: int | None = None) -> None:
    """Poll all feeds every settings.poll_interval_s; process only new items.

    Event-like on RSS updates: RSS has no push, so the loop + dedupe means a report
    is produced exactly when a feed publishes something new.

    Si le bot Discord est configuré, il tourne dans le MÊME process (PVC RWO ⇒ 1 replica) :
    `asyncio.gather(poll_loop, bot_supervisor)` — une panne gateway ne tue jamais la veille,
    et la liveness reste portée par le heartbeat /healthz du poll loop.
    """
    if settings.metrics_enabled:
        from . import metrics as M

        M.set_poll_interval(settings.poll_interval_s)
        M.start_metrics_server(settings.metrics_port)
    if settings.discord_bot_token and not settings.bot_enabled:  # sinon la panne est silencieuse
        log.warning(
            'DISCORD_BOT_TOKEN est défini mais DISCORD_GUILD_ID est absent ou non numérique (%r) : '
            'le bot Discord ne démarrera pas',
            settings.discord_guild_id,
        )
    if settings.bot_enabled and max_cycles is None:  # max_cycles = mode test : pas de bot éternel
        await asyncio.gather(
            _poll_loop(settings, max_cycles=None),
            bot_supervisor(settings),
            return_exceptions=False,  # le superviser ne rend jamais la main, mais on isole les erreurs
        )
        return
    await _poll_loop(settings, max_cycles=max_cycles)


async def _poll_loop(settings: Settings, *, max_cycles: int | None) -> None:
    from . import metrics as M

    cycle = 0
    while max_cycles is None or cycle < max_cycles:
        cycle += 1
        M.heartbeat()  # dès le début du cycle : un 1er cycle long ne doit pas déclencher la liveness
        try:
            await run_once(settings)
        except Exception as e:
            log.exception('cycle %d failed', cycle)
            M.CYCLES.labels('exception').inc()
            if settings.discord_enabled and settings.discord_webhook_url:
                try:
                    async with httpx.AsyncClient() as client:
                        await notify_error(
                            settings.discord_webhook_url,
                            f'watch cycle {cycle}: {public_error(e)} (détail dans les logs du pod)', client=client,
                        )
                except Exception:
                    log.exception('discord alert failed')
        try:
            await maybe_run_digest(settings)
        except Exception:
            log.exception('digest du jour en échec (retenté au cycle suivant)')
            M.CYCLES.labels('exception').inc()
        M.heartbeat()
        if max_cycles is not None and cycle >= max_cycles:
            return
        await asyncio.sleep(settings.poll_interval_s)


async def bot_supervisor(settings: Settings) -> None:
    """Redémarre le bot avec backoff exponentiel. Ne touche ni au heartbeat ni au poll loop."""
    from . import metrics as M
    from .bot import run_bot

    backoff = BOT_RESTART_MIN_S
    while True:
        started = time.monotonic()
        try:
            await run_bot(settings)
            log.warning('bot arrêté sans exception')
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.exception('bot crashé: %s', e)
        M.GATEWAY_DISCONNECTS.inc()
        if time.monotonic() - started > BOT_STABLE_S:
            backoff = BOT_RESTART_MIN_S
        log.warning('redémarrage du bot dans %.0fs', backoff)
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, BOT_RESTART_MAX_S)

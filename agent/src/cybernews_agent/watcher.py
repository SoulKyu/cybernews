import asyncio
import logging

import httpx

from .config import Settings
from .discord import notify_error
from .pipeline import run_once

log = logging.getLogger('cybernews.watcher')


async def watch(settings: Settings, *, max_cycles: int | None = None) -> None:
    """Poll all feeds every settings.poll_interval_s; process only new items.

    Event-like on RSS updates: RSS has no push, so the loop + dedupe means a report
    is produced exactly when a feed publishes something new.
    """
    from . import metrics as M

    if settings.metrics_enabled:
        M.set_poll_interval(settings.poll_interval_s)
        M.start_metrics_server(settings.metrics_port)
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
                            settings.discord_webhook_url, f'watch cycle {cycle}: {type(e).__name__}: {e}', client=client
                        )
                except Exception:
                    log.exception('discord alert failed')
        M.heartbeat()
        if max_cycles is not None and cycle >= max_cycles:
            return
        await asyncio.sleep(settings.poll_interval_s)

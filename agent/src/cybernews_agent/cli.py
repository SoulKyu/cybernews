import asyncio
import logging

import httpx
import typer

from .config import load_feeds, load_settings
from .discord import notify_canary
from .pipeline import run_once
from .watcher import watch as watch_loop  # sinon la commande Typer `watch` ci-dessous masque cette fonction

app = typer.Typer(help='Cybernews CTI watcher (pydantic-ai + Mistral Responses API)')


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    # httpx INFO logs full request URLs — the Discord webhook URL contains the secret token
    logging.getLogger('httpx').setLevel(logging.WARNING)


@app.command()
def run(feed: str | None = typer.Option(None, help='Only this feed (default: all)')) -> None:
    """One-shot pass over the feeds; writes reports and notifies Discord."""
    _configure_logging()
    settings = load_settings()
    feeds = load_feeds(settings.feeds_config)
    if feed:
        names = {f.name for f in feeds}
        if feed not in names:
            raise typer.BadParameter(f'unknown feed {feed!r}; known: {sorted(names)}')
        feeds = [f for f in feeds if f.name == feed]
    reports = asyncio.run(run_once(settings, feeds=feeds))
    for report, path in reports:
        typer.echo(f'report: {report.feed_name} -> {path}')
    typer.echo(f'{len(reports)} report(s)')


@app.command()
def watch(
    max_cycles: int | None = typer.Option(None, help='Stop after N cycles (testing); default: loop forever'),
) -> None:
    """Watch loop: poll feeds every POLL_INTERVAL_S and process new items (K8s watcher mode)."""
    _configure_logging()
    settings = load_settings()
    asyncio.run(watch_loop(settings, max_cycles=max_cycles))


@app.command()
def canary() -> None:
    """Envoie un message de test (canary) sur le webhook Discord pour valider la config."""
    _configure_logging()
    settings = load_settings()
    if not settings.discord_enabled or not settings.discord_webhook_url:
        typer.echo('DISCORD_WEBHOOK_URL non configuré (env ou .env)', err=True)
        raise typer.Exit(code=2)

    async def _send() -> bool:
        async with httpx.AsyncClient() as client:
            return await notify_canary(settings.discord_webhook_url, client=client)

    ok = asyncio.run(_send())
    if not ok:
        typer.echo('❌ canary NON délivré (webhook invalide ou injoignable) — vérifiez DISCORD_WEBHOOK_URL', err=True)
        raise typer.Exit(code=1)
    typer.echo('canary envoyé sur le webhook Discord ✅')


def main() -> None:
    app()


if __name__ == '__main__':
    main()

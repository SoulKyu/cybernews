import asyncio
import logging

import typer

import httpx

from .config import load_feeds, load_settings
from .discord import notify_canary
from .pipeline import run_once
from .watcher import watch as watch_loop  # sinon la commande Typer `watch` ci-dessous masque cette fonction

app = typer.Typer(help='Cybernews CTI watcher (pydantic-ai + Mistral Responses API)')


@app.command()
def run(feed: str | None = typer.Option(None, help='Only this feed (default: all)')) -> None:
    """One-shot pass over the feeds; writes reports and notifies Discord."""
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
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
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    settings = load_settings()
    asyncio.run(watch_loop(settings, max_cycles=max_cycles))


@app.command()
def canary() -> None:
    """Envoie un message de test (canary) sur le webhook Discord pour valider la config."""
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    settings = load_settings()
    if not settings.discord_enabled:
        raise typer.BadParameter('DISCORD_WEBHOOK_URL non configuré (env ou .env)')
    with httpx.AsyncClient() as client:
        asyncio.run(notify_canary(settings.discord_webhook_url, client=client))  # type: ignore[arg-type]
    typer.echo('canary envoyé sur le webhook Discord ✅')


def main() -> None:
    app()


if __name__ == '__main__':
    main()

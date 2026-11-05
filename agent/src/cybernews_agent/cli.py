import asyncio
import logging

import typer

from .config import load_feeds, load_settings
from .pipeline import run_once
from .watcher import watch

app = typer.Typer(help='Cybernews CTI watcher (pydantic-ai + Mistral Responses API)')


@app.command()
def run(feed: str | None = typer.Option(None, help='Only this feed (default: all)')) -> None:
    """One-shot pass over the feeds; writes reports and notifies Discord."""
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    settings = load_settings()
    if feed:
        names = {f.name for f in load_feeds(settings.feeds_config)}
        if feed not in names:
            raise typer.BadParameter(f'unknown feed {feed!r}; known: {sorted(names)}')
        import pathlib

        tmp = pathlib.Path(settings.feeds_config).parent / f'.feeds-{feed}.yaml'
        import yaml

        data = yaml.safe_load(pathlib.Path(settings.feeds_config).read_text())
        data['feeds'] = [f for f in data['feeds'] if f['name'] == feed]
        tmp.write_text(yaml.safe_dump(data))
        settings.feeds_config = tmp
    reports = asyncio.run(run_once(settings))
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
    asyncio.run(watch(settings, max_cycles=max_cycles))


def main() -> None:
    app()


if __name__ == '__main__':
    main()

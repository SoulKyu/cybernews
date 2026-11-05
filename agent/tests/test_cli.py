from pathlib import Path

import httpx
import respx
from pydantic_ai.models.test import TestModel

from cybernews_agent.config import Settings
from cybernews_agent.watcher import watch
from test_pipeline import FIXTURE, fake_models, make_settings, write_feeds

GOOD_URL = 'https://example.com/rss'


@respx.mock
async def test_watch_one_cycle(tmp_path: Path):
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    settings.poll_interval_s = 0
    # monkeypatch run_once models by calling watch with a settings whose models we inject via pipeline
    import cybernews_agent.watcher as w

    orig = w.run_once

    async def fake_run_once(s, **kw):
        return await orig(s, models=fake_models(), **kw)

    w.run_once = fake_run_once
    try:
        await watch(settings, max_cycles=1)  # returns after one cycle
    finally:
        w.run_once = orig
    assert (settings.reports_dir / 't').exists()


def test_cli_help():
    from typer.testing import CliRunner

    from cybernews_agent.cli import app

    result = CliRunner().invoke(app, ['--help'])
    assert result.exit_code == 0
    assert 'run' in result.output and 'watch' in result.output


def test_watch_command_calls_the_loop(monkeypatch):
    """Régression: la commande `watch` ne doit pas masquer la boucle importée (TypeError en prod)."""
    from typer.testing import CliRunner

    import cybernews_agent.cli as cli

    calls = {}

    async def fake_loop(settings, *, max_cycles=None):
        calls['max_cycles'] = max_cycles

    monkeypatch.setattr(cli, 'watch_loop', fake_loop)
    result = CliRunner().invoke(cli.app, ['watch', '--max-cycles', '1'])
    assert result.exit_code == 0, result.output
    assert calls == {'max_cycles': 1}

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


# ---------- CLI whitelist add|list|remove|test (local, sans bot) ----------

def test_cli_whitelist_subcommands(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from cybernews_agent.cli import app

    monkeypatch.setenv('DATA_DIR', str(tmp_path))
    runner = CliRunner()
    # add
    r = runner.invoke(app, ['whitelist', 'add', 'Kubernetes', '--alias', 'k8s', '--by', 'ops'])
    assert r.exit_code == 0, r.output
    # add ambigu → warning mais ajouté
    r = runner.invoke(app, ['whitelist', 'add', 'Java'])
    assert r.exit_code == 0 and 'ambigu' in r.output
    # add trop court → refusé
    r = runner.invoke(app, ['whitelist', 'add', 'go'])
    assert r.exit_code != 0
    # doublon
    r = runner.invoke(app, ['whitelist', 'add', 'kubernetes'])
    assert r.exit_code != 0 or 'déjà' in r.output
    # list
    r = runner.invoke(app, ['whitelist', 'list'])
    assert r.exit_code == 0, r.output
    assert 'Kubernetes' in r.output and 'k8s' in r.output and 'Java' in r.output
    assert '  go ' not in r.output
    # test
    r = runner.invoke(app, ['whitelist', 'test', 'Critical RCE in k8s cluster'])
    assert r.exit_code == 0 and 'Kubernetes' in r.output
    r = runner.invoke(app, ['whitelist', 'test', 'nothing relevant here'])
    assert r.exit_code == 0 and 'aucun' in r.output.lower()
    # remove
    r = runner.invoke(app, ['whitelist', 'remove', 'kubernetes'])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ['whitelist', 'list'])
    assert 'Kubernetes' not in r.output and 'Java' in r.output
    r = runner.invoke(app, ['whitelist', 'remove', 'kubernetes'])
    assert r.exit_code != 0  # déjà supprimé

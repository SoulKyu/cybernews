import time

from typer.testing import CliRunner

from library_agent import cli
from library_agent.config import Settings
from library_agent.store import Store


def test_cli_help_lists_commands():
    result = CliRunner().invoke(cli.app, ['--help'])
    assert result.exit_code == 0 and 'serve' in result.output and 'revoke' in result.output


def test_revoke_closes_the_users_sessions(tmp_path, monkeypatch):
    settings = Settings(mistral_api_key='k', data_dir=tmp_path / 'data')
    monkeypatch.setattr(cli, 'load_settings', lambda: settings)
    store = Store(settings.db_path)
    store.create_session('h1', 'u-1', 'Marie', time.time() + 3600)
    store.create_session('h2', 'u-2', 'Paul', time.time() + 3600)
    store.close()

    result = CliRunner().invoke(cli.app, ['revoke', '--user', 'Marie'])
    assert result.exit_code == 0 and '1 session(s) fermée(s) pour Marie' in result.output

    store = Store(settings.db_path)
    assert store.get_session('h1') is None and store.get_session('h2') is not None  # seul l'utilisateur visé est touché
    store.close()

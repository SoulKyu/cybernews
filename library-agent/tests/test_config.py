import pytest

from library_agent.config import Settings


def test_defaults():
    s = Settings(mistral_api_key='k', sonarr_api_key='s', radarr_api_key='r',
                 prowlarr_api_key='p', jellyseerr_api_key='j')
    assert s.arr_ready
    assert s.sonarr_url == 'http://sonarr.sonarr.svc.cluster.local:8989'
    assert s.radarr_url.endswith(':7878')
    assert s.prowlarr_url.endswith(':9696')
    assert s.jellyseerr_url.endswith(':5055')
    assert s.jellyfin_url == 'http://jellyfin.jellyfin.svc.cluster.local:8096'
    assert s.public_origin == 'http://localhost:8080'
    assert s.allowed_users == []
    assert s.session_ttl_days == 30
    assert s.base_path == ''
    assert s.db_path.name == 'state.db'


def test_arr_not_ready_without_keys():
    assert not Settings().arr_ready


def test_allowed_users_csv_is_lowercased(monkeypatch):
    monkeypatch.setenv('ALLOWED_USERS', ' Marie , PAUL ,,')
    assert Settings().allowed_users == ['marie', 'paul']
    assert Settings(allowed_users=['Éloïse ']).allowed_users == ['éloïse']


def test_public_origin_trailing_slash_removed(monkeypatch):
    monkeypatch.setenv('PUBLIC_ORIGIN', 'https://library-agent.public.soulkyu.net/')
    assert Settings().public_origin == 'https://library-agent.public.soulkyu.net'


def test_env_override(monkeypatch):
    monkeypatch.setenv('AGENT_MODEL', 'cyber/mistral-large-4')
    monkeypatch.setenv('HTTP_PORT', '9090')
    s = Settings(mistral_api_key='k')
    assert s.agent_model == 'cyber/mistral-large-4'
    assert s.http_port == 9090


def test_base_path_is_normalised(monkeypatch):
    monkeypatch.setenv('BASE_PATH', '/assistant/')
    assert Settings().base_path == '/assistant'
    assert Settings(base_path='/').base_path == ''


@pytest.mark.parametrize('value', ['assistant', '/a b', '/a"b', '/a\r\nX: 1', '/a/../b', '//evil.test', '/a?x'])
def test_base_path_rejects_anything_but_plain_segments(value):
    # la valeur finit dans Set-Cookie (Path=) et Location : aucun caractère libre
    with pytest.raises(ValueError):
        Settings(base_path=value)

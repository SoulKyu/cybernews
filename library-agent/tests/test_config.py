import pytest

from library_agent.config import Settings


def test_defaults():
    s = Settings(mistral_api_key='k', messenger_page_access_token='t', messenger_app_secret='a',
                 messenger_verify_token='v', sonarr_api_key='s', radarr_api_key='r',
                 prowlarr_api_key='p', jellyseerr_api_key='j')
    assert s.messenger_enabled
    assert s.arr_ready
    assert s.sonarr_url == 'http://sonarr.sonarr.svc.cluster.local:8989'
    assert s.radarr_url.endswith(':7878')
    assert s.prowlarr_url.endswith(':9696')
    assert s.jellyseerr_url.endswith(':5055')
    assert s.webhook_path == '/webhook'
    assert s.db_path.name == 'state.db'


def test_messenger_disabled_without_secrets():
    s = Settings()
    assert not s.messenger_enabled
    assert not s.arr_ready


def test_allowed_senders_csv(monkeypatch):
    monkeypatch.setenv('MESSENGER_ALLOWED_SENDER_IDS', ' 123 , 456 ,,')
    s = Settings(messenger_page_access_token='t', messenger_app_secret='a', messenger_verify_token='v')
    assert s.messenger_allowed_sender_ids == ['123', '456']


def test_env_override(monkeypatch):
    monkeypatch.setenv('AGENT_MODEL', 'cyber/mistral-large-4')
    monkeypatch.setenv('HTTP_PORT', '9090')
    s = Settings(mistral_api_key='k')
    assert s.agent_model == 'cyber/mistral-large-4'
    assert s.http_port == 9090


@pytest.mark.parametrize('kw', [{}, {'messenger_app_secret': 'a'}, {'messenger_verify_token': 'v'}])
def test_partial_messenger_secrets_disable(kw):
    base = dict(messenger_page_access_token='t')
    assert not Settings(**{**base, **kw}).messenger_enabled


def test_web_chat_defaults():
    s = Settings()
    assert s.jellyfin_url == 'http://jellyfin.jellyfin.svc.cluster.local:8096'
    assert s.public_origin == 'http://localhost:8080'
    assert s.allowed_users == []
    assert s.session_ttl_days == 30
    assert (s.login_max_failures, s.login_window_s) == (5, 900.0)


def test_allowed_users_csv_is_lowercased(monkeypatch):
    monkeypatch.setenv('ALLOWED_USERS', ' Marie , PAUL ,,')
    assert Settings().allowed_users == ['marie', 'paul']
    assert Settings(allowed_users=['Éloïse ']).allowed_users == ['éloïse']


def test_public_origin_trailing_slash_removed(monkeypatch):
    monkeypatch.setenv('PUBLIC_ORIGIN', 'https://library-agent.public.soulkyu.net/')
    assert Settings().public_origin == 'https://library-agent.public.soulkyu.net'

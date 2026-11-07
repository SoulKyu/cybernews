from pathlib import Path

import pytest

from cybernews_agent.config import FeedConfig, Settings, load_feeds


def test_settings_defaults():
    s = Settings(mistral_api_key='k')
    assert s.analyst_model == 'mistral-large-latest'
    assert s.reviewer_models == ['zai-glm-5-3', 'deepseek-v4-1-flash-1017']
    assert s.poll_interval_s == 600
    assert s.db_path.name == 'state.db'
    assert not s.discord_enabled


def test_reviewer_models_from_env(monkeypatch):
    monkeypatch.setenv('REVIEWER_MODELS', 'a, b')
    s = Settings(mistral_api_key='k')
    assert s.reviewer_models == ['a', 'b']


def test_load_feeds(tmp_path: Path):
    p = tmp_path / 'feeds.yaml'
    p.write_text('feeds:\n  - name: x\n    url: https://example.com/rss\n')
    feeds = load_feeds(p)
    assert feeds == [FeedConfig(name='x', url='https://example.com/rss', category='news')]


def test_load_feeds_invalid(tmp_path: Path):
    p = tmp_path / 'feeds.yaml'
    p.write_text('feeds:\n  - name: x\n')  # missing url
    with pytest.raises(Exception):
        load_feeds(p)


# ---------- PR-A: whitelist settings ----------

def test_whitelist_defaults():
    s = Settings(mistral_api_key='k')
    assert s.whitelist_enabled is True
    assert s.whitelist_mode == 'boost'
    assert s.whitelist_score_bonus == 80.0
    assert s.whitelist_max_entries == 200
    assert s.whitelist_strict_exempt_kev is True
    assert s.whitelist_seed == []


def test_whitelist_mode_validator():
    assert Settings(mistral_api_key='k', whitelist_mode='strict').whitelist_mode == 'strict'
    with pytest.raises(Exception):
        Settings(mistral_api_key='k', whitelist_mode='paranoid')


def test_whitelist_seed_from_env_csv(monkeypatch):
    monkeypatch.setenv('WHITELIST_SEED', 'kubernetes, forti ,k8s')
    s = Settings(mistral_api_key='k')
    assert s.whitelist_seed == ['kubernetes', 'forti', 'k8s']


def test_delivery_defaults_and_validation():
    import pytest
    from pydantic import ValidationError

    from cybernews_agent.config import Settings

    s = Settings(mistral_api_key='k')
    assert (s.delivery_mode, s.digest_hour, s.digest_tz) == ('legacy', 8, 'Europe/Paris')
    assert (s.alert_criterion, s.escalation_epss_delta, s.digest_max_items) == ('exploited', 0.2, 30)
    for bad in [{'delivery_mode': 'x'}, {'digest_hour': 24}, {'digest_tz': 'Nope/Zone'}, {'alert_criterion': 'cvss'}]:
        with pytest.raises(ValidationError):
            Settings(mistral_api_key='k', **bad)


def test_architecture_defaults():
    from cybernews_agent.config import Settings

    s = Settings(mistral_api_key='k')
    assert (s.architecture_enabled, s.architecture_config, s.architecture_max_components) == (False, None, 300)

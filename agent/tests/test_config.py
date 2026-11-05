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

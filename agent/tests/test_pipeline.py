import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import respx
from pydantic_ai.models.test import TestModel

from cybernews_agent.config import Settings
from cybernews_agent.pipeline import run_once
from cybernews_agent.store import Store

FIXTURE = (Path(__file__).parent / 'fixtures' / 'feed.xml').read_bytes()
GOOD_URL = 'https://example.com/rss'
DOWN_URL = 'https://example.com/down'


def report_args() -> dict:
    return {
        'feed_name': 'x',
        'generated_at': datetime(2026, 11, 5, 12, tzinfo=UTC).isoformat(),
        'period': '2026-11-05',
        'items': [{'title': 'a', 'link': 'https://example.com/a', 'published': '', 'summary': ''}],
        'vulnerabilities': [],
        'attacker_perspective': {'attack_chain': [], 'mitre_attack_ttps': [], 'prerequisites': [], 'iocs': []},
        'mitigations': [],
        'detection': [],
        'sources': [],
    }


def verdict_args(approved: bool = True) -> dict:
    return {
        'reviewer_model': 'm',
        'approved': approved,
        'issues': [],
        'suggestions': [],
        'reviewed_at': datetime(2026, 11, 5, 13, tzinfo=UTC).isoformat(),
    }


def write_feeds(tmp_path: Path, urls: dict[str, str]) -> Path:
    p = tmp_path / 'feeds.yaml'
    lines = ['feeds:']
    for name, url in urls.items():
        lines += [f'  - name: {name}', f'    url: {url}']
    p.write_text('\n'.join(lines) + '\n')
    return p


def make_settings(tmp_path: Path, feeds_path: Path) -> Settings:
    return Settings(
        mistral_api_key='k',
        feeds_config=feeds_path,
        data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports',
        enrichment_enabled=False,  # pas d'appel KEV/EPSS en test
    )


def fake_models() -> dict:
    return {
        'analyst': TestModel(custom_output_args=report_args()),
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True)),
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(True)),
    }


@respx.mock
async def test_run_once_writes_md_and_json(tmp_path):
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1
    report, md_path = reports[0]
    assert md_path.exists() and md_path.suffix == '.md'
    data = json.loads(md_path.with_suffix('.json').read_text())
    assert data['feed_name'] == 't'
    assert [r['reviewer_model'] for r in data['reviews']] == ['zai-glm-5-3', 'deepseek-v4-1-flash-1017']
    # items marked as seen -> second run is silent
    reports2 = await run_once(settings, models=fake_models())
    assert reports2 == []


@respx.mock
async def test_run_once_feed_failure_isolated(tmp_path):
    respx.get(DOWN_URL).mock(side_effect=httpx.ConnectError('down'))
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'bad': DOWN_URL, 'good': GOOD_URL}))
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1
    assert reports[0][0].feed_name == 'good'
    # failure recorded in runs table
    store = Store(settings.db_path)
    row = store._db.execute('SELECT ok, error FROM runs ORDER BY id DESC LIMIT 1').fetchone()
    store.close()
    assert row[0] == 0 and 'bad' in row[1]


@respx.mock
async def test_run_once_discord_alert_on_failure(tmp_path):
    webhook = respx.post('https://discord.com/api/webhooks/1/abc').mock(return_value=httpx.Response(204))
    respx.get(DOWN_URL).mock(side_effect=httpx.ConnectError('down'))
    settings = Settings(
        mistral_api_key='k',
        feeds_config=write_feeds(tmp_path, {'bad': DOWN_URL}),
        data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports',
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
        enrichment_enabled=False,  # seul le flux est en panne
    )
    assert await run_once(settings, models=fake_models()) == []
    assert not webhook.called                       # un échec isolé se rattrape au cycle suivant : pas de message
    assert await run_once(settings, models=fake_models()) == []
    assert webhook.call_count == 1 and b'ERREUR' in webhook.calls.last.request.content and b'x2' in webhook.calls.last.request.content
    assert await run_once(settings, models=fake_models()) == []
    assert webhook.call_count == 1                  # une annonce par panne, pas une par cycle


@respx.mock
async def test_run_once_feeds_filter(tmp_path):
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL, 'other': GOOD_URL})
    settings = make_settings(tmp_path, feeds_path)
    from cybernews_agent.config import load_feeds

    only_t = [f for f in load_feeds(feeds_path) if f.name == 't']
    reports = await run_once(settings, models=fake_models(), feeds=only_t)
    assert [r.feed_name for r, _ in reports] == ['t']

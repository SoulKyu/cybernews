"""FR-E (delta), FR-D (metrics), FR-H (golden + failure-injection)."""

import json
import threading
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx
from pydantic_ai.models.test import TestModel

from cybernews_agent.config import Settings
from cybernews_agent.delivery.discord import build_report_embed, _delta_tag
from cybernews_agent.reporting import compute_changes
from cybernews_agent.pipeline import run_once
from cybernews_agent.report_schema import Change, FeedReport, Vulnerability
from cybernews_agent.export.report import render_markdown
from cybernews_agent.store import Store
from conftest import FIXTURE, fake_models, make_settings, write_feeds

GOOD_URL = 'https://example.com/rss'


def make_report(changes=None) -> FeedReport:
    return FeedReport(
        feed_name='t',
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[{'title': 'x', 'link': 'https://x', 'published': '', 'summary': ''}],
        vulnerabilities=[Vulnerability(identifier='CVE-2026-1', severity='critical', exploited_in_wild=True)],
        changes=changes or [],
    )


# ---------- FR-E: delta ----------

def test_compute_changes_new_escalated_no_false_resolved():
    report = make_report()
    previous = [
        {'key': 'cve:CVE-2026-1', 'cve': 'CVE-2026-1', 'title': 'old', 'link': 'cve:CVE-2026-1', 'severity': 'high', 'exploited_in_wild': False},
        {'key': 'cve:CVE-2026-2', 'cve': 'CVE-2026-2', 'title': 'gone', 'link': 'cve:CVE-2026-2', 'severity': 'low', 'exploited_in_wild': False},
    ]
    changes = compute_changes(report, previous)
    kinds = {c.kind for c in changes}
    assert 'escalated' in kinds            # CVE-2026-1 passée in-the-wild
    assert 'resolved' not in kinds         # absence du flux ≠ résolu (le RSS fait tourner son contenu)


def test_compute_changes_all_new_when_no_previous():
    changes = compute_changes(make_report(), [])
    assert all(c.kind == 'new' for c in changes)


def test_delta_tag():
    assert _delta_tag(make_report([Change(kind='escalated', title='x')])) == '⬆️ ESCALADE'
    assert _delta_tag(make_report([Change(kind='updated', title='x')])) == '🔄 MISE À JOUR'
    assert _delta_tag(make_report([Change(kind='new', title='x')])) == '🆕 NOUVEAU'
    assert _delta_tag(make_report()) == ''


def test_embed_has_changes_field():
    e = build_report_embed(make_report([Change(kind='escalated', title='CVE-2026-1', cve='CVE-2026-1', detail='KEV')]))
    assert '⬆️ ESCALADE' in e['title']
    names = [f['name'] for f in e['fields']]
    assert any('Δ vs' in n for n in names)


@respx.mock
async def test_run_once_computes_delta_and_writes_stix(tmp_path):
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    settings.stix_export = True
    store = Store(settings.db_path)
    # rapport précédent avec la même CVE non exploitée
    prev_id = store.save_report('t', '2026-11-04', tmp_path / 'p.md', tmp_path / 'p.json', reviews=[])
    store.save_report_items(prev_id, [
        {'kind': 'vuln', 'key': 'cve:CVE-2026-9999', 'title': 'CVE-2026-9999 announced',
         'severity': 'medium', 'exploited_in_wild': False, 'score': 0}
    ])
    store.close()
    # modèles factices avec une vulnérabilité CVE-2026-9999 (match avec le rapport précédent)
    from conftest import report_args, verdict_args

    args = report_args()
    args['vulnerabilities'] = [
        {'identifier': 'CVE-2026-9999', 'severity': 'critical', 'cvss': 9.8, 'affected': ['p'],
         'exploited_in_wild': True, 'description': 'RCE'}
    ]
    models = {
        'analyst': TestModel(custom_output_args=args),
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True)),
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(True)),
    }
    reports = await run_once(settings, models=models)
    assert len(reports) == 1
    report, md_path = reports[0]
    assert any(c.kind in ('escalated', 'new') for c in report.changes)
    stix_path = md_path.with_suffix('.stix.json')
    assert stix_path.exists()
    bundle = json.loads(stix_path.read_text())
    assert bundle['type'] == 'bundle'


# ---------- FR-D: metrics ----------

def test_metrics_server_healthz_and_metrics():
    from cybernews_agent import metrics as M

    M.set_poll_interval(600)  # seuil dead-man explicite (d'autres tests peuvent l'avoir remis à 0)
    M.start_metrics_server(0)  # port 0 = port libre choisi par l'OS
    port = M._servers[0].server_address[1]  # port 0 -> port réellement bindé
    base = f'http://127.0.0.1:{port}'
    for _ in range(100):  # attend que le serveur accepte vraiment (pas de sleep fixe)
        try:
            urllib.request.urlopen(f'{base}/livez', timeout=1)
            break
        except Exception:
            time.sleep(0.02)
    else:
        raise AssertionError('metrics server jamais prêt')
    with urllib.request.urlopen(f'{base}/livez', timeout=3) as r:
        assert r.status == 200
    M.heartbeat()
    with urllib.request.urlopen(f'{base}/healthz', timeout=3) as r:
        assert r.status == 200  # heartbeat frais → 200
    M.CYCLES.labels('ok').inc()
    with urllib.request.urlopen(f'{base}/metrics', timeout=3) as r:
        body = r.read().decode()
    assert 'cybernews_cycles_total' in body
    # heartbeat périmé → 503 (dead-man switch)
    M.set_poll_interval(0.01)
    time.sleep(0.05)
    try:
        urllib.request.urlopen(f'{base}/healthz', timeout=3)
        raise AssertionError('healthz aurait dû renvoyer 503')
    except urllib.error.HTTPError as e:
        assert e.code == 503
    finally:
        M.set_poll_interval(600)


# ---------- FR-H: golden files ----------

GOLDEN = Path(__file__).parent / 'golden'


def test_golden_markdown_and_embed():
    import os

    GOLDEN.mkdir(exist_ok=True)
    report = make_report([Change(kind='new', title='CVE-2026-1', cve='CVE-2026-1')])
    md = render_markdown(report)
    embed = json.dumps(build_report_embed(report), ensure_ascii=False, sort_keys=True)
    md_golden = GOLDEN / 'report.md'
    embed_golden = GOLDEN / 'report.embed.json'
    from cybernews_agent.delivery.discord import build_text_messages

    text = '\n\n'.join(build_text_messages(report))
    text_golden = GOLDEN / 'report.discord.txt'
    if os.environ.get('REGEN_GOLDEN') == '1':
        md_golden.write_text(md)
        embed_golden.write_text(embed)
        text_golden.write_text(text)
    assert md_golden.exists() and embed_golden.exists() and text_golden.exists(), 'goldens manquants — REGEN_GOLDEN=1'
    assert md == md_golden.read_text(), 'render_markdown a changé — REGEN_GOLDEN=1 pour régénérer'
    assert embed == embed_golden.read_text(), 'build_report_embed a changé — REGEN_GOLDEN=1 pour régénérer'
    assert text == text_golden.read_text(), 'build_text_messages a changé — REGEN_GOLDEN=1 pour régénérer'


# ---------- FR-H: failure-injection ----------

@respx.mock
async def test_discord_delivery_failure_keeps_items_unseen(tmp_path):
    """Si le webhook échoue, les items ne sont PAS marqués vus → re-tentés au prochain run."""
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    respx.post('https://discord.com/api/webhooks/1/abc').mock(return_value=httpx.Response(404))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL})
    settings = Settings(
        mistral_api_key='k', feeds_config=feeds_path, data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports', enrichment_enabled=False,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
    )
    await run_once(settings, models=fake_models())
    store = Store(settings.db_path)
    assert not store.is_seen('t', __import__('cybernews_agent.feeds', fromlist=['item_hash']).item_hash(
        __import__('cybernews_agent.feeds', fromlist=['parse_feed']).parse_feed(FIXTURE)[0]))
    store.close()
    # 2e run: toujours pas vu → le rapport est regeneré (pas de perte)
    reports2 = await run_once(settings, models=fake_models())
    assert len(reports2) == 1


@respx.mock
async def test_discord_ok_marks_seen(tmp_path):
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    respx.post('https://discord.com/api/webhooks/1/abc').mock(return_value=httpx.Response(204))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL})
    settings = Settings(
        mistral_api_key='k', feeds_config=feeds_path, data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports', enrichment_enabled=False,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
    )
    await run_once(settings, models=fake_models())
    from cybernews_agent.feeds import item_hash, parse_feed

    store = Store(settings.db_path)
    assert store.is_seen('t', item_hash(parse_feed(FIXTURE)[0]))
    store.close()
    reports2 = await run_once(settings, models=fake_models())
    assert reports2 == []  # dédup: rien de nouveau


@respx.mock
async def test_feed_failure_backoff_disables_feed(tmp_path):
    """Après 2 échecs, le flux part en backoff (disabled_until) et n'est plus fetché."""
    route = respx.get(GOOD_URL).mock(side_effect=httpx.ConnectError('down'))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL})
    settings = make_settings(tmp_path, feeds_path)
    await run_once(settings, models=fake_models())
    await run_once(settings, models=fake_models())
    store = Store(settings.db_path)
    st = store.feed_state('t')
    store.close()
    assert st['consecutive_failures'] == 2
    assert st['disabled_until'] is not None
    calls_after = route.call_count
    await run_once(settings, models=fake_models())  # 3e run: flux désactivé → pas de fetch
    assert route.call_count == calls_after


# ---------- fix-round: etag non persisté si livraison échoue, migration, dead-letter ----------

@respx.mock
async def test_etag_not_persisted_when_delivery_fails(tmp_path):
    """L'ETag ne doit être écrit qu'avec mark_seen après livraison OK — sinon 304 = perte de rapport."""
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE, headers={'ETag': '"v1"'}))
    respx.post('https://discord.com/api/webhooks/1/abc').mock(return_value=httpx.Response(404))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL})
    settings = Settings(
        mistral_api_key='k', feeds_config=feeds_path, data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports', enrichment_enabled=False,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
    )
    await run_once(settings, models=fake_models())
    store = Store(settings.db_path)
    st = store.feed_state('t')
    store.close()
    assert st is None or st.get('etag') is None  # pas d'etag persisté sans livraison


@respx.mock
async def test_etag_persisted_after_successful_delivery(tmp_path):
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE, headers={'ETag': '"v1"'}))
    respx.post('https://discord.com/api/webhooks/1/abc').mock(return_value=httpx.Response(204))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL})
    settings = Settings(
        mistral_api_key='k', feeds_config=feeds_path, data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports', enrichment_enabled=False,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
    )
    await run_once(settings, models=fake_models())
    store = Store(settings.db_path)
    st = store.feed_state('t')
    store.close()
    assert st['etag'] == '"v1"'


def test_report_items_migration_drops_old_pk(tmp_path):
    import sqlite3

    db = tmp_path / 'old.db'
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE report_items (report_id INTEGER NOT NULL, cve TEXT, title TEXT NOT NULL, link TEXT NOT NULL,"
        " severity TEXT NOT NULL DEFAULT 'unknown', exploited_in_wild INTEGER NOT NULL DEFAULT 0,"
        " score REAL NOT NULL DEFAULT 0, PRIMARY KEY (report_id, link));"
    )
    con.commit()
    con.close()
    store = Store(db)  # migration automatique
    cols = [r[1] for r in store._db.execute('PRAGMA table_info(report_items)').fetchall()]
    store.close()
    assert 'kind' in cols and 'key' in cols


@respx.mock
async def test_dead_letter_marks_seen_after_streak(tmp_path):
    """Webhook cassé (404) : après discord_fail_mark_seen_after cycles, les items sont marqués vus (dead-letter)."""
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    respx.post('https://discord.com/api/webhooks/1/abc').mock(return_value=httpx.Response(404))
    feeds_path = write_feeds(tmp_path, {'t': GOOD_URL})
    settings = Settings(
        mistral_api_key='k', feeds_config=feeds_path, data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports', enrichment_enabled=False,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
        discord_fail_mark_seen_after=2,
    )
    await run_once(settings, models=fake_models())
    await run_once(settings, models=fake_models())  # 2e échec → dead-letter
    from cybernews_agent.feeds import item_hash, parse_feed

    store = Store(settings.db_path)
    assert store.is_seen('t', item_hash(parse_feed(FIXTURE)[0]))
    assert store.get_meta('discord_fail_streak') == '2'
    store.close()


def test_kev_empty_payload_rejected(tmp_path):
    import asyncio

    import httpx
    import respx

    from cybernews_agent.enrich import refresh_kev

    @respx.mock
    def run():
        respx.get('https://kev.example/empty').mock(return_value=httpx.Response(200, json={'vulnerabilities': []}))
        store = Store(tmp_path / 's.db')
        settings = Settings(mistral_api_key='k', kev_url='https://kev.example/empty')

        async def go():
            async with httpx.AsyncClient() as client:
                try:
                    await refresh_kev(settings, store, client)
                    return False
                except ValueError:
                    return True

        return asyncio.run(go())

    assert run() is True


def test_compute_changes_adv_key_matches_store():
    from cybernews_agent.export.report import Vulnerability as V

    report = make_report()
    report.vulnerabilities = [V(identifier='GHSA-1234-abcd', severity='high')]
    previous = [{'key': 'adv:GHSA-1234-ABCD', 'cve': None, 'title': 'GHSA-1234-abcd',
                 'link': 'adv:GHSA-1234-ABCD', 'severity': 'high', 'exploited_in_wild': False}]
    changes = compute_changes(report, previous)
    assert all(c.kind != 'new' for c in changes)  # retrouvé via la même clé → pas de faux "new"


def test_service_gated_on_metrics_enabled():
    import shutil
    import subprocess

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    chart = Path(__file__).resolve().parents[1] / 'helm' / 'cybernews-agent'  # indépendant du cwd de pytest
    out = subprocess.run(['helm', 'template', str(chart), '--set', 'metrics.enabled=false'],
                         capture_output=True, text=True, check=True)
    assert 'kind: Service\n' not in out.stdout.replace('ServiceAccount', '')
    out2 = subprocess.run(['helm', 'template', str(chart)], capture_output=True, text=True, check=True)
    assert 'prometheus.io/scrape' in out2.stdout

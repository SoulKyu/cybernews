"""PR-A: moteur whitelist techno — normalisation, compilation, matching (pur, sans I/O)."""

from cybernews_agent.intel.watchlist import AMBIGUOUS_TERMS, CompiledRule, compile_rules, match_text, normalize


def row(pattern, kind='term', aliases=(), rid=None):
    return {'id': rid, 'pattern': pattern, 'kind': kind, 'aliases': list(aliases)}


# ---------- normalize ----------

def test_normalize_nfkd_lower_punct_collapse():
    assert normalize('FortiOS') == 'fortios'
    assert normalize('  Kubernetes!! ') == 'kubernetes'
    assert normalize('SSL-VPN') == 'ssl vpn'
    assert normalize('') == ''


def test_normalize_strips_accents():
    assert normalize('Café-K8s') == 'cafe k8s'
    assert normalize('Sécurité') == 'securite'


def test_normalize_strips_versions():
    assert normalize('FortiOS 7.4.x') == 'fortios'
    assert normalize('Windows 10') == 'windows'
    assert normalize('k8s 1.29') == 'k8s'  # k8s = mot, pas une version


# ---------- compile_rules ----------

def test_compile_rules_term_and_prefix():
    rules, warnings = compile_rules([row('Kubernetes', aliases=['k8s']), row('Forti', kind='prefix')])
    assert len(rules) == 2 and not warnings
    r = rules[0]
    assert isinstance(r, CompiledRule)
    assert r.norm == 'kubernetes' and r.kind == 'term' and 'k8s' in r.aliases
    assert rules[1].kind == 'prefix'


def test_compile_rules_min_length_3():
    rules, warnings = compile_rules([row('go'), row('ok term')])
    assert len(rules) == 1
    assert any('go' in w for w in warnings)


def test_compile_rules_ambiguous_warns_but_keeps():
    assert 'java' in AMBIGUOUS_TERMS
    rules, warnings = compile_rules([row('Java')])
    assert len(rules) == 1  # conservé, warning seulement
    assert any('java' in w for w in warnings)


def test_compile_rules_caps_entries():
    rows = [row(f'product{i:03d}') for i in range(205)]
    rules, warnings = compile_rules(rows)
    assert len(rules) == 200
    assert any('200' in w for w in warnings)


def test_compile_rules_alias_too_short_dropped():
    rules, warnings = compile_rules([row('kubernetes', aliases=['ks'])])
    assert len(rules) == 1
    assert 'ks' not in rules[0].aliases
    assert any('ks' in w for w in warnings)


# ---------- match_text ----------

def test_match_term_word_boundaries_both_sides():
    rules, _ = compile_rules([row('kubernetes')])
    assert match_text('Critical RCE in Kubernetes cluster', rules) == ['kubernetes']
    assert match_text('kubernetesx is not kubernetes', rules) == ['kubernetes']  # pas de match dans kubernetesx
    rules_x, _ = compile_rules([row('kubernetesx')])
    assert match_text('kubernetes bug', rules_x) == []  # pas de match si le texte est plus court


def test_match_left_boundary():
    rules, _ = compile_rules([row('kubernetes')])
    assert match_text('xkubernetes bug', rules) == []


def test_match_prefix_vendor():
    rules, _ = compile_rules([row('forti', kind='prefix')])
    assert match_text('RCE in FortiOS SSL-VPN', rules) == ['forti']
    assert match_text('FortiGate leak', rules) == ['forti']
    assert match_text('confortable setup', rules) == []  # frontière gauche


def test_match_alias_or_ed():
    rules, _ = compile_rules([row('Kubernetes', aliases=['k8s'])])
    assert match_text('patch your k8s nodes now', rules) == ['Kubernetes']
    assert match_text('kubernetes cve', rules) == ['Kubernetes']
    assert match_text('docker cve', rules) == []


def test_match_accents_and_case():
    rules, _ = compile_rules([row('Sécurité')])
    assert match_text('faille de SECURITE critique', rules) == ['Sécurité']


def test_match_versioned_pattern_matches_newer_version():
    rules, _ = compile_rules([row('FortiOS 7.4')])
    assert match_text('RCE FortiOS 7.6.1 préauth', rules) == ['FortiOS 7.4']


def test_match_multiple_rules_deduped():
    rules, _ = compile_rules([row('kubernetes', aliases=['k8s']), row('forti', kind='prefix')])
    hits = match_text('k8s et FortiOS touchés', rules)
    assert hits == ['kubernetes', 'forti']


def test_match_empty_rules_and_text():
    assert match_text('anything', []) == []
    rules, _ = compile_rules([row('kubernetes')])
    assert match_text('', rules) == []


def test_match_200_rules_40_items():
    rows = [row(f'product{i:03d}') for i in range(199)] + [row('kubernetes', aliases=['k8s'])]
    rules, warnings = compile_rules(rows)
    assert len(rules) == 200 and not warnings
    texts = [f'CVE-2026-{i}: RCE in product{i % 199:03d} component' for i in range(39)]
    texts.append('urgent: patch k8s clusters')
    hits = [match_text(t, rules) for t in texts]
    assert sum(1 for h in hits if h) == 40  # chaque texte matche (39 produits + k8s)
    assert hits[-1] == ['kubernetes']


# ---------- store v3 : tech_whitelist + paused_until + versioned migration ----------

import json
from pathlib import Path
import sqlite3
from datetime import datetime

from cybernews_agent.store import Store


def _make_v2_db(path):
    """Fixture db au schéma v2 : tables v2 + meta.schema_version=2, SANS tech_whitelist/paused_until."""
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE seen_items (feed TEXT NOT NULL, item_hash TEXT NOT NULL, first_seen TEXT NOT NULL,"
        " PRIMARY KEY (feed, item_hash));"
        "CREATE TABLE reports (id INTEGER PRIMARY KEY AUTOINCREMENT, feed TEXT NOT NULL, date TEXT NOT NULL,"
        " md_path TEXT NOT NULL, json_path TEXT NOT NULL, reviews TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL);"
        "CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, ok INTEGER NOT NULL,"
        " error TEXT, tokens INTEGER NOT NULL DEFAULT 0);"
        "CREATE TABLE kev_cache (cve TEXT PRIMARY KEY, data TEXT NOT NULL, fetched_at TEXT NOT NULL);"
        "CREATE TABLE epss_cache (cve TEXT PRIMARY KEY, score REAL NOT NULL, fetched_at TEXT NOT NULL);"
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "CREATE TABLE feed_state (feed TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, last_success TEXT,"
        " consecutive_failures INTEGER NOT NULL DEFAULT 0, disabled_until TEXT);"
        "CREATE TABLE report_items (report_id INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,"
        " title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'unknown',"
        " exploited_in_wild INTEGER NOT NULL DEFAULT 0, score REAL NOT NULL DEFAULT 0,"
        " PRIMARY KEY (report_id, kind, key));"
        "INSERT INTO meta (key, value) VALUES ('schema_version', '2');"
        "INSERT INTO feed_state (feed, etag) VALUES ('old-feed', 'e1');"
    )
    con.commit()
    con.close()


def test_store_migrates_v2_to_v5(tmp_path):
    db = tmp_path / 'v2.db'
    _make_v2_db(db)
    store = Store(db)
    cols = [r[1] for r in store._db.execute('PRAGMA table_info(feed_state)').fetchall()]
    assert 'paused_until' in cols
    tables = {r[0] for r in store._db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {'tech_whitelist', 'discord_messages', 'qa_threads', 'qa_usage'} <= tables
    assert store.get_meta('schema_version') == '8'
    # données existantes intactes
    assert store.feed_state('old-feed')['etag'] == 'e1'
    # idempotent : réouverture ne re-migre pas
    store.close()
    store2 = Store(db)
    assert store2.get_meta('schema_version') == '8'
    store2.close()


def test_store_fresh_db_is_v5(tmp_path):
    store = Store(tmp_path / 'fresh.db')
    assert store.get_meta('schema_version') == '8'
    store.close()


def test_store_wal_mode(tmp_path):
    store = Store(tmp_path / 'wal.db')
    mode = store._db.execute('PRAGMA journal_mode').fetchone()[0]
    store.close()
    assert mode.lower() == 'wal'


def test_watchlist_add_all_remove_bump(tmp_path):
    store = Store(tmp_path / 's.db')
    assert store.watchlist_add('Kubernetes', aliases=['k8s'], added_by='ops') is True
    assert store.watchlist_add('kubernetes') is False  # doublon (même norm) → ignoré
    assert store.watchlist_add('Forti', kind='prefix', source='bot') is True
    rows = store.watchlist_all()
    assert [r['pattern'] for r in rows] == ['Kubernetes', 'Forti']
    assert rows[0]['norm'] == 'kubernetes' and rows[0]['aliases'] == ['k8s']
    assert rows[0]['source'] == 'values' and rows[0]['added_by'] == 'ops'
    assert rows[1]['kind'] == 'prefix' and rows[1]['source'] == 'bot'
    assert rows[0]['hits'] == 0 and rows[0]['last_hit'] is None
    # bump
    store.watchlist_bump([rows[0]['id'], rows[0]['id'], 999])  # doublon + id inconnu : sans effet de bord
    after = store.watchlist_all()
    assert after[0]['hits'] == 1 and after[0]['last_hit'] is not None
    assert after[1]['hits'] == 0
    # remove par norm
    assert store.watchlist_remove('kubernetes') is True
    assert store.watchlist_remove('kubernetes') is False
    assert [r['pattern'] for r in store.watchlist_all()] == ['Forti']
    store.close()


# ---------- pipeline : boost / strict ----------

import httpx
import respx
from pydantic_ai.models.test import TestModel

from cybernews_agent.config import Settings
from cybernews_agent.pipeline import run_once
from conftest import FIXTURE, GOOD_URL, fake_models, make_settings, report_args, verdict_args, write_feeds


def wl_models(vulns):
    """Modèles factices dont l'analyste retourne les vulnérabilités données."""
    args = report_args()
    args['vulnerabilities'] = vulns
    return {
        'analyst': TestModel(custom_output_args=args),
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True)),
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(True)),
    }


def seed_whitelist(settings, patterns):
    store = Store(settings.db_path)
    for p in patterns:
        store.watchlist_add(p)
    store.close()


@respx.mock
async def test_pipeline_boost_prellm_moves_digest_item_to_analysis(tmp_path):
    """Entrée whitelist matchant le titre/summary d'un item digest → boost au-dessus du seuil → analysé."""
    import httpx as _hx

    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    seed_whitelist(settings, ['Second'])  # matche "Second item" (normalement en digest, score ~10)
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1
    report, _ = reports[0]
    assert not any(d.title == 'Second item' for d in report.digest)  # boosté → analysé, pas digest
    # whitelist vide = comportement de référence : l'item EST en digest
    tmp2 = tmp_path / 'b'
    tmp2.mkdir()
    settings2 = make_settings(tmp2, write_feeds(tmp2, {'t': GOOD_URL}))
    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    reports2 = await run_once(settings2, models=fake_models())
    assert any(d.title == 'Second item' for d in reports2[0][0].digest)


@respx.mock
async def test_pipeline_post_review_tags_and_bump(tmp_path):
    """Match post-review sur les produits touchés → v.watch_tags, report.watch_tags, hits bumpés."""
    import httpx as _hx

    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    seed_whitelist(settings, ['Kubernetes'])
    vulns = [{'identifier': 'CVE-2026-1', 'severity': 'high', 'cvss': 7.5,
              'affected': ['Kubernetes kube-apiserver'], 'description': 'RCE', 'exploited_in_wild': False}]
    reports = await run_once(settings, models=wl_models(vulns))
    assert len(reports) == 1
    report, _ = reports[0]
    assert report.vulnerabilities[0].watch_tags == ['Kubernetes']
    assert report.watch_tags == ['Kubernetes']
    store = Store(settings.db_path)
    rows = store.watchlist_all()
    store.close()
    assert rows[0]['hits'] == 1 and rows[0]['last_hit'] is not None


@respx.mock
async def test_pipeline_strict_no_match_no_report(tmp_path):
    """Strict + aucune correspondance (et pas de KEV) → pas de rapport, PAS de fallback analyze-best."""
    import httpx as _hx

    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    settings.whitelist_mode = 'strict'
    seed_whitelist(settings, ['Kubernetes'])  # ne matche aucun item du fixture
    reports = await run_once(settings, models=fake_models())
    assert reports == []


@respx.mock
async def test_pipeline_strict_kev_exempt(tmp_path):
    """Strict + whitelist sans match, mais CVE KEV → plancher : rapport quand même livré."""
    import httpx as _hx
    from datetime import datetime

    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    settings.whitelist_mode = 'strict'
    settings.enrichment_enabled = True  # kev_set alimenté depuis le cache
    seed_whitelist(settings, ['Kubernetes'])
    store = Store(settings.db_path)
    store.kev_set({'CVE-2026-9999': {'cveID': 'CVE-2026-9999'}})
    store.set_meta('kev_fetched_at', datetime.now().astimezone().isoformat())  # frais → pas de refresh réseau
    store.epss_set('CVE-2026-9999', 0.5)  # cache EPSS → pas d'appel réseau
    store.close()
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1  # exempté via KEV
    # exemption désactivée → plus rien
    settings.whitelist_strict_exempt_kev = False
    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    reports2 = await run_once(settings, models=fake_models())
    assert reports2 == []


# ---------- golden Discord : whitelist vide = byte-identical ; avec match = tagué ----------

GOLDEN = Path(__file__).parent / 'golden'


def _golden_report():
    from test_delta_metrics_golden import make_report
    from cybernews_agent.report_schema import Change

    return make_report([Change(kind='new', title='CVE-2026-1', cve='CVE-2026-1')])


def test_golden_discord_whitelist_empty_byte_identical():
    from cybernews_agent.delivery.discord import build_text_messages

    report = _golden_report()
    assert report.watch_tags == []  # vide par défaut
    text = '\n\n'.join(build_text_messages(report))
    assert text == (GOLDEN / 'report.discord.txt').read_text()  # byte-identical


def test_golden_discord_whitelist_with_hit():
    import os

    from cybernews_agent.delivery.discord import build_text_messages

    report = _golden_report()
    report.vulnerabilities[0].watch_tags = ['Kubernetes']
    report.watch_tags = ['Kubernetes']
    text = '\n\n'.join(build_text_messages(report))
    golden = GOLDEN / 'report.watchlist.discord.txt'
    if os.environ.get('REGEN_GOLDEN') == '1':
        golden.write_text(text)
    assert golden.exists(), 'golden manquant — REGEN_GOLDEN=1'
    assert text == golden.read_text(), 'build_text_messages (watchlist) a changé — REGEN_GOLDEN=1'
    assert '🎯 1 sur votre périmètre' in text and '🎯 **CVE-2026-1**' in text


# ---------- fix-round : seed actif, strict ne consomme pas les clés, matchs sous le seuil ----------

@respx.mock
async def test_pipeline_seed_from_config(tmp_path):
    """WHITELIST_SEED complète le store (source 'values') sans dupliquer — le seed EST actif en PR-A."""
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    settings.whitelist_seed = ['Second']
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1
    assert not any(d.title == 'Second item' for d in reports[0][0].digest)  # seedé → boosté → analysé
    store = Store(settings.db_path)
    rows = store.watchlist_all()
    store.close()
    assert [r['pattern'] for r in rows] == ['Second'] and rows[0]['source'] == 'values'
    # 2e run : le seed ne duplique pas (INSERT OR IGNORE)
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    await run_once(settings, models=fake_models())
    store = Store(settings.db_path)
    rows = store.watchlist_all()
    store.close()
    assert len(rows) == 1


@respx.mock
async def test_pipeline_strict_rejection_does_not_consume_dedup_key(tmp_path):
    """Strict : un flux refusé (aucun match) ne doit pas consommer la clé de dédup — un autre flux
    portant la même CVE avec un libellé matchant doit quand même produire son rapport."""
    K8S_URL = 'https://example.com/k8s'
    k8s_fixture = (
        '<rss version="2.0"><channel><title>k</title>'
        '<item><title>Kubernetes RCE CVE-2026-9999</title><link>https://example.com/k</link>'
        '<guid>gk</guid><pubDate>Wed, 05 Nov 2026 10:00:00 GMT</pubDate>'
        '<description>exploit</description></item></channel></rss>'
    )
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    respx.get(K8S_URL).mock(return_value=httpx.Response(200, content=k8s_fixture))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': GOOD_URL, 'b': K8S_URL}))
    settings.whitelist_mode = 'strict'
    seed_whitelist(settings, ['Kubernetes'])
    reports = await run_once(settings, models=fake_models())
    assert [r.feed_name for r, _ in reports] == ['b']  # 'a' refusé, 'b' (même CVE, libellé matchant) livré


@respx.mock
async def test_pipeline_strict_keeps_matches_below_threshold(tmp_path):
    """Strict : le périmètre EST le filtre — un match reste analysé même si son score de base
    est sous digest_score_threshold (bonus à 0)."""
    respx.get(GOOD_URL).mock(return_value=httpx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    settings.whitelist_mode = 'strict'
    settings.whitelist_score_bonus = 0.0
    seed_whitelist(settings, ['Second'])  # 'Second item' : score de base ~10 < seuil 30
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1
    report = reports[0][0]
    assert not any(d.title == 'Second item' for d in report.digest)  # match → analysé, pas digest
    assert any(d.title == 'CVE-2026-9999 announced' for d in report.digest)  # hors périmètre → digest


# --- review Opus : M1 (tags hallucinés), M3 (identifiants d'avis), M9b (anti-ReDoS) ---


@respx.mock
async def test_pipeline_hallucinated_watch_tags_dropped_when_whitelist_empty(tmp_path):
    """M1 : watch_tags est dans le schéma de sortie du LLM ; whitelist vide ⇒ aucun tag ne survit."""
    import httpx as _hx

    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import render_markdown

    respx.get(GOOD_URL).mock(return_value=_hx.Response(200, content=FIXTURE))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'t': GOOD_URL}))
    vulns = [{'identifier': 'CVE-2026-1', 'severity': 'high', 'affected': ['kube-api'],
              'description': 'RCE dans Kubernetes', 'watch_tags': ['Kubernetes']}]  # halluciné par le LLM
    models = wl_models(vulns)
    models['analyst'].custom_output_args['watch_tags'] = ['Kubernetes']
    reports = await run_once(settings, models=models)
    report, _ = reports[0]
    assert report.watch_tags == []
    assert report.vulnerabilities[0].watch_tags == []
    assert '🎯' not in '\n'.join(build_text_messages(report))
    assert 'Périmètre surveillé' not in render_markdown(report)


def test_compile_rules_rejects_advisory_ids():
    for raw in ['CVE-2026-1234', 'GHSA-abcd-efgh-ijkl', 'RHSA-2024:1234', 'MS17-010', 'USN-1234-1',
                'DSA-5555-1', 'DSA-5555', 'VMSA-2026-0001', 'ICSA-26-123-01', 'ALAS-2026-1234', 'ALAS2-2026-1234',
                'SUSE-SU-2026:1234-1', 'openSUSE-SU-2026:0001-1', 'CERTFR-2026-AVI-0123', 'ZDI-26-123',
                'APSB26-01']:
        rules, warnings = compile_rules([row(raw)])
        assert rules == [], raw
        assert any('identifiant' in w for w in warnings), raw


def test_compile_rules_accepts_tech_names_with_dash_and_digits():
    """M3 : l'ancien filtre ^[A-Z]{2,10}-\\d rejetait des technos légitimes."""
    for raw in ['RHEL-9', 'SHA-256', 'ISO-27001', 'AES-256', 'Log4j-2', 'DSA-256']:  # N9 : DSA-256 = crypto
        rules, warnings = compile_rules([row(raw)])
        assert not any('identifiant' in w for w in warnings), raw


def test_compile_rules_regex_metachars_are_inert():
    """Invariant (pas une preuve de fix) : normalize retire les métacaractères, re.compile ne voit jamais de regex utilisateur."""
    import time

    rules, _ = compile_rules([row('(a+)+$'), row('.*'), row('aaa|bbb'), row('[evil]{1,99}')])
    for r in rules:
        assert all(c in 'abcdefghijklmnopqrstuvwxyz0123456789 ' for c in r.norm), r.norm
    t0 = time.perf_counter()
    match_text('a' * 50_000 + '!', rules)
    assert time.perf_counter() - t0 < 1  # linéaire : quelques ms ; un backtracking catastrophique prendrait des minutes

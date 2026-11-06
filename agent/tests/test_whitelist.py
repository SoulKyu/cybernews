"""PR-A: moteur whitelist techno — normalisation, compilation, matching (pur, sans I/O)."""

from cybernews_agent.watchlist import AMBIGUOUS_TERMS, CompiledRule, compile_rules, match_text, normalize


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


def test_store_migrates_v2_to_v3(tmp_path):
    db = tmp_path / 'v2.db'
    _make_v2_db(db)
    store = Store(db)
    cols = [r[1] for r in store._db.execute('PRAGMA table_info(feed_state)').fetchall()]
    assert 'paused_until' in cols
    tables = {r[0] for r in store._db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert 'tech_whitelist' in tables
    assert store.get_meta('schema_version') == '3'
    # données existantes intactes
    assert store.feed_state('old-feed')['etag'] == 'e1'
    # idempotent : réouverture ne re-migre pas
    store.close()
    store2 = Store(db)
    assert store2.get_meta('schema_version') == '3'
    store2.close()


def test_store_fresh_db_is_v3(tmp_path):
    store = Store(tmp_path / 'fresh.db')
    assert store.get_meta('schema_version') == '3'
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

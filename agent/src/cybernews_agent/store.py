import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from .architecture import MAX_ALIASES, has_cycle
from .report import ReviewVerdict
from .subjects import NO_CVE_TTL_DAYS, Subject
from .watchlist import normalize

_SCHEMA = """
CREATE TABLE IF NOT EXISTS seen_items (
    feed TEXT NOT NULL,
    item_hash TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (feed, item_hash)
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed TEXT NOT NULL,
    date TEXT NOT NULL,
    md_path TEXT NOT NULL,
    json_path TEXT NOT NULL,
    reviews TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    ok INTEGER NOT NULL,
    error TEXT,
    tokens INTEGER NOT NULL DEFAULT 0
);
-- v2 (FR-A/D/E): enrichissement CVE, état des feeds, items de rapports pour le delta
CREATE TABLE IF NOT EXISTS kev_cache (
    cve TEXT PRIMARY KEY,
    data TEXT NOT NULL,          -- JSON de l'entrée KEV
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS epss_cache (
    cve TEXT PRIMARY KEY,
    score REAL NOT NULL,
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_state (
    feed TEXT PRIMARY KEY,
    etag TEXT,
    last_modified TEXT,
    last_success TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    disabled_until TEXT
);
CREATE TABLE IF NOT EXISTS report_items (
    report_id INTEGER NOT NULL,
    kind TEXT NOT NULL,          -- 'vuln' | 'item'
    key TEXT NOT NULL,           -- cve id (vuln) ou link (item)
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'unknown',
    exploited_in_wild INTEGER NOT NULL DEFAULT 0,
    score REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (report_id, kind, key)
);
CREATE TABLE IF NOT EXISTS bot_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    interaction_id TEXT NOT NULL UNIQUE,
    command TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '{}',
    guild_id TEXT, channel_id TEXT, user_id TEXT,
    status TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL
);
"""

# v3 (PR-A) : whitelist technos — additif, jamais destructif
_SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS tech_whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL DEFAULT 'global',
    pattern TEXT NOT NULL,
    norm TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'term',
    aliases TEXT NOT NULL DEFAULT '[]',   -- JSON list
    source TEXT NOT NULL DEFAULT 'values',  -- 'bot' | 'values'
    added_by TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    last_hit TEXT,
    UNIQUE(scope, norm, kind)
);
"""

# v5 : Q&A en thread — ancres (message webhook → rapport) et sessions par thread
_SCHEMA_V5 = """
CREATE TABLE IF NOT EXISTS discord_messages (
    message_id TEXT PRIMARY KEY,  -- == id du thread ouvert sur ce message
    report_json TEXT NOT NULL,
    feed TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS qa_threads (
    thread_id TEXT PRIMARY KEY,
    history TEXT NOT NULL DEFAULT '[]',  -- messages pydantic-ai (JSON), bornés à qa_context_turns
    turns INTEGER NOT NULL DEFAULT 0,
    tokens INTEGER NOT NULL DEFAULT 0,
    last_active TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS qa_usage (
    day TEXT PRIMARY KEY,
    tokens INTEGER NOT NULL DEFAULT 0
);
"""

# v6 : livraison scindée — sujets dédupliqués (une ligne par CVE → sujet) et file du digest quotidien
_SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS subjects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    kev INTEGER NOT NULL DEFAULT 0,
    epss_bucket INTEGER NOT NULL DEFAULT 0,
    patch INTEGER NOT NULL DEFAULT 0,
    alerted_at TEXT,
    digested_at TEXT
);
CREATE TABLE IF NOT EXISTS subject_cves (
    cve TEXT PRIMARY KEY,
    subject_id INTEGER NOT NULL,
    alerted_at TEXT
);
CREATE TABLE IF NOT EXISTS digest_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id INTEGER NOT NULL,
    item_hash TEXT NOT NULL,
    feed TEXT NOT NULL,
    item_json TEXT NOT NULL,
    queued_at TEXT NOT NULL,
    UNIQUE (subject_id, item_hash)
);
"""

# v7 : carte d'architecture par couches — la graine YAML complète ces tables, le bot les modifie
_SCHEMA_V7 = """
CREATE TABLE IF NOT EXISTS arch_layers (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    exposure TEXT NOT NULL DEFAULT 'internal',
    transversal INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'seed',  -- 'seed' | 'bot'
    position INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS arch_deps (
    from_layer TEXT NOT NULL,
    to_layer TEXT NOT NULL,
    PRIMARY KEY (from_layer, to_layer)
);
CREATE TABLE IF NOT EXISTS arch_components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    norm TEXT NOT NULL UNIQUE,
    layer TEXT NOT NULL,
    aliases TEXT NOT NULL DEFAULT '[]',   -- JSON list
    source TEXT NOT NULL DEFAULT 'seed',  -- 'seed' | 'bot'
    disabled INTEGER NOT NULL DEFAULT 0,  -- composant de graine retiré par le bot : ne revient pas à la re-graine
    added_by TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL
);
"""

# v8 : journal des décisions de tri (pourquoi un élément a été alerté, mis en file ou ignoré) — lu par /why
_SCHEMA_FEEDS = """
CREATE TABLE IF NOT EXISTS feeds (          -- flux ajoutés depuis Discord (/feed add) ; ceux de feeds.yaml n'y sont pas
    name TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    category TEXT NOT NULL,
    weight REAL NOT NULL,
    added_by TEXT NOT NULL,
    added_at TEXT NOT NULL
);
"""

_SCHEMA_V8 = """
CREATE TABLE IF NOT EXISTS item_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    feed TEXT NOT NULL,
    item_hash TEXT NOT NULL DEFAULT '',
    subject_id INTEGER,
    cves TEXT NOT NULL DEFAULT '',   -- ',CVE-2026-1,CVE-2026-2,' : recherche exacte par LIKE '%,CVE,%'
    title TEXT NOT NULL DEFAULT '',  -- texte venu d'un flux : non fiable, tronqué
    action TEXT NOT NULL,
    code TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_item_decisions_ts ON item_decisions (ts);
"""

DECISIONS_RETENTION_DAYS = 30
BOT_COMMANDS_RETENTION_DAYS = 90


class Store:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._path = db_path
        self._db = sqlite3.connect(str(db_path))
        self._db.execute('PRAGMA journal_mode=WAL')  # lecteurs concurrents (CLI watch + watcher)
        self._db.execute('PRAGMA busy_timeout=5000')
        self._db.executescript(_SCHEMA)
        self._migrate()
        self.purge_bot_commands(BOT_COMMANDS_RETENTION_DAYS)
        self.purge_decisions(DECISIONS_RETENTION_DAYS)

    def _migrate(self) -> None:
        # report_items v1 avait PK (report_id, link) → collapsait les vulnérabilités entre elles
        cols = [r[1] for r in self._db.execute('PRAGMA table_info(report_items)').fetchall()]
        if cols and 'kind' not in cols:
            self._db.execute('DROP TABLE report_items')
            self._db.executescript(_SCHEMA)
            self._db.commit()
        # v3 whitelist (PR-A) + v4 bot_commands (PR-B, déjà dans _SCHEMA exécuté par __init__) :
        # idempotent à chaque ouverture, gated par existence (IF NOT EXISTS / PRAGMA), pas par numéro de version
        self._db.executescript(_SCHEMA_V3)
        self._db.executescript(_SCHEMA_V5)
        self._db.executescript(_SCHEMA_V6)
        self._db.executescript(_SCHEMA_V7)
        self._db.executescript(_SCHEMA_V8)
        self._db.executescript(_SCHEMA_FEEDS)
        fs_cols = [r[1] for r in self._db.execute('PRAGMA table_info(feed_state)').fetchall()]
        if 'paused_until' not in fs_cols:
            self._db.execute('ALTER TABLE feed_state ADD COLUMN paused_until TEXT')
        self._db.commit()
        if int(self.get_meta('schema_version') or 1) < 8:
            self.set_meta('schema_version', '8')  # v3 whitelist · v4 bot · v5 Q&A · v6 sujets + digest · v7 carte d'architecture

    def is_seen(self, feed: str, item_hash: str) -> bool:
        row = self._db.execute(
            'SELECT 1 FROM seen_items WHERE feed = ? AND item_hash = ?', (feed, item_hash)
        ).fetchone()
        return row is not None

    def mark_seen(self, feed: str, hashes: Iterable[str]) -> None:
        now = datetime.now().astimezone().isoformat()
        self._db.executemany(
            'INSERT OR IGNORE INTO seen_items (feed, item_hash, first_seen) VALUES (?, ?, ?)',
            [(feed, h, now) for h in hashes],
        )
        self._db.commit()

    def save_report(
        self,
        feed: str,
        date: str,
        md_path: Path,
        json_path: Path,
        reviews: list[ReviewVerdict],
    ) -> int:
        cur = self._db.execute(
            'INSERT INTO reports (feed, date, md_path, json_path, reviews, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (
                feed,
                date,
                str(md_path),
                str(json_path),
                json.dumps([r.model_dump(mode='json') for r in reviews]),
                datetime.now().astimezone().isoformat(),
            ),
        )
        self._db.commit()
        return cur.lastrowid

    def record_run(self, started_at: datetime, ok: bool, error: str | None, tokens: int) -> None:
        self._db.execute(
            'INSERT INTO runs (started_at, ok, error, tokens) VALUES (?, ?, ?, ?)',
            (started_at.isoformat(), int(ok), error, tokens),
        )
        self._db.commit()

    # --- v2 helpers ---

    def get_meta(self, key: str) -> str | None:
        row = self._db.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self._db.execute(
            'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
            (key, value),
        )
        self._db.commit()

    def kev_all(self) -> dict[str, dict]:
        return {
            row[0]: json.loads(row[1])
            for row in self._db.execute('SELECT cve, data FROM kev_cache').fetchall()
        }

    def kev_set(self, entries: dict[str, dict]) -> None:
        now = datetime.now().astimezone().isoformat()
        self._db.execute('DELETE FROM kev_cache')  # prune les CVE retirées du catalogue
        self._db.executemany(
            'INSERT INTO kev_cache (cve, data, fetched_at) VALUES (?, ?, ?) '
            'ON CONFLICT(cve) DO UPDATE SET data = excluded.data, fetched_at = excluded.fetched_at',
            [(cve, json.dumps(data), now) for cve, data in entries.items()],
        )
        self._db.commit()

    def epss_get(self, cve: str, ttl_s: int = 86400) -> float | None:
        row = self._db.execute(
            'SELECT score, fetched_at FROM epss_cache WHERE cve = ?', (cve,)
        ).fetchone()
        if not row:
            return None
        try:
            if datetime.now().astimezone() - datetime.fromisoformat(row[1]) > timedelta(seconds=ttl_s):
                return None  # cache expiré
        except ValueError:
            return None
        return row[0]

    def epss_set(self, cve: str, score: float) -> None:
        self._db.execute(
            'INSERT INTO epss_cache (cve, score, fetched_at) VALUES (?, ?, ?) ON CONFLICT(cve) DO UPDATE SET score = excluded.score',
            (cve, score, datetime.now().astimezone().isoformat()),
        )
        self._db.commit()

    def feed_state(self, feed: str) -> dict | None:
        row = self._db.execute(
            'SELECT etag, last_modified, last_success, consecutive_failures, disabled_until, paused_until FROM feed_state WHERE feed = ?',
            (feed,),
        ).fetchone()
        if not row:
            return None
        return {'etag': row[0], 'last_modified': row[1], 'last_success': row[2],
                'consecutive_failures': row[3], 'disabled_until': row[4], 'paused_until': row[5] if len(row) > 5 else None}

    def feed_state_update(self, feed: str, *, etag=None, last_modified=None, last_success=None,
                          consecutive_failures=None, disabled_until=None, paused_until=... ) -> None:
        cur = self.feed_state(feed) or {}
        vals = [
            etag if etag is not None else cur.get('etag'),
            last_modified if last_modified is not None else cur.get('last_modified'),
            last_success if last_success is not None else cur.get('last_success'),
            consecutive_failures if consecutive_failures is not None else cur.get('consecutive_failures', 0),
            disabled_until if disabled_until is not None else cur.get('disabled_until'),
            cur.get('paused_until') if paused_until is ... else paused_until,
        ]
        self._db.execute(
            'INSERT INTO feed_state (feed, etag, last_modified, last_success, consecutive_failures, disabled_until, paused_until) '
            'VALUES (?, ?, ?, ?, ?, ?, ?) '
            'ON CONFLICT(feed) DO UPDATE SET etag = ?, last_modified = ?, last_success = ?, consecutive_failures = ?, disabled_until = ?, paused_until = ?',
            [feed, *vals, *vals],
        )
        self._db.commit()

    def save_report_items(self, report_id: int, items: list[dict]) -> None:
        self._db.executemany(
            'INSERT OR REPLACE INTO report_items (report_id, kind, key, title, severity, exploited_in_wild, score) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            [
                (report_id, it['kind'], it['key'], it['title'], it.get('severity', 'unknown'),
                 int(bool(it.get('exploited_in_wild'))), it.get('score', 0.0))
                for it in items
            ],
        )
        self._db.commit()

    def last_report_id(self, feed: str) -> int | None:
        row = self._db.execute(
            'SELECT id FROM reports WHERE feed = ? ORDER BY id DESC LIMIT 1', (feed,)
        ).fetchone()
        return row[0] if row else None

    def previous_items(self, report_id: int | None, feed: str, days: int) -> list[dict]:
        """Items des rapports précédents du même flux (dans la fenêtre memory_days)."""
        if report_id is None:
            return []
        rows = self._db.execute(
            'SELECT ri.key, ri.title, ri.severity, ri.exploited_in_wild FROM report_items ri '
            'JOIN reports r ON r.id = ri.report_id '
            'WHERE r.feed = ? AND r.id < ? AND r.created_at >= ?',
            (feed, report_id, (datetime.now().astimezone() - timedelta(days=days)).isoformat()),
        ).fetchall()
        return [
            {'key': r[0], 'cve': r[0][4:] if r[0].startswith('cve:') else None, 'title': r[1],
             'link': r[0], 'severity': r[2], 'exploited_in_wild': bool(r[3])}
            for r in rows
        ]

    # --- v3 : whitelist technos ---

    def watchlist_all(self) -> list[dict]:
        rows = self._db.execute(
            'SELECT id, scope, pattern, norm, kind, aliases, source, added_by, added_at, hits, last_hit '
            'FROM tech_whitelist ORDER BY id'
        ).fetchall()
        return [
            {'id': r[0], 'scope': r[1], 'pattern': r[2], 'norm': r[3], 'kind': r[4],
             'aliases': json.loads(r[5]), 'source': r[6], 'added_by': r[7], 'added_at': r[8],
             'hits': r[9], 'last_hit': r[10]}
            for r in rows
        ]

    def watchlist_add(self, pattern: str, kind: str = 'term', aliases: list[str] | None = None,
                      added_by: str = '', source: str = 'values') -> bool:
        """Ajoute une entrée. False si doublon (même scope/norm/kind)."""
        cur = self._db.execute(
            'INSERT OR IGNORE INTO tech_whitelist (scope, pattern, norm, kind, aliases, source, added_by, added_at) '
            "VALUES ('global', ?, ?, ?, ?, ?, ?, ?)",
            (pattern, normalize(pattern), kind, json.dumps(aliases or []), source, added_by,
             datetime.now().astimezone().isoformat()),
        )
        self._db.commit()
        return cur.rowcount > 0

    def watchlist_remove(self, norm: str, kind: str | None = None) -> bool:
        if kind is None:
            cur = self._db.execute('DELETE FROM tech_whitelist WHERE norm = ?', (norm,))
        else:
            cur = self._db.execute('DELETE FROM tech_whitelist WHERE norm = ? AND kind = ?', (norm, kind))
        self._db.commit()
        return cur.rowcount > 0

    def watchlist_bump(self, ids: Iterable[int]) -> None:
        ids = list(set(ids))
        if not ids:
            return
        now = datetime.now().astimezone().isoformat()
        self._db.executemany(
            'UPDATE tech_whitelist SET hits = hits + 1, last_hit = ? WHERE id = ?',
            [(now, i) for i in ids],
        )
        self._db.commit()

    def db_size_bytes(self) -> int:
        try:
            return self._path.stat().st_size
        except OSError:
            return 0

    def purge_bot_commands(self, days: int) -> int:
        cutoff = (datetime.now().astimezone() - timedelta(days=days)).isoformat()
        cur = self._db.execute('DELETE FROM bot_commands WHERE created_at < ?', (cutoff,))
        self._db.commit()
        return cur.rowcount

    def feeds_added(self) -> list[dict]:
        return [{'name': r[0], 'url': r[1], 'category': r[2], 'weight': r[3], 'added_by': r[4], 'added_at': r[5]}
                for r in self._db.execute('SELECT name, url, category, weight, added_by, added_at FROM feeds ORDER BY added_at, name')]

    def feed_add(self, name: str, url: str, category: str, weight: float, added_by: str) -> None:
        self._db.execute('INSERT INTO feeds (name, url, category, weight, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?)',
                         (name, url, category, weight, added_by, datetime.now().astimezone().isoformat()))
        self._db.commit()

    def feed_remove(self, name: str) -> bool:
        """Retire un flux ajouté depuis Discord, avec son état et ses articles vus. Faux s'il n'y était pas."""
        removed = self._db.execute('DELETE FROM feeds WHERE name = ?', (name,)).rowcount > 0
        if removed:
            self._db.execute('DELETE FROM feed_state WHERE feed = ?', (name,))
            self._db.execute('DELETE FROM seen_items WHERE feed = ?', (name,))
        self._db.commit()
        return removed

    def feed_pause(self, feed: str, until_iso: str) -> None:
        self.feed_state_update(feed, paused_until=until_iso)

    def feed_resume(self, feed: str) -> None:
        """Lève la pause (paused_until = NULL — impossible via la sentinelle de feed_state_update)."""
        self._db.execute('UPDATE feed_state SET paused_until = NULL WHERE feed = ?', (feed,))
        self._db.commit()

    def feed_states(self) -> dict[str, dict]:
        return {name: st for name in self._feed_names() if (st := self.feed_state(name))}

    def bot_command_claim(self, interaction_id: str, command: str, options: dict, *, guild_id: str | None,
                          channel_id: str | None, user_id: str) -> bool:
        """Réserve l'interaction AVANT exécution (claim-then-execute). False = déjà vue (retry Discord) :
        l'appelant ne doit pas exécuter. L'UNIQUE sur interaction_id rend le claim atomique."""
        cur = self._db.execute(
            'INSERT OR IGNORE INTO bot_commands '
            '(interaction_id, command, options, guild_id, channel_id, user_id, status, error, created_at) '
            "VALUES (?, ?, ?, ?, ?, ?, 'in_progress', NULL, ?)",
            (interaction_id, command, json.dumps(options), guild_id, channel_id, user_id,
             datetime.now().astimezone().isoformat()),
        )
        self._db.commit()
        return cur.rowcount == 1

    def bot_command_finish(self, interaction_id: str, status: str, error: str | None = None) -> None:
        self._db.execute(
            'UPDATE bot_commands SET status = ?, error = ? WHERE interaction_id = ?',
            (status, error, interaction_id),
        )
        self._db.commit()

    def bot_command_record(self, interaction_id: str, command: str, options: dict, *, guild_id: str | None,
                           channel_id: str | None, user_id: str, status: str, error: str | None = None) -> None:
        # INSERT OR IGNORE : un retry Discord ne doit pas écraser le statut du 1er traitement
        self._db.execute(
            'INSERT OR IGNORE INTO bot_commands '
            '(interaction_id, command, options, guild_id, channel_id, user_id, status, error, created_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (interaction_id, command, json.dumps(options), guild_id, channel_id, user_id, status, error,
             datetime.now().astimezone().isoformat()),
        )
        self._db.commit()

    def _feed_names(self) -> list[str]:
        return [r[0] for r in self._db.execute('SELECT feed FROM feed_state ORDER BY feed').fetchall()]

    def table_exists(self, name: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
        return row is not None

    def runs_summary(self, since: datetime) -> dict:
        row = self._db.execute(
            'SELECT COALESCE(SUM(ok), 0), COALESCE(SUM(1 - ok), 0), COALESCE(SUM(tokens), 0) '
            'FROM runs WHERE started_at >= ?',
            (since.isoformat(),),
        ).fetchone()
        return {'ok': int(row[0]), 'err': int(row[1]), 'tokens': int(row[2])}

    def cve_detail(self, cve: str) -> dict:
        kev = self._db.execute('SELECT data, fetched_at FROM kev_cache WHERE cve = ?', (cve,)).fetchone()
        epss = self._db.execute('SELECT score, fetched_at FROM epss_cache WHERE cve = ?', (cve,)).fetchone()
        reports = self._db.execute(
            'SELECT r.date, r.feed, ri.severity, ri.exploited_in_wild, r.json_path FROM report_items ri '
            'JOIN reports r ON r.id = ri.report_id WHERE ri.key = ? ORDER BY r.id DESC LIMIT 5',
            ('cve:' + cve,),
        ).fetchall()
        return {
            'kev': json.loads(kev[0]) if kev else None,
            'kev_fetched_at': kev[1] if kev else None,
            'epss': epss[0] if epss else None,
            'epss_fetched_at': epss[1] if epss else None,
            'reports': [
                {'date': r[0], 'feed': r[1], 'severity': r[2], 'exploited_in_wild': bool(r[3]), 'json_path': r[4]} for r in reports
            ],
        }

    def whitelist_count(self) -> int | None:
        """None = table absente (whitelist techno pas encore livrée)."""
        if not self.table_exists('tech_whitelist'):
            return None
        return int(self._db.execute('SELECT COUNT(*) FROM tech_whitelist').fetchone()[0])

    def whitelist_rows(self) -> list[dict] | None:
        if not self.table_exists('tech_whitelist'):
            return None
        rows = self._db.execute(
            'SELECT pattern, kind, hits, norm, source FROM tech_whitelist ORDER BY pattern'
        ).fetchall()
        return [{'pattern': r[0], 'kind': r[1], 'hits': r[2], 'norm': r[3], 'source': r[4]} for r in rows]

    # --- Q&A en thread (v5) ---

    def discord_messages_save(self, message_ids: Iterable[str], report_json: Path, feed: str) -> None:
        now = datetime.now().astimezone().isoformat()
        self._db.executemany(
            'INSERT OR IGNORE INTO discord_messages (message_id, report_json, feed, created_at) VALUES (?, ?, ?, ?)',
            [(str(m), str(report_json), feed, now) for m in message_ids],
        )
        self._db.commit()

    def discord_message_report(self, message_id: str) -> str | None:
        row = self._db.execute(
            'SELECT report_json FROM discord_messages WHERE message_id = ?', (str(message_id),)
        ).fetchone()
        return row[0] if row else None

    def qa_thread(self, thread_id: str) -> dict | None:
        row = self._db.execute(
            'SELECT history, turns, tokens, last_active FROM qa_threads WHERE thread_id = ?', (thread_id,)
        ).fetchone()
        if row is None:
            return None
        return {'history': row[0], 'turns': row[1], 'tokens': row[2], 'last_active': row[3]}

    def qa_thread_save(self, thread_id: str, history: str, tokens: int) -> None:
        """Un tour de Q&A : historique remplacé, compteurs incrémentés, usage du jour cumulé."""
        now = datetime.now().astimezone()
        self._db.execute(
            'INSERT INTO qa_threads (thread_id, history, turns, tokens, last_active, created_at) '
            'VALUES (?, ?, 1, ?, ?, ?) ON CONFLICT(thread_id) DO UPDATE SET history = excluded.history, '
            'turns = turns + 1, tokens = tokens + excluded.tokens, last_active = excluded.last_active',
            (thread_id, history, tokens, now.isoformat(), now.isoformat()),
        )
        self._db.execute(
            'INSERT INTO qa_usage (day, tokens) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET tokens = tokens + excluded.tokens',
            (now.date().isoformat(), tokens),
        )
        self._db.commit()

    def qa_tokens_today(self) -> int:
        row = self._db.execute(
            'SELECT tokens FROM qa_usage WHERE day = ?', (datetime.now().astimezone().date().isoformat(),)
        ).fetchone()
        return row[0] if row else 0

    def purge_qa_threads(self, days: int) -> int:
        if days <= 0:
            return 0
        cutoff = (datetime.now().astimezone() - timedelta(days=days)).isoformat()
        cur = self._db.execute('DELETE FROM qa_threads WHERE last_active < ?', (cutoff,))
        self._db.execute('DELETE FROM qa_usage WHERE day < ?', (cutoff[:10],))
        self._db.execute('DELETE FROM discord_messages WHERE created_at < ?', (cutoff,))
        self._db.commit()
        return cur.rowcount

    # --- v6 : sujets + file du digest ---

    def _subject(self, sid: int, *, is_new: bool = False, state_changed: bool = False,
                 fresh_cve: bool = False) -> Subject:
        r = self._db.execute(
            'SELECT id, key, title, alerted_at, digested_at FROM subjects WHERE id = ?', (sid,)
        ).fetchone()
        return Subject(*r, is_new=is_new, state_changed=state_changed, fresh_cve=fresh_cve)

    def _subject_id(self, cves: list[str], key_fallback: str) -> int | None:
        if cves:
            marks = ','.join('?' * len(cves))
            row = self._db.execute(f'SELECT MIN(subject_id) FROM subject_cves WHERE cve IN ({marks})', cves).fetchone()
        else:
            row = self._db.execute('SELECT id FROM subjects WHERE key = ?', (key_fallback,)).fetchone()
        return row[0] if row and row[0] is not None else None

    def subject_resolve(self, cves: list[str], key_fallback: str, title: str,
                        state: tuple[int, int, int]) -> Subject:
        """Rattache un élément à un sujet : par CVE (fusion transitive) sinon par clé de repli.

        `state` = (KEV, palier d'EPSS, correctif). L'état d'un sujet est collant (OU / max) et `state_changed`
        n'est vrai que s'il AUGMENTE : une panne EPSS ou un article sans mot « patch » ne crée pas de mise à jour.
        """
        now_dt = datetime.now().astimezone()
        now = now_dt.isoformat()
        cves = sorted({c.upper() for c in cves})
        if cves:
            marks = ','.join('?' * len(cves))
            ids = sorted({r[0] for r in self._db.execute(
                f'SELECT subject_id FROM subject_cves WHERE cve IN ({marks})', cves)})
        else:
            cutoff = (now_dt - timedelta(days=NO_CVE_TTL_DAYS)).isoformat()
            row = self._db.execute('SELECT id, last_seen FROM subjects WHERE key = ?', (key_fallback,)).fetchone()
            if row and row[1] < cutoff:  # titre revu après des jours : nouveau sujet (l'ancien garde son historique)
                self._db.execute('UPDATE subjects SET key = key || ? WHERE id = ?', (f'#{row[0]}', row[0]))
                row = None
            ids = [row[0]] if row else []
        if not ids:
            cur = self._db.execute(
                'INSERT INTO subjects (key, title, first_seen, last_seen, kev, epss_bucket, patch)'
                ' VALUES (?, ?, ?, ?, ?, ?, ?)',
                (cves[0] if cves else key_fallback, title, now, now, *state),
            )
            sid = cur.lastrowid
            self._db.executemany('INSERT OR IGNORE INTO subject_cves (cve, subject_id) VALUES (?, ?)',
                                 [(c, sid) for c in cves])
            self._db.commit()
            return self._subject(sid, is_new=True, fresh_cve=bool(cves))
        sid = ids[0]
        for other in ids[1:]:  # fusion : l'historique de publication le plus ancien est conservé
            o = self._subject(other)
            cur_s = self._subject(sid)
            alerted = min(filter(None, [cur_s.alerted_at, o.alerted_at]), default=None)
            digested = min(filter(None, [cur_s.digested_at, o.digested_at]), default=None)
            self._db.execute('UPDATE subjects SET alerted_at = ?, digested_at = ?, kev = MAX(kev, ?),'
                             ' epss_bucket = MAX(epss_bucket, ?), patch = MAX(patch, ?) WHERE id = ?',
                             (alerted, digested, *self._db.execute(
                                 'SELECT kev, epss_bucket, patch FROM subjects WHERE id = ?', (other,)).fetchone(), sid))
            self._db.execute('UPDATE subject_cves SET subject_id = ? WHERE subject_id = ?', (sid, other))
            self._db.execute('UPDATE OR IGNORE digest_queue SET subject_id = ? WHERE subject_id = ?', (sid, other))
            self._db.execute('DELETE FROM digest_queue WHERE subject_id = ?', (other,))  # doublons restants
            self._db.execute('DELETE FROM subjects WHERE id = ?', (other,))
        self._db.executemany('INSERT OR IGNORE INTO subject_cves (cve, subject_id) VALUES (?, ?)',
                             [(c, sid) for c in cves])
        old = self._db.execute('SELECT kev, epss_bucket, patch FROM subjects WHERE id = ?', (sid,)).fetchone()
        new = tuple(max(a, b) for a, b in zip(old, state))
        changed = any(n > o for n, o in zip(new, old))
        self._db.execute('UPDATE subjects SET kev = ?, epss_bucket = ?, patch = ?, last_seen = ? WHERE id = ?',
                         (*new, now, sid))
        fresh = bool(cves) and self._db.execute(
            f'SELECT 1 FROM subject_cves WHERE alerted_at IS NULL AND cve IN ({",".join("?" * len(cves))})', cves
        ).fetchone() is not None
        self._db.commit()
        return self._subject(sid, state_changed=changed, fresh_cve=fresh)

    def alert_mark(self, cves: list[str], key_fallback: str) -> None:
        """Alerte livrée : marque ces CVE (ou la clé de repli) et leur sujet comme alertés.

        Résolu par CVE/clé au moment de l'appel : un id de sujet absorbé par une fusion entre-temps ne compte pas.
        """
        cves = sorted({c.upper() for c in cves})
        sid = self._subject_id(cves, key_fallback)
        if sid is None:
            return
        now = datetime.now().astimezone().isoformat()
        self._db.execute('UPDATE subjects SET alerted_at = COALESCE(alerted_at, ?) WHERE id = ?', (now, sid))
        if cves:
            self._db.execute(
                f'UPDATE subject_cves SET alerted_at = COALESCE(alerted_at, ?) WHERE cve IN ({",".join("?" * len(cves))})',
                [now, *cves])
        self._db.execute('DELETE FROM digest_queue WHERE subject_id = ?', (sid,))  # pas de doublon au digest
        self._db.commit()

    def subject_mark_digested(self, ids: Iterable[int]) -> None:
        ids = list(ids)
        if not ids:
            return
        now = datetime.now().astimezone().isoformat()
        marks = ','.join('?' * len(ids))
        self._db.execute(f'UPDATE subjects SET digested_at = ? WHERE id IN ({marks})', [now, *ids])
        self._db.commit()

    def queue_add(self, subject_id: int, item_hash: str, feed: str, item: dict) -> None:
        self._db.execute(
            'INSERT OR IGNORE INTO digest_queue (subject_id, item_hash, feed, item_json, queued_at) VALUES (?, ?, ?, ?, ?)',
            (subject_id, item_hash, feed, json.dumps(item), datetime.now().astimezone().isoformat()),
        )
        self._db.commit()

    def queue_all(self) -> list[dict]:
        rows = self._db.execute(
            'SELECT id, subject_id, item_hash, feed, item_json, queued_at FROM digest_queue ORDER BY id').fetchall()
        return [{'id': r[0], 'subject_id': r[1], 'item_hash': r[2], 'feed': r[3], 'item': json.loads(r[4]),
                 'queued_at': r[5]} for r in rows]

    def queue_clear(self, ids: Iterable[int]) -> None:
        ids = list(ids)
        if ids:
            self._db.execute(f'DELETE FROM digest_queue WHERE id IN ({",".join("?" * len(ids))})', ids)
            self._db.commit()

    # --- v7 : carte d'architecture ---

    def _arch_row(self, name: str) -> tuple | None:
        return self._db.execute(
            'SELECT id, name, norm, layer, aliases, source, disabled FROM arch_components WHERE norm = ?',
            (normalize(name),)).fetchone()

    def _arch_layer_exists(self, layer_id: str) -> bool:
        return self._db.execute('SELECT 1 FROM arch_layers WHERE id = ?', (layer_id,)).fetchone() is not None

    def arch_seed(self, seed: dict) -> None:
        """Complète la carte avec la graine, sans jamais écraser ni ressusciter une modification du bot.

        Les dépendances d'une couche ne sont graînées qu'à sa création : en retirer une via le bot persiste.
        """
        now = datetime.now().astimezone().isoformat()
        for pos, layer in enumerate(seed['layers']):
            cur = self._db.execute(
                "INSERT OR IGNORE INTO arch_layers (id, label, exposure, transversal, source, position)"
                " VALUES (?, ?, ?, ?, 'seed', ?)",
                (layer['id'], layer['label'], layer['exposure'], int(layer['transversal']), pos))
            if cur.rowcount > 0:
                self._db.executemany('INSERT OR IGNORE INTO arch_deps (from_layer, to_layer) VALUES (?, ?)',
                                     [(layer['id'], d) for d in layer['depends_on']])
            for c in layer['components']:
                self._db.execute(
                    "INSERT OR IGNORE INTO arch_components (name, norm, layer, aliases, source, added_at)"
                    " VALUES (?, ?, ?, ?, 'seed', ?)",
                    (c['name'], normalize(c['name']), layer['id'], json.dumps(c['aliases']), now))
        self._db.commit()

    def arch_layers(self) -> list[dict]:
        rows = self._db.execute(
            'SELECT id, label, exposure, transversal, source FROM arch_layers ORDER BY position, rowid').fetchall()
        return [{'id': r[0], 'label': r[1], 'exposure': r[2], 'transversal': bool(r[3]), 'source': r[4]} for r in rows]

    def arch_deps(self) -> dict[str, list[str]]:
        deps: dict[str, list[str]] = {layer['id']: [] for layer in self.arch_layers()}
        for a, b in self._db.execute('SELECT from_layer, to_layer FROM arch_deps ORDER BY rowid'):
            if a in deps:
                deps[a].append(b)
        return deps

    def arch_components(self, include_disabled: bool = False) -> list[dict]:
        rows = self._db.execute(
            'SELECT id, name, norm, layer, aliases, source, disabled FROM arch_components'
            + ('' if include_disabled else ' WHERE disabled = 0') + ' ORDER BY id').fetchall()
        return [{'id': r[0], 'name': r[1], 'norm': r[2], 'layer': r[3], 'aliases': json.loads(r[4]),
                 'source': r[5], 'disabled': bool(r[6])} for r in rows]

    def arch_component_add(self, name: str, layer: str, aliases: list[str], added_by: str) -> str:
        """'ok' | 'revived' (composant de graine retiré, réactivé) | 'exists' | 'no_layer'."""
        if not self._arch_layer_exists(layer):
            return 'no_layer'
        row = self._arch_row(name)
        if row is not None:
            if not row[6]:
                return 'exists'
            self._db.execute('UPDATE arch_components SET disabled = 0, name = ?, layer = ?, aliases = ?, added_by = ?'
                             ' WHERE id = ?', (name, layer, json.dumps(aliases), added_by, row[0]))
            self._db.commit()
            return 'revived'
        self._db.execute(
            "INSERT INTO arch_components (name, norm, layer, aliases, source, added_by, added_at)"
            " VALUES (?, ?, ?, ?, 'bot', ?, ?)",
            (name, normalize(name), layer, json.dumps(aliases), added_by, datetime.now().astimezone().isoformat()))
        self._db.commit()
        return 'ok'

    def arch_component_edit(self, name: str, *, new_name: str | None = None, layer: str | None = None,
                            add_aliases: Iterable[str] = (), remove_aliases: Iterable[str] = ()) -> str:
        """'ok' | 'missing' | 'no_layer' | 'exists' (nom déjà pris) | 'too_many_aliases'."""
        row = self._arch_row(name)
        if row is None or row[6]:
            return 'missing'
        if layer is not None and not self._arch_layer_exists(layer):
            return 'no_layer'
        shown, norm = row[1], row[2]
        tombstone = None
        if new_name is not None:
            if normalize(new_name) == norm:
                shown = new_name  # changement de casse ou de ponctuation seul
            else:
                other = self._arch_row(new_name)
                if other is not None and not other[6]:
                    return 'exists'
                if other is not None:  # ancien nom d'un composant de graine renommé : on le libère
                    self._db.execute('DELETE FROM arch_components WHERE id = ?', (other[0],))
                shown, norm = new_name, normalize(new_name)
                if row[5] == 'seed':
                    tombstone = (row[1], row[2], row[3])
        drop = {normalize(a) for a in remove_aliases}
        aliases = [a for a in json.loads(row[4]) if normalize(a) not in drop]
        have = {normalize(a) for a in aliases}
        for a in add_aliases:
            if normalize(a) not in have:
                aliases.append(a)
                have.add(normalize(a))
        if len(aliases) > MAX_ALIASES:
            self._db.rollback()
            return 'too_many_aliases'
        self._db.execute('UPDATE arch_components SET name = ?, norm = ?, layer = ?, aliases = ? WHERE id = ?',
                         (shown, norm, layer or row[3], json.dumps(aliases), row[0]))
        if tombstone is not None:
            # la graine recréerait l'ancien nom à chaque cycle : une ligne désactivée l'en empêche
            self._db.execute(
                "INSERT OR IGNORE INTO arch_components (name, norm, layer, aliases, source, disabled, added_at)"
                " VALUES (?, ?, ?, '[]', 'seed', 1, ?)",
                (tombstone[0], tombstone[1], tombstone[2], datetime.now().astimezone().isoformat()))
        self._db.commit()
        return 'ok'

    def arch_component_remove(self, name: str) -> str:
        """'deleted' (ajout du bot) | 'disabled' (graine : ne revient pas à la re-graine) | 'missing'."""
        row = self._arch_row(name)
        if row is None or row[6]:
            return 'missing'
        if row[5] == 'seed':
            self._db.execute('UPDATE arch_components SET disabled = 1 WHERE id = ?', (row[0],))
            result = 'disabled'
        else:
            self._db.execute('DELETE FROM arch_components WHERE id = ?', (row[0],))
            result = 'deleted'
        self._db.commit()
        return result

    def arch_layer_add(self, layer_id: str, label: str, exposure: str) -> str:
        if self._arch_layer_exists(layer_id):
            return 'exists'
        pos = self._db.execute('SELECT COALESCE(MAX(position), -1) + 1 FROM arch_layers').fetchone()[0]
        self._db.execute("INSERT INTO arch_layers (id, label, exposure, transversal, source, position)"
                         " VALUES (?, ?, ?, 0, 'bot', ?)", (layer_id, label, exposure, pos))
        self._db.commit()
        return 'ok'

    def arch_layer_set(self, layer_id: str, *, exposure: str | None = None, transversal: bool | None = None) -> str:
        if not self._arch_layer_exists(layer_id):
            return 'missing'
        if exposure is not None:
            self._db.execute('UPDATE arch_layers SET exposure = ? WHERE id = ?', (exposure, layer_id))
        if transversal is not None:
            self._db.execute('UPDATE arch_layers SET transversal = ? WHERE id = ?', (int(transversal), layer_id))
        self._db.commit()
        return 'ok'

    def arch_dep_set(self, from_layer: str, to_layer: str, present: bool) -> str:
        """'ok' | 'missing' (couche inconnue) | 'cycle' (dépendance circulaire ou sur elle-même, rien n'est écrit)."""
        if not (self._arch_layer_exists(from_layer) and self._arch_layer_exists(to_layer)):
            return 'missing'
        if present:
            deps = self.arch_deps()
            deps[from_layer] = [*deps.get(from_layer, []), to_layer]
            if from_layer == to_layer or has_cycle(deps):
                return 'cycle'
            self._db.execute('INSERT OR IGNORE INTO arch_deps (from_layer, to_layer) VALUES (?, ?)',
                             (from_layer, to_layer))
        else:
            self._db.execute('DELETE FROM arch_deps WHERE from_layer = ? AND to_layer = ?', (from_layer, to_layer))
        self._db.commit()
        return 'ok'

    def arch_layer_remove(self, layer_id: str) -> str:
        """'ok' | 'missing' | 'populated' (composants actifs) | 'protected' (couche de graine : elle reviendrait)."""
        row = self._db.execute('SELECT source FROM arch_layers WHERE id = ?', (layer_id,)).fetchone()
        if row is None:
            return 'missing'
        if row[0] == 'seed':
            return 'protected'
        if self._db.execute('SELECT 1 FROM arch_components WHERE layer = ? AND disabled = 0', (layer_id,)).fetchone():
            return 'populated'
        self._db.execute('DELETE FROM arch_deps WHERE from_layer = ? OR to_layer = ?', (layer_id, layer_id))
        self._db.execute('DELETE FROM arch_layers WHERE id = ?', (layer_id,))
        self._db.commit()
        return 'ok'

    # --- v8 : journal des décisions ---

    def purge_decisions(self, days: int) -> int:
        cutoff = (datetime.now().astimezone() - timedelta(days=days)).isoformat()
        cur = self._db.execute('DELETE FROM item_decisions WHERE ts < ?', (cutoff,))
        self._db.commit()
        return cur.rowcount

    def decision_add(self, *, feed: str, action: str, code: str, item_hash: str = '', subject_id: int | None = None,
                     cves: Iterable[str] = (), title: str = '', detail: dict | None = None) -> None:
        cve_text = ',' + ','.join(sorted({c.upper() for c in cves})) + ',' if cves else ''
        self._db.execute(
            'INSERT INTO item_decisions (ts, feed, item_hash, subject_id, cves, title, action, code, detail)'
            ' VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (datetime.now().astimezone().isoformat(), feed, item_hash, subject_id, cve_text,
             ' '.join(title.split())[:120], action, code, json.dumps(detail or {})),
        )
        self._db.commit()

    def decisions_search(self, *, cve: str | None = None, action: str | None = None, feed: str | None = None,
                         since_hours: float | None = None, limit: int = 50) -> list[dict]:
        """Lignes du journal, les plus récentes d'abord, avec l'état actuel de leur sujet. Filtres exacts, jamais de SQL libre."""
        where, args = [], []
        if cve:
            where.append('d.cves LIKE ?')
            args.append(f'%,{cve.upper()},%')
        if action:
            where.append('d.action = ?')
            args.append(action)
        if feed:
            where.append('d.feed = ?')
            args.append(feed)
        if since_hours:
            where.append('d.ts >= ?')
            args.append((datetime.now().astimezone() - timedelta(hours=since_hours)).isoformat())
        sql = ('SELECT d.ts, d.feed, d.cves, d.title, d.action, d.code, d.detail, s.alerted_at, s.digested_at,'
               ' (SELECT COUNT(*) FROM digest_queue q WHERE q.subject_id = d.subject_id)'
               ' FROM item_decisions d LEFT JOIN subjects s ON s.id = d.subject_id'
               + (' WHERE ' + ' AND '.join(where) if where else '') + ' ORDER BY d.id DESC LIMIT ?')
        rows = self._db.execute(sql, [*args, max(1, min(int(limit), 50))]).fetchall()
        return [{'ts': r[0], 'feed': r[1], 'cves': [c for c in r[2].split(',') if c], 'title': r[3], 'action': r[4],
                 'code': r[5], 'detail': json.loads(r[6]), 'alerted_at': r[7], 'digested_at': r[8],
                 'in_queue': r[9] or 0} for r in rows]

    def decisions_summary(self, since_hours: float = 24) -> dict[str, int]:
        cutoff = (datetime.now().astimezone() - timedelta(hours=since_hours)).isoformat()
        return dict(self._db.execute(
            'SELECT action, COUNT(*) FROM item_decisions WHERE ts >= ? GROUP BY action', (cutoff,)).fetchall())

    def close(self) -> None:
        self._db.close()

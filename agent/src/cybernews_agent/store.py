import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from .report import ReviewVerdict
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


class Store:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path))
        self._db.execute('PRAGMA journal_mode=WAL')  # lecteurs concurrents (CLI watch + watcher)
        self._db.execute('PRAGMA busy_timeout=5000')
        self._db.executescript(_SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        # report_items v1 avait PK (report_id, link) → collapsait les vulnérabilités entre elles
        cols = [r[1] for r in self._db.execute('PRAGMA table_info(report_items)').fetchall()]
        if cols and 'kind' not in cols:
            self._db.execute('DROP TABLE report_items')
            self._db.executescript(_SCHEMA)
            self._db.commit()
        # migrations versionnées (meta.schema_version) ; v3 = whitelist technos + paused_until
        version = int(self.get_meta('schema_version') or 1)
        if version < 3 or True:  # v3 idempotent: exécuté à chaque ouverture, gated par IF NOT EXISTS / PRAGMA
            self._db.executescript(_SCHEMA_V3)
            fs_cols = [r[1] for r in self._db.execute('PRAGMA table_info(feed_state)').fetchall()]
            if 'paused_until' not in fs_cols:
                self._db.execute('ALTER TABLE feed_state ADD COLUMN paused_until TEXT')
            self._db.commit()
            self.set_meta('schema_version', '3')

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
            'SELECT etag, last_modified, last_success, consecutive_failures, disabled_until FROM feed_state WHERE feed = ?',
            (feed,),
        ).fetchone()
        if not row:
            return None
        return {'etag': row[0], 'last_modified': row[1], 'last_success': row[2],
                'consecutive_failures': row[3], 'disabled_until': row[4]}

    def feed_state_update(self, feed: str, *, etag=None, last_modified=None, last_success=None,
                          consecutive_failures=None, disabled_until=None) -> None:
        cur = self.feed_state(feed) or {}
        vals = [
            etag if etag is not None else cur.get('etag'),
            last_modified if last_modified is not None else cur.get('last_modified'),
            last_success if last_success is not None else cur.get('last_success'),
            consecutive_failures if consecutive_failures is not None else cur.get('consecutive_failures', 0),
            disabled_until if disabled_until is not None else cur.get('disabled_until'),
        ]
        self._db.execute(
            'INSERT INTO feed_state (feed, etag, last_modified, last_success, consecutive_failures, disabled_until) '
            'VALUES (?, ?, ?, ?, ?, ?) '
            'ON CONFLICT(feed) DO UPDATE SET etag = ?, last_modified = ?, last_success = ?, consecutive_failures = ?, disabled_until = ?',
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

    def watchlist_remove(self, norm: str) -> bool:
        cur = self._db.execute('DELETE FROM tech_whitelist WHERE norm = ?', (norm,))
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

    def close(self) -> None:
        self._db.close()

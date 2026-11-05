import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .report import ReviewVerdict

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
"""


class Store:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path))
        self._db.executescript(_SCHEMA)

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
    ) -> None:
        self._db.execute(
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

    def record_run(self, started_at: datetime, ok: bool, error: str | None, tokens: int) -> None:
        self._db.execute(
            'INSERT INTO runs (started_at, ok, error, tokens) VALUES (?, ?, ?, ?)',
            (started_at.isoformat(), int(ok), error, tokens),
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()

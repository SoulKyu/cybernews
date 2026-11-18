"""SQLite : idempotence des webhooks (mid), historique de conversation par thread (JSON pydantic-ai),
audit des actions mutantes. Un seul fichier state.db sur le PVC (1 replica RWO).
"""

import json
import sqlite3
import time
from pathlib import Path

from pydantic_ai.messages import ModelMessagesTypeAdapter

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS seen_mids (
  mid TEXT PRIMARY KEY,
  seen_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  user_name TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
  thread_id TEXT PRIMARY KEY,
  history_json TEXT NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  sender_id TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_seen_at ON seen_mids(seen_at);
"""


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA foreign_keys=ON')
        with self.db:
            self.db.executescript(_SCHEMA)
            row = self.db.execute('SELECT value FROM meta WHERE key="schema_version"').fetchone()
            if row is None:
                self.db.execute('INSERT INTO meta VALUES ("schema_version", ?)', (str(SCHEMA_VERSION),))

    def close(self) -> None:
        self.db.close()

    # ---------- idempotence webhook ----------

    def seen_mid(self, mid: str) -> bool:
        return self.db.execute('SELECT 1 FROM seen_mids WHERE mid=?', (mid,)).fetchone() is not None

    def mark_mid(self, mid: str, now: float | None = None) -> bool:
        """True si nouveau (inséré), False si doublon."""
        try:
            with self.db:
                self.db.execute('INSERT INTO seen_mids VALUES (?, ?)', (mid, now or time.time()))
            return True
        except sqlite3.IntegrityError:
            return False

    # ---------- sessions web (seule l'empreinte SHA-256 du jeton est stockée) ----------

    def create_session(self, token_hash: str, user_id: str, user_name: str, expires_at: float) -> None:
        with self.db:
            self.db.execute('INSERT INTO sessions VALUES (?, ?, ?, ?)', (token_hash, user_id, user_name, expires_at))

    def get_session(self, token_hash: str, now: float | None = None) -> tuple[str, str] | None:
        """(user_id, user_name) si la session existe et n'a pas expiré."""
        row = self.db.execute('SELECT user_id, user_name FROM sessions WHERE token_hash=? AND expires_at > ?',
                              (token_hash, now or time.time())).fetchone()
        return (row['user_id'], row['user_name']) if row else None

    def delete_session(self, token_hash: str) -> None:
        with self.db:
            self.db.execute('DELETE FROM sessions WHERE token_hash=?', (token_hash,))

    def delete_user_sessions(self, user_name: str) -> int:
        """Ferme toutes les sessions d'un identifiant (insensible à la casse) ; rend le nombre fermé."""
        with self.db:
            return self.db.execute('DELETE FROM sessions WHERE lower(user_name)=lower(?)', (user_name,)).rowcount

    # ---------- conversations ----------

    def load_history(self, thread_id: str) -> list:
        row = self.db.execute('SELECT history_json FROM conversations WHERE thread_id=?', (thread_id,)).fetchone()
        if not row:
            return []
        try:
            return ModelMessagesTypeAdapter.validate_python(json.loads(row['history_json']))
        except Exception:
            return []  # historique illisible : on repart à zéro plutôt que de planter

    def save_history(self, thread_id: str, messages: list, now: float | None = None) -> None:
        payload = json.dumps(ModelMessagesTypeAdapter.dump_python(messages, mode='json'))
        with self.db:
            self.db.execute(
                'INSERT INTO conversations (thread_id, history_json, updated_at) VALUES (?, ?, ?) '
                'ON CONFLICT(thread_id) DO UPDATE SET history_json=excluded.history_json, updated_at=excluded.updated_at',
                (thread_id, payload, now or time.time()),
            )

    # ---------- audit ----------

    def audit(self, sender_id: str, action: str, detail: str, now: float | None = None) -> None:
        with self.db:
            self.db.execute('INSERT INTO audit (ts, sender_id, action, detail) VALUES (?, ?, ?, ?)',
                            (now or time.time(), sender_id, action, detail[:2000]))

    # ---------- meta (compteurs persistants, ex. budget tokens/jour) ----------

    def get_meta(self, key: str) -> str | None:
        row = self.db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return row['value'] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.db:
            self.db.execute('INSERT INTO meta VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                            (key, value))

    # ---------- purge ----------

    def purge(self, retention_days: int, audit_retention_days: int = 0, now: float | None = None) -> None:
        """Supprime mids/conversations/audit au-delà de leur rétention respective (0 = jamais)."""
        now = now or time.time()
        with self.db:
            self.db.execute('DELETE FROM sessions WHERE expires_at <= ?', (now,))
            if retention_days > 0:
                cutoff = now - retention_days * 86400
                self.db.execute('DELETE FROM seen_mids WHERE seen_at < ?', (cutoff,))
                self.db.execute('DELETE FROM conversations WHERE updated_at < ?', (cutoff,))
            if audit_retention_days > 0:
                self.db.execute('DELETE FROM audit WHERE ts < ?', (now - audit_retention_days * 86400,))
                # compteurs de tokens journaliers (meta llm_tokens:YYYY-MM-DD) : même rétention
                cutoff_day = time.strftime('%Y-%m-%d', time.localtime(now - audit_retention_days * 86400))
                self.db.execute("DELETE FROM meta WHERE key LIKE 'llm_tokens:%' AND key < ?",
                                (f'llm_tokens:{cutoff_day}',))

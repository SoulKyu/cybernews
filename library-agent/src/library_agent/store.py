"""SQLite : sessions web (empreinte du jeton), historique de conversation par thread (JSON pydantic-ai),
audit des actions mutantes, demandes à suivre. Un seul fichier state.db sur le PVC (1 replica RWO).
"""

import json
import sqlite3
import time
from pathlib import Path

from pydantic_ai.messages import ModelMessagesTypeAdapter

from .followup import FollowRef

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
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
CREATE TABLE IF NOT EXISTS followups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id TEXT NOT NULL,
  user_name TEXT NOT NULL,
  created_at REAL NOT NULL,
  label TEXT NOT NULL,
  ref_json TEXT NOT NULL,
  done_at REAL
);
"""
FOLLOWUP_DAYS = 14  # au-delà, une demande qui n'aboutit pas n'est plus montrée
QUIET_ACTIONS = ('login', 'message', 'reset')  # absents de la vue de l'administrateur (le texte des messages reste privé)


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
        wanted = user_name.lower()  # en Python : lower() de SQLite ne connaît que l'ASCII (« Éloïse »)
        with self.db:
            hashes = [(row['token_hash'],) for row in self.db.execute('SELECT token_hash, user_name FROM sessions')
                      if row['user_name'].lower() == wanted]
            self.db.executemany('DELETE FROM sessions WHERE token_hash=?', hashes)
        return len(hashes)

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

    def delete_history(self, thread_id: str) -> None:
        with self.db:
            self.db.execute('DELETE FROM conversations WHERE thread_id=?', (thread_id,))

    # ---------- audit ----------

    def audit(self, sender_id: str, action: str, detail: str, now: float | None = None) -> None:
        with self.db:
            self.db.execute('INSERT INTO audit (ts, sender_id, action, detail) VALUES (?, ?, ?, ?)',
                            (now or time.time(), sender_id, action, detail[:2000]))

    # ---------- demandes à suivre (followup.py dit où elles en sont) ----------

    def add_followup(self, thread_id: str, user_name: str, label: str, ref: FollowRef, now: float | None = None) -> None:
        """Une demande par titre et par personne : la refaire repart de maintenant."""
        ref_json = json.dumps(ref, sort_keys=True)
        with self.db:
            self.db.execute('DELETE FROM followups WHERE thread_id=? AND ref_json=? AND done_at IS NULL', (thread_id, ref_json))
            self.db.execute('INSERT INTO followups (thread_id, user_name, created_at, label, ref_json) VALUES (?, ?, ?, ?, ?)',
                            (thread_id, user_name, now or time.time(), label[:200], ref_json))

    def open_followups(self, thread_id: str | None = None, now: float | None = None) -> list[dict]:
        """Demandes pas encore arrivées, les plus récentes d'abord ; celles de tout le monde si thread_id est None."""
        cutoff = (now or time.time()) - FOLLOWUP_DAYS * 86400
        rows = self.db.execute(
            'SELECT id, user_name, created_at, label, ref_json FROM followups WHERE done_at IS NULL AND created_at > ? '
            'AND (? IS NULL OR thread_id = ?) ORDER BY created_at DESC LIMIT ?',
            (cutoff, thread_id, thread_id, 8 if thread_id else 50)).fetchall()
        return [{**dict(row), 'ref': json.loads(row['ref_json'])} for row in rows]

    def close_followup(self, followup_id: int, now: float | None = None) -> None:
        with self.db:
            self.db.execute('UPDATE followups SET done_at=? WHERE id=?', (now or time.time(), followup_id))

    # ---------- vue de l'administrateur ----------

    def admin_overview(self, now: float | None = None) -> dict:
        """Qui utilise l'assistant, ce qui a été signalé et fait, ce qui est attendu, et ce que ça consomme."""
        now = now or time.time()
        marks = ','.join('?' * len(QUIET_ACTIONS))
        people = self.db.execute(
            "SELECT sender_id AS name, SUM(action='message') AS messages, SUM(action='signalement') AS reports, "
            f"SUM(action NOT IN ('signalement', 'denied', {marks})) AS actions, MAX(ts) AS last FROM audit "
            'WHERE ts > ? GROUP BY sender_id ORDER BY last DESC', (*QUIET_ACTIONS, now - 30 * 86400)).fetchall()
        events = self.db.execute(
            f'SELECT ts, sender_id AS name, action, substr(detail, 1, 240) AS detail FROM audit '
            f'WHERE action NOT IN ({marks}) ORDER BY ts DESC LIMIT 40', QUIET_ACTIONS).fetchall()
        tokens = self.db.execute("SELECT substr(key, 12) AS day, value AS tokens FROM meta WHERE key LIKE 'llm_tokens:%' "
                                 'ORDER BY key DESC LIMIT 14').fetchall()
        return {'people': [dict(r) for r in people], 'events': [dict(r) for r in events],
                'tokens': [dict(r) for r in tokens],
                'pending': [{'name': f['user_name'], 'label': f['label'], 'since': f['created_at']}
                            for f in self.open_followups(now=now)]}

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
        """Supprime sessions expirées, et conversations/audit au-delà de leur rétention (0 = jamais)."""
        now = now or time.time()
        with self.db:
            self.db.execute('DELETE FROM sessions WHERE expires_at <= ?', (now,))
            self.db.execute('DELETE FROM followups WHERE created_at < ?', (now - 30 * 86400,))
            if retention_days > 0:
                cutoff = now - retention_days * 86400
                self.db.execute('DELETE FROM conversations WHERE updated_at < ?', (cutoff,))
            if audit_retention_days > 0:
                self.db.execute('DELETE FROM audit WHERE ts < ?', (now - audit_retention_days * 86400,))
                # compteurs de tokens journaliers (meta llm_tokens:YYYY-MM-DD) : même rétention
                cutoff_day = time.strftime('%Y-%m-%d', time.localtime(now - audit_retention_days * 86400))
                self.db.execute("DELETE FROM meta WHERE key LIKE 'llm_tokens:%' AND key < ?",
                                (f'llm_tokens:{cutoff_day}',))

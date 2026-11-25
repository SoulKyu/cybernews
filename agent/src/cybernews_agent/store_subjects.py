"""Store v6 + v8 : sujets (résolution CVE/avis), file du digest et journal des décisions.

Mixin de store.Store : attend self._db (sqlite3.Connection ouverte par Store.__init__).
"""

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Iterable, TypedDict

from .intel.subjects import NO_CVE_TTL_DAYS, Subject
from .intel.watchlist import normalize


class QueuePayload(TypedDict):
    """Payload de la file du digest, sérialisé en JSON dans queue_items.item.

    Écrit par pipeline._queue_payload, relu par digest._scored : une seule définition des deux côtés du seam.
    """
    title: str
    link: str
    guid: str
    published: str
    summary: str
    published_ts: float
    score: float
    cves: list[str]
    watch_tags: list[str]
    kind: str


class SubjectStoreMixin:
    _db: sqlite3.Connection  # contrat d'hôte : fourni par store.Store.__init__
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
        """Rattache un élément à un sujet, en le créant si besoin : par CVE (fusion transitive) sinon par clé de repli.

        Écrit en base : crée le sujet s'il n'existe pas, met à jour son état (collant, OU/max), et un sujet sans
        CVE expiré est renommé (#id) puis recréé. `state` = (KEV, palier d'EPSS, correctif) ; `state_changed`
        n'est vrai que si l'état AUGMENTE : une panne EPSS ou un article sans mot « patch » ne crée pas de mise à jour.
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


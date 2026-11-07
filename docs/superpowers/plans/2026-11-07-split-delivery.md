# Livraison scindée (alerte critique + digest quotidien + dédup par sujet) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** En mode `DELIVERY_MODE=split`, ne poster en temps quasi réel que les sujets exploités activement, regrouper tout le reste dans un digest quotidien à 08:00 Europe/Paris, et ne jamais publier deux fois le même sujet.

**Architecture:** Un module pur `subjects.py` (clé de sujet, hash d'état, décision) et trois tables SQLite (schéma v6) donnent la déduplication. `process_feed` route chaque élément (alerte / file du digest / ignoré) sans appel LLM ; les alertes passent par le chemin d'analyse existant, extrait dans `finalize_report`. Un `run_digest` analyse la file une fois par jour. `DELIVERY_MODE=legacy` (défaut) laisse le comportement actuel strictement inchangé.

**Tech Stack:** Python 3.12, pydantic-ai, pydantic-settings, SQLite, discord webhook (httpx), pytest + respx, Helm.

**Spec:** `docs/superpowers/specs/2026-11-07-split-delivery-design.md`

## Global Constraints

- `DELIVERY_MODE` vaut `legacy` par défaut ; en `legacy`, les golden files et tous les tests existants restent identiques.
- Schéma SQLite v6 **additif** uniquement (`subjects`, `subject_cves`, `digest_queue`) : l'image précédente doit lire la base telle quelle. `meta.schema_version` passe à `'6'`.
- Critère d'alerte : `is_kev_or_itw` (KEV ou texte « exploité dans la nature »), périmètre ou non. Seul `ALERT_CRITERION=exploited` existe.
- Digest : 08:00, fuseau `Europe/Paris`, au plus un par jour calendaire local, jamais de message si la file est vide.
- Un sujet est alerté au plus une fois ; un sujet publié qui devient critique donne une alerte unique `escalade` ; les mises à jour non matérielles sont ignorées.
- 1 replica, stratégie `Recreate`, pas de nouvelle dépendance.
- `subjects.py` **n'importe pas** `triage` ni `feeds` (cycle : `store` → `subjects` → `triage` → `feeds` → `store`).
- Commandes de test : `cd agent && uv run --no-sync pytest -q` (la CI est le banc d'essai : pas de PyPI dans la sandbox de l'agent).
- Messages Discord : texte DS-C existant ; chaque message ≤ 2000 unités UTF-16 (déjà garanti par `build_text_messages`).

## Écarts assumés par rapport au spec

- La table `subject_items` du spec n'est pas créée : `digest_queue` (qui porte `item_hash`, `feed` et l'élément) suffit.
- Un **rapport d'alerte par flux et par cycle** (contenant tous les nouveaux sujets critiques de ce flux), pas un message par sujet : réutilise l'analyse existante sans la dupliquer.
- En mode `split`, `WHITELIST_MODE` n'est plus un filtre : le périmètre sert uniquement au tag 🎯 et à l'ordre du digest.
- « Correctif disponible » est détecté par mots-clés dans le texte du flux (`has_patch_hint`), avant tout LLM.

## Review Focus

- Élément au titre vide ou sans CVE : ne doit jamais fusionner avec d'autres éléments sans titre (clé `item:<hash>`). Test en Task 1.
- Fusion transitive de sujets (un article cite CVE-A et CVE-B qui avaient deux sujets) : garde le plus ancien `alerted_at`, ne perd aucune ligne de file. Test en Task 2.
- Même CVE critique dans deux flux au même cycle : une seule alerte. Test en Task 4.
- Échec de livraison Discord d'une alerte : le sujet n'est pas marqué alerté, l'alerte repart au cycle suivant. Test en Task 4.
- Pod arrêté à 08:00 : le digest manqué part au premier cycle après redémarrage ; file de 500 éléments : analyse plafonnée à `digest_max_items`, le reste en lignes. Tests en Tasks 5 et 6.

## File Structure

| Fichier | Responsabilité |
|---|---|
| `agent/src/cybernews_agent/subjects.py` (nouveau) | `Subject`, `title_key`, `has_patch_hint`, `state_hash`, `decide` : pur, sans I/O |
| `agent/src/cybernews_agent/store.py` | schéma v6, `subject_*`, `queue_*` |
| `agent/src/cybernews_agent/pipeline.py` | `finalize_report` (extrait), `load_watch_rules`, `_route_split`, branchement dans `process_feed` et `run_once` |
| `agent/src/cybernews_agent/digest.py` (nouveau) | `run_digest`, `digest_due`, `maybe_run_digest` |
| `agent/src/cybernews_agent/watcher.py` | appel de `maybe_run_digest` après `run_once` |
| `agent/src/cybernews_agent/report.py` | champ `alert_kind` de `FeedReport` |
| `agent/src/cybernews_agent/discord.py` | en-tête selon `alert_kind` |
| `agent/src/cybernews_agent/config.py`, `metrics.py`, `helm/…`, `README.md` | réglages, métriques, déploiement, doc |
| `agent/tests/test_subjects.py`, `test_split_delivery.py`, `test_digest.py` (nouveaux) | tests |

---

### Task 1: Logique pure des sujets (`subjects.py`)

**Files:**
- Create: `agent/src/cybernews_agent/subjects.py`
- Test: `agent/tests/test_subjects.py`

**Interfaces:**
- Produces:
  - `@dataclass Subject(id: int, key: str, title: str, state_hash: str, alerted_at: str | None, digested_at: str | None, is_new: bool = False, state_changed: bool = False)`
  - `title_key(title: str, item_hash: str) -> str`
  - `has_patch_hint(text: str) -> bool`
  - `state_hash(*, kev: bool, epss: float, patch_hint: bool, epss_delta: float) -> str`
  - `decide(subject: Subject, critical: bool) -> str` renvoie `'alert' | 'escalade' | 'queue' | 'ignore'`

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_subjects.py
from cybernews_agent.subjects import Subject, decide, has_patch_hint, state_hash, title_key


def subj(**kw) -> Subject:
    base = dict(id=1, key='CVE-2026-1', title='t', state_hash='k0e0p0', alerted_at=None, digested_at=None)
    base.update(kw)
    return Subject(**base)


def test_title_key_stable_and_punctuation_insensitive():
    assert title_key('Foo: Bar!', 'h1') == title_key('foo  bar', 'h2')
    assert title_key('Foo', 'h1').startswith('title:')


def test_title_key_empty_title_never_merges():
    assert title_key('', 'h1') == 'item:h1'
    assert title_key('!!!', 'h2') == 'item:h2'
    assert title_key('', 'h1') != title_key('', 'h2')


def test_has_patch_hint():
    assert has_patch_hint('Fixed in 7.4.5')
    assert has_patch_hint('Un correctif est disponible')
    assert not has_patch_hint('No fix yet')


def test_state_hash_changes_on_kev_epss_bucket_or_patch():
    base = state_hash(kev=False, epss=0.05, patch_hint=False, epss_delta=0.2)
    assert base == state_hash(kev=False, epss=0.15, patch_hint=False, epss_delta=0.2)  # même palier
    assert base != state_hash(kev=True, epss=0.05, patch_hint=False, epss_delta=0.2)
    assert base != state_hash(kev=False, epss=0.25, patch_hint=False, epss_delta=0.2)
    assert base != state_hash(kev=False, epss=0.05, patch_hint=True, epss_delta=0.2)


def test_decide_critical():
    assert decide(subj(is_new=True), True) == 'alert'
    assert decide(subj(alerted_at='x'), True) == 'ignore'            # déjà alerté
    assert decide(subj(digested_at='x'), True) == 'escalade'         # publié au digest, devient critique
    assert decide(subj(), True) == 'alert'                           # en file, jamais publié


def test_decide_non_critical():
    assert decide(subj(is_new=True), False) == 'queue'
    assert decide(subj(), False) == 'queue'                          # en file, pas encore publié : ajoute la source
    assert decide(subj(digested_at='x'), False) == 'ignore'          # publié, rien de matériel
    assert decide(subj(digested_at='x', state_changed=True), False) == 'queue'
    assert decide(subj(alerted_at='x', state_changed=True), False) == 'queue'
    assert decide(subj(alerted_at='x'), False) == 'ignore'
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd agent && uv run --no-sync pytest tests/test_subjects.py -q`
Expected: FAIL (`ModuleNotFoundError: cybernews_agent.subjects`)

- [ ] **Step 3: Write minimal implementation**

```python
# agent/src/cybernews_agent/subjects.py
"""Sous-projet A : sujets, déduplication et décision d'acheminement. Pur, sans I/O.

Ne pas importer triage/feeds ici : store importe ce module, et triage → feeds → store (cycle).
"""

import hashlib
import re
import unicodedata
from dataclasses import dataclass

PATCH_HINTS = ('patch', 'fixed in', 'security update', 'correctif', 'mise à jour de sécurité')


@dataclass
class Subject:
    id: int
    key: str
    title: str
    state_hash: str
    alerted_at: str | None
    digested_at: str | None
    is_new: bool = False
    state_changed: bool = False


def _norm(title: str) -> str:  # même normalisation que triage.normalize_title (dupliquée : cycle d'imports)
    t = unicodedata.normalize('NFKD', title.lower())
    return re.sub(r'[^a-z0-9]+', ' ', t).strip()


def title_key(title: str, item_hash: str) -> str:
    """Clé de sujet sans CVE. Titre vide après normalisation : clé propre à l'élément (jamais de fusion)."""
    norm = _norm(title)
    if not norm:
        return f'item:{item_hash}'
    return 'title:' + hashlib.sha256(norm.encode()).hexdigest()[:16]


def has_patch_hint(text: str) -> bool:
    low = text.lower()
    return any(h in low for h in PATCH_HINTS)


def state_hash(*, kev: bool, epss: float, patch_hint: bool, epss_delta: float) -> str:
    """Signature de l'état « matériel » d'un sujet : KEV, palier d'EPSS (pas de `epss_delta`), correctif."""
    bucket = int(epss / epss_delta) if epss_delta > 0 else 0
    return f'k{int(kev)}e{bucket}p{int(patch_hint)}'


def decide(subject: Subject, critical: bool) -> str:
    """'alert' | 'escalade' | 'queue' | 'ignore' pour un élément rattaché à `subject`."""
    if critical:
        if subject.alerted_at:
            return 'ignore'
        return 'escalade' if subject.digested_at else 'alert'
    if subject.is_new:
        return 'queue'
    if not subject.alerted_at and not subject.digested_at:
        return 'queue'  # encore en file : on ajoute la source, le digest regroupe par sujet
    return 'queue' if subject.state_changed else 'ignore'
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd agent && uv run --no-sync pytest tests/test_subjects.py -q`
Expected: PASS (6 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/src/cybernews_agent/subjects.py agent/tests/test_subjects.py
git commit -m "feat(subjects): clé de sujet, hash d'état et décision d'acheminement (pur)"
```

---

### Task 2: Schéma v6 et persistance des sujets et de la file

**Files:**
- Modify: `agent/src/cybernews_agent/store.py` (imports, `_SCHEMA_V6`, `_migrate`, nouvelles méthodes)
- Modify: `agent/tests/test_store.py:48`, `agent/tests/test_whitelist.py:174,180,186` (attendre `'6'`)
- Test: `agent/tests/test_subjects.py` (ajouts)

**Interfaces:**
- Consumes: `Subject` (Task 1)
- Produces (méthodes de `Store`) :
  - `subject_resolve(self, cves: list[str], key_fallback: str, title: str, state_hash: str) -> Subject`
  - `subject_mark_alerted(self, ids: Iterable[int]) -> None` (supprime aussi leurs lignes de `digest_queue`)
  - `subject_mark_digested(self, ids: Iterable[int]) -> None`
  - `queue_add(self, subject_id: int, item_hash: str, feed: str, item: dict) -> None`
  - `queue_all(self) -> list[dict]` (clés : `id, subject_id, item_hash, feed, item` (dict), `queued_at`)
  - `queue_clear(self, ids: Iterable[int]) -> None`

- [ ] **Step 1: Write the failing tests** (ajouter à `agent/tests/test_subjects.py`)

```python
from cybernews_agent.store import Store


def make_store(tmp_path):
    return Store(tmp_path / 'state.db')


def test_resolve_new_then_same_cve_across_feeds(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k0e0p0')
    assert a.is_new and not a.state_changed
    b = st.subject_resolve(['cve-2026-1'], 'title:y', 'T2', 'k0e0p0')  # casse ignorée, autre titre
    assert b.id == a.id and not b.is_new and not b.state_changed


def test_resolve_state_change_flag_then_stable(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k0e0p0')
    b = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k1e0p0')
    assert b.state_changed
    c = st.subject_resolve(['CVE-2026-1'], 'title:x', 'T', 'k1e0p0')
    assert not c.state_changed and c.id == a.id


def test_resolve_without_cve_uses_fallback_key(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve([], 'title:abc', 'T', 'k0e0p0')
    b = st.subject_resolve([], 'title:abc', 'T', 'k0e0p0')
    c = st.subject_resolve([], 'item:h9', 'U', 'k0e0p0')
    assert a.id == b.id != c.id


def test_resolve_transitive_merge_keeps_earliest_alert_and_queue(tmp_path):
    st = make_store(tmp_path)
    a = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0')
    b = st.subject_resolve(['CVE-2026-2'], 'title:b', 'B', 'k0e0p0')
    st.queue_add(b.id, 'h-b', 'feed2', {'title': 'B'})
    st.subject_mark_digested([b.id])
    st.queue_add(b.id, 'h-b2', 'feed2', {'title': 'B2'})
    merged = st.subject_resolve(['CVE-2026-1', 'CVE-2026-2'], 'title:c', 'C', 'k0e0p0')
    assert merged.id == a.id                      # plus petit id conservé
    assert merged.digested_at is not None         # l'historique de publication de B n'est pas perdu
    assert [r['subject_id'] for r in st.queue_all()] == [a.id]
    assert st.subject_resolve(['CVE-2026-2'], 'title:z', 'Z', 'k0e0p0').id == a.id


def test_mark_alerted_removes_queue_rows(tmp_path):
    st = make_store(tmp_path)
    s = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0')
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    st.subject_mark_alerted([s.id])
    assert st.queue_all() == []
    assert st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0').alerted_at is not None


def test_queue_add_is_idempotent_and_clear(tmp_path):
    st = make_store(tmp_path)
    s = st.subject_resolve(['CVE-2026-1'], 'title:a', 'A', 'k0e0p0')
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    st.queue_add(s.id, 'h1', 'f', {'title': 'A'})
    rows = st.queue_all()
    assert len(rows) == 1 and rows[0]['item'] == {'title': 'A'}
    st.queue_clear([rows[0]['id']])
    assert st.queue_all() == []
```

- [ ] **Step 2: Run to verify failure**

Run: `cd agent && uv run --no-sync pytest tests/test_subjects.py -q`
Expected: FAIL (`AttributeError: 'Store' object has no attribute 'subject_resolve'`)

- [ ] **Step 3: Implement in `store.py`**

3a. Imports (haut du fichier) : ajouter `from .subjects import Subject`.

3b. Après `_SCHEMA_V5` ajouter :

```python
# v6 : livraison scindée — sujets dédupliqués (une ligne par CVE → sujet) et file du digest quotidien
_SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS subjects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_change TEXT NOT NULL,
    state_hash TEXT NOT NULL DEFAULT '',
    alerted_at TEXT,
    digested_at TEXT
);
CREATE TABLE IF NOT EXISTS subject_cves (
    cve TEXT PRIMARY KEY,
    subject_id INTEGER NOT NULL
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
```

3c. Dans `_migrate`, après `self._db.executescript(_SCHEMA_V5)` : `self._db.executescript(_SCHEMA_V6)`. Remplacer le bloc de version final par :

```python
        if int(self.get_meta('schema_version') or 1) < 6:
            self.set_meta('schema_version', '6')  # v3 whitelist · v4 bot · v5 Q&A en thread · v6 sujets + file du digest
```

3d. Ajouter avant `close()` :

```python
    # --- v6 : sujets + file du digest ---

    def _subject(self, sid: int, *, is_new: bool = False, state_changed: bool = False) -> Subject:
        r = self._db.execute(
            'SELECT id, key, title, state_hash, alerted_at, digested_at FROM subjects WHERE id = ?', (sid,)
        ).fetchone()
        return Subject(*r, is_new=is_new, state_changed=state_changed)

    def subject_resolve(self, cves: list[str], key_fallback: str, title: str, state_hash: str) -> Subject:
        """Rattache un élément à un sujet : par CVE (fusion transitive) sinon par clé de repli."""
        now = datetime.now().astimezone().isoformat()
        cves = sorted({c.upper() for c in cves})
        if cves:
            marks = ','.join('?' * len(cves))
            ids = sorted({r[0] for r in self._db.execute(
                f'SELECT subject_id FROM subject_cves WHERE cve IN ({marks})', cves)})
        else:
            row = self._db.execute('SELECT id FROM subjects WHERE key = ?', (key_fallback,)).fetchone()
            ids = [row[0]] if row else []
        if not ids:
            cur = self._db.execute(
                'INSERT INTO subjects (key, title, first_seen, last_change, state_hash) VALUES (?, ?, ?, ?, ?)',
                (cves[0] if cves else key_fallback, title, now, now, state_hash),
            )
            sid = cur.lastrowid
            self._db.executemany('INSERT OR IGNORE INTO subject_cves (cve, subject_id) VALUES (?, ?)',
                                 [(c, sid) for c in cves])
            self._db.commit()
            return self._subject(sid, is_new=True)
        sid = ids[0]
        for other in ids[1:]:  # fusion : l'historique de publication le plus ancien est conservé
            o = self._subject(other)
            cur_s = self._subject(sid)
            alerted = min(filter(None, [cur_s.alerted_at, o.alerted_at]), default=None)
            digested = min(filter(None, [cur_s.digested_at, o.digested_at]), default=None)
            self._db.execute('UPDATE subjects SET alerted_at = ?, digested_at = ? WHERE id = ?',
                             (alerted, digested, sid))
            self._db.execute('UPDATE subject_cves SET subject_id = ? WHERE subject_id = ?', (sid, other))
            self._db.execute('UPDATE OR IGNORE digest_queue SET subject_id = ? WHERE subject_id = ?', (sid, other))
            self._db.execute('DELETE FROM digest_queue WHERE subject_id = ?', (other,))  # doublons restants
            self._db.execute('DELETE FROM subjects WHERE id = ?', (other,))
        self._db.executemany('INSERT OR IGNORE INTO subject_cves (cve, subject_id) VALUES (?, ?)',
                             [(c, sid) for c in cves])
        prev = self._db.execute('SELECT state_hash FROM subjects WHERE id = ?', (sid,)).fetchone()[0]
        changed = prev != state_hash
        if changed:
            self._db.execute('UPDATE subjects SET state_hash = ?, last_change = ? WHERE id = ?',
                             (state_hash, now, sid))
        self._db.commit()
        return self._subject(sid, state_changed=changed)

    def subject_mark_alerted(self, ids: Iterable[int]) -> None:
        ids = list(ids)
        if not ids:
            return
        now = datetime.now().astimezone().isoformat()
        marks = ','.join('?' * len(ids))
        self._db.execute(f'UPDATE subjects SET alerted_at = ? WHERE id IN ({marks})', [now, *ids])
        self._db.execute(f'DELETE FROM digest_queue WHERE subject_id IN ({marks})', ids)  # pas de doublon au digest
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
```

3e. Tests existants : remplacer `'5'` par `'6'` dans `tests/test_store.py:48` et `tests/test_whitelist.py:174,180,186`.

- [ ] **Step 4: Run to verify pass**

Run: `cd agent && uv run --no-sync pytest tests/test_subjects.py tests/test_store.py tests/test_whitelist.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/src/cybernews_agent/store.py agent/tests
git commit -m "feat(store): schéma v6 — sujets dédupliqués et file du digest"
```

---

### Task 3: Extraire `finalize_report` et `load_watch_rules` (refactor pur)

**Files:**
- Modify: `agent/src/cybernews_agent/pipeline.py` (`process_feed` fin de fonction, `run_once` début)
- Modify: `agent/src/cybernews_agent/report.py` (champ `alert_kind`)
- Modify: `agent/src/cybernews_agent/discord.py` (en-tête)
- Test: `agent/tests/test_report.py` ou `test_discord.py` (en-tête)

**Interfaces:**
- Produces:
  - `FeedReport.alert_kind: str = ''` (`''|'alert'|'escalade'|'digest'`)
  - `async def finalize_report(feed: FeedConfig, top: list[ScoredItem], digest: list[ScoredItem], settings: Settings, store: Store, client: httpx.AsyncClient, models: dict[str, Model], *, epss_map: dict[str, float], run_ctx: dict, rules: list, alert_kind: str = '', extra_changes: list[Change] | None = None) -> tuple[FeedReport, Path, int]`
  - `def load_watch_rules(settings: Settings, store: Store) -> list` (compile les règles whitelist ; `[]` si désactivée)

Cette tâche ne change aucun comportement : la suite de tests existante est le filet de sécurité.

- [ ] **Step 1: Write the failing test** (en-tête Discord selon `alert_kind`, `agent/tests/test_discord.py`)

Repérer la fabrique de rapport déjà utilisée dans ce fichier (`grep -n "def .*report" agent/tests/test_discord.py`) et l'utiliser ci-dessous sous le nom `make_report` :

```python
def test_header_reflects_alert_kind():
    from cybernews_agent.discord import build_text_messages

    base = make_report()  # fabrique existante du fichier, 1 CVE sans watch_tags
    assert build_text_messages(base)[0].startswith('🛡️ **Veille CTI')
    for kind, marker in [('alert', '🚨 **ALERTE CTI**'), ('escalade', '⬆️ **ESCALADE CTI**'), ('digest', '📰 **Digest CTI**')]:
        r = base.model_copy(update={'alert_kind': kind})
        assert build_text_messages(r)[0].startswith(marker)
    alert = base.model_copy(update={'alert_kind': 'alert'})
    assert 'hors périmètre' in build_text_messages(alert)[0]  # aucune CVE taguée → mention explicite
```

- [ ] **Step 2: Run to verify failure**

Run: `cd agent && uv run --no-sync pytest tests/test_discord.py -q -k header_reflects`
Expected: FAIL (`alert_kind` inconnu)

- [ ] **Step 3: Implement**

3a. `report.py`, dans `FeedReport`, après `watch_tags` :

```python
    # Livraison scindée : '' (legacy) | 'alert' | 'escalade' | 'digest' — pilote l'en-tête Discord
    alert_kind: str = ''
```

3b. `discord.py`, dans `build_text_messages`, remplacer la ligne `header = f'🛡️ **Veille CTI — …` et le bloc `n_watch` par :

```python
    title = {'alert': '🚨 **ALERTE CTI**', 'escalade': '⬆️ **ESCALADE CTI**',
             'digest': '📰 **Digest CTI**'}.get(report.alert_kind, '🛡️ **Veille CTI**')
    header = f'{title} — {md_escape(report.feed_name)} · {report.period} · {len(vulns)} CVE'
    n_watch = sum(1 for v in vulns if v.watch_tags)
    if n_watch:  # PR-A — compte de CVE taguées (pas de technos), masqué si 0
        header += f' · 🎯 {n_watch} sur votre périmètre'
    elif report.alert_kind in ('alert', 'escalade') and vulns:
        header += ' · hors périmètre'
```

3c. `pipeline.py` : ajouter `from .triage import ScoredItem` à l'import triage existant (`dedup_key, is_kev_or_itw, normalize_title, rank, score_item` → ajouter `ScoredItem`), puis ajouter la fonction (avant `process_feed`) :

```python
def load_watch_rules(settings: Settings, store: Store) -> list:
    """Règles whitelist compilées (seed GitOps inclus), [] si désactivée. Appelé une fois par run."""
    if not settings.whitelist_enabled:
        return []
    for p in settings.whitelist_seed:
        store.watchlist_add(p, source='values')  # INSERT OR IGNORE : ne supprime jamais les entrées du bot
    wrules, wwarnings = compile_rules(store.watchlist_all(), max_entries=settings.whitelist_max_entries)
    for w in wwarnings:
        log.warning('watchlist: %s', w)
    return wrules
```

Dans `run_once`, remplacer le bloc `run_ctx = {...}` jusqu'à `run_ctx['watchlist'] = wrules` par :

```python
        run_ctx = {'seen': set(), 'corroboration': {}, 'watchlist': load_watch_rules(settings, store),
                   'alerting': set(), 'alert_subjects': alert_subjects}
```

et définir avant le `try:` de `run_once` : `alert_subjects: dict[str, list[int]] = {}`.

3d. Extraction : dans `process_feed`, couper **tout le code depuis le commentaire `# FR-E: mémoire — couverture précédente dans le prompt` jusqu'à `return report, md_path, tokens, items, etag, last_modified` inclus** et le coller dans la fonction suivante, **sans autre modification** que celles notées en commentaire :

```python
async def finalize_report(
    feed: FeedConfig,
    top: list[ScoredItem],
    digest: list[ScoredItem],
    settings: Settings,
    store: Store,
    client: httpx.AsyncClient,
    models: dict[str, Model],
    *,
    epss_map: dict[str, float],
    run_ctx: dict,
    rules: list,
    alert_kind: str = '',
    extra_changes: list[Change] | None = None,
) -> tuple[FeedReport, Path, int]:
    """Analyse (analyste + revue), enrichissement, écriture md/json/stix et enregistrement d'un rapport."""
    # ... code coupé, inchangé, jusqu'à `report.changes = compute_changes(report, previous)` ...
    report.changes = compute_changes(report, previous) + list(extra_changes or [])  # ← seule ligne modifiée
    report.alert_kind = alert_kind                                                  # ← ajoutée juste après
    # ... suite coupée inchangée (run_tokens, écriture des fichiers, save_report, save_report_items) ...
    return report, md_path, tokens  # ← retour réduit (items/etag/last_modified restent dans process_feed)
```

À la place du code coupé, dans `process_feed` :

```python
    report, md_path, tokens = await finalize_report(
        feed, top, digest, settings, store, client, models,
        epss_map=epss_map, run_ctx=run_ctx, rules=rules,
    )
    return report, md_path, tokens, items, etag, last_modified
```

- [ ] **Step 4: Run the whole suite**

Run: `cd agent && uv run --no-sync pytest -q`
Expected: PASS (tous les tests existants + le nouveau). Aucun golden ne change.

- [ ] **Step 5: Commit**

```bash
git add agent/src agent/tests
git commit -m "refactor(pipeline): extraire finalize_report et load_watch_rules, ajouter alert_kind (sans changement de comportement)"
```

---

### Task 4: Acheminement `split` dans `process_feed` et `run_once`

**Files:**
- Modify: `agent/src/cybernews_agent/config.py` (réglages)
- Modify: `agent/src/cybernews_agent/pipeline.py` (`_route_split`, branchement, marquage dans `run_once`)
- Modify: `agent/src/cybernews_agent/metrics.py` (`ALERTS`)
- Test: `agent/tests/test_split_delivery.py` (nouveau), `agent/tests/test_config.py`

**Interfaces:**
- Consumes: `decide`, `state_hash`, `title_key`, `has_patch_hint` (Task 1), méthodes store (Task 2), `finalize_report` (Task 3)
- Produces: `Settings.delivery_mode`, `digest_hour`, `digest_tz`, `alert_criterion`, `escalation_epss_delta`, `digest_max_items` ; `metrics.ALERTS` (Counter, label `kind`) ; `process_feed` en `split` renvoie un rapport d'alerte (`alert_kind` `'alert'` ou `'escalade'`) ou `None`.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_config.py (ajouts)
import pytest
from pydantic import ValidationError

from cybernews_agent.config import Settings


def test_delivery_defaults_and_validation():
    s = Settings(mistral_api_key='k')
    assert (s.delivery_mode, s.digest_hour, s.digest_tz) == ('legacy', 8, 'Europe/Paris')
    assert (s.alert_criterion, s.escalation_epss_delta, s.digest_max_items) == ('exploited', 0.2, 30)
    for bad in [{'delivery_mode': 'x'}, {'digest_hour': 24}, {'digest_tz': 'Nope/Zone'}, {'alert_criterion': 'cvss'}]:
        with pytest.raises(ValidationError):
            Settings(mistral_api_key='k', **bad)
```

```python
# agent/tests/test_split_delivery.py
import httpx
import respx

from cybernews_agent.pipeline import run_once
from cybernews_agent.store import Store
from tests.test_pipeline import fake_models, make_settings, write_feeds  # réutilise les fabriques existantes

A_URL, B_URL = 'https://example.com/a-feed', 'https://example.com/b-feed'


def rss(*items: tuple[str, str, str]) -> bytes:
    body = ''.join(
        f'<item><title>{t}</title><link>{l}</link><guid>{l}</guid>'
        f'<pubDate>Wed, 05 Nov 2026 10:00:00 GMT</pubDate><description>{d}</description></item>'
        for t, l, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>{body}</channel></rss>'.encode()


CRIT = ('CVE-2026-1111 actively exploited in the wild in FooGate', 'https://x.test/crit', 'RCE exploited in the wild')
MINOR = ('CVE-2026-2222 minor flaw in Bar', 'https://x.test/minor', 'low impact bug')


def split_settings(tmp_path, feeds):
    s = make_settings(tmp_path, write_feeds(tmp_path, feeds))
    return s.model_copy(update={'delivery_mode': 'split'})


def queue_rows(settings):
    st = Store(settings.db_path)
    try:
        return st.queue_all()
    finally:
        st.close()


@respx.mock
async def test_split_critical_alerts_once_and_minor_is_queued(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT, MINOR)))
    settings = split_settings(tmp_path, {'a': A_URL})
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == 'alert'
    rows = queue_rows(settings)
    assert [r['item']['title'] for r in rows] == [MINOR[0]]          # le mineur attend le digest
    assert await run_once(settings, models=fake_models()) == []       # rien de nouveau → silence


@respx.mock
async def test_split_same_cve_in_two_feeds_alerts_once(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT)))
    respx.get(B_URL).mock(return_value=httpx.Response(200, content=rss(
        ('FooGate zero-day CVE-2026-1111 under attack', 'https://y.test/crit', 'exploited in the wild'))))
    settings = split_settings(tmp_path, {'a': A_URL, 'b': B_URL})
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1                                          # une seule alerte pour le sujet


@respx.mock
async def test_split_escalation_after_digest_is_a_single_escalade(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('CVE-2026-3333 flaw in Baz', 'https://x.test/baz1', 'some bug'))))
    settings = split_settings(tmp_path, {'a': A_URL})
    assert await run_once(settings, models=fake_models()) == []       # non critique : file
    st = Store(settings.db_path)
    subject_id = st.queue_all()[0]['subject_id']
    st.subject_mark_digested([subject_id])                            # simule le passage du digest
    st.close()
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('CVE-2026-3333 now actively exploited in the wild', 'https://x.test/baz2', 'exploited in the wild'))))
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == 'escalade'
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('Again CVE-2026-3333 exploited in the wild', 'https://x.test/baz3', 'exploited in the wild'))))
    assert await run_once(settings, models=fake_models()) == []       # déjà alerté : jamais deux fois


@respx.mock
async def test_split_failed_delivery_does_not_mark_alerted(tmp_path, monkeypatch):
    from cybernews_agent import pipeline
    from cybernews_agent.discord import DeliveryResult

    async def failing(*_a, **_k):
        return [DeliveryResult(False)]

    monkeypatch.setattr(pipeline, 'notify_reports', failing)
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT)))
    settings = split_settings(tmp_path, {'a': A_URL}).model_copy(
        update={'discord_webhook_url': 'https://discord.test/api/webhooks/1/x'})
    await run_once(settings, models=fake_models())
    st = Store(settings.db_path)
    sid = st.subject_resolve(['CVE-2026-1111'], 'title:x', 'T', 'k0e0p0')
    st.close()
    assert sid.alerted_at is None                                     # sera ré-alerté au cycle suivant


@respx.mock
async def test_legacy_mode_unchanged_no_queue(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT, MINOR)))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': A_URL}))  # delivery_mode = legacy
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == ''
    assert queue_rows(settings) == []
```

- [ ] **Step 2: Run to verify failure**

Run: `cd agent && uv run --no-sync pytest tests/test_config.py tests/test_split_delivery.py -q`
Expected: FAIL (`delivery_mode` inconnu)

- [ ] **Step 3: Implement**

3a. `config.py`, ajouter dans `Settings` (après `whitelist_seed`) :

```python
    # Livraison scindée : 'legacy' (rapport par flux et par cycle) | 'split' (alerte critique + digest quotidien)
    delivery_mode: str = 'legacy'
    digest_hour: int = 8  # heure locale (digest_tz) à partir de laquelle le digest du jour part
    digest_tz: str = 'Europe/Paris'
    alert_criterion: str = 'exploited'  # seul critère implémenté : KEV ou exploitation dans la nature
    escalation_epss_delta: float = 0.2  # palier d'EPSS au-delà duquel une mise à jour est « matérielle »
    digest_max_items: int = 30  # éléments analysés en détail dans le digest ; le reste = lignes
```

et les validateurs (dans la classe, avec les autres) :

```python
    @field_validator('delivery_mode')
    @classmethod
    def _check_delivery_mode(cls, v: str) -> str:
        if v not in ('legacy', 'split'):
            raise ValueError("delivery_mode doit être 'legacy' ou 'split'")
        return v

    @field_validator('digest_hour')
    @classmethod
    def _check_digest_hour(cls, v: int) -> int:
        if not 0 <= v <= 23:
            raise ValueError('digest_hour doit être entre 0 et 23')
        return v

    @field_validator('digest_tz')
    @classmethod
    def _check_digest_tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as e:
            raise ValueError(f'digest_tz inconnu : {v!r}') from e
        return v

    @field_validator('alert_criterion')
    @classmethod
    def _check_alert_criterion(cls, v: str) -> str:
        if v != 'exploited':
            raise ValueError("alert_criterion doit être 'exploited'")
        return v
```

3b. `metrics.py` (après `QA_TOKENS`) :

```python
ALERTS = Counter('cybernews_alerts_total', 'Alertes immédiates postées (livraison scindée)', ['kind'])
```

3c. `pipeline.py` : imports `from .feeds import item_hash, new_items` (déjà), ajouter `from .subjects import Subject, decide, has_patch_hint, state_hash, title_key`. Ajouter avant `process_feed` :

```python
def _queue_payload(s: ScoredItem, kind: str) -> dict:
    it = s.item
    return {'title': it.title, 'link': it.link, 'guid': it.guid, 'published': it.published,
            'summary': it.summary, 'published_ts': it.published_ts, 'score': s.score,
            'cves': s.cves, 'watch_tags': s.watch_tags, 'kind': kind}


async def _route_split(
    feed: FeedConfig, settings: Settings, store: Store, client: httpx.AsyncClient, models: dict[str, Model],
    scored: list[tuple[str, ScoredItem]], etag: str | None, last_modified: str | None, *,
    kev_set: set[str], epss_map: dict[str, float], run_ctx: dict, rules: list,
) -> tuple[FeedReport, Path, int, list, str | None, str | None] | None:
    """Livraison scindée : alerte (analysée tout de suite) / file du digest / ignoré. Aucun LLM hors alerte."""
    alerts: list[tuple[ScoredItem, Subject, str]] = []
    done_hashes: list[str] = []  # file ou ignoré : persisté en base, donc marqué vu tout de suite
    for _key, s in scored:
        it = s.item
        top_epss = max((epss_map.get(c.upper(), 0.0) for c in s.cves), default=0.0)
        sh = state_hash(kev=any(c.upper() in kev_set for c in s.cves), epss=top_epss,
                        patch_hint=has_patch_hint(f'{it.title} {it.summary}'),
                        epss_delta=settings.escalation_epss_delta)
        ih = item_hash(it)
        subj = store.subject_resolve(s.cves, title_key(it.title, ih), it.title, sh)
        action = decide(subj, is_kev_or_itw(s, kev_set))
        if action in ('alert', 'escalade') and subj.id in run_ctx['alerting']:
            action = 'ignore'  # même sujet déjà en cours d'alerte dans ce run (autre flux ou autre élément)
        if action in ('alert', 'escalade'):
            run_ctx['alerting'].add(subj.id)
            alerts.append((s, subj, action))
        else:
            if action == 'queue':
                published = bool(subj.alerted_at or subj.digested_at)
                store.queue_add(subj.id, ih, feed.name, _queue_payload(s, 'update' if published else 'new'))
            done_hashes.append(ih)
    if done_hashes:
        store.mark_seen(feed.name, done_hashes)
    if not alerts:
        now = datetime.now().astimezone()
        store.feed_state_update(feed.name, etag=etag, last_modified=last_modified,
                                last_success=now.isoformat(), consecutive_failures=0)
        M.FEED_LAST_SUCCESS.labels(feed.name).set(now.timestamp())
        M.FEED_FAILURES.labels(feed.name).set(0)
        return None
    kind = 'escalade' if all(a == 'escalade' for _s, _sub, a in alerts) else 'alert'
    top = [s for s, _sub, _a in alerts]
    run_ctx['alert_subjects'][feed.name] = [sub.id for _s, sub, _a in alerts]
    log.info('feed %s: %d alerte(s) (%s), %d en file', feed.name, len(alerts), kind, len(done_hashes))
    report, md_path, tokens = await finalize_report(
        feed, top, [], settings, store, client, models,
        epss_map=epss_map, run_ctx=run_ctx, rules=rules, alert_kind=kind,
    )
    M.ALERTS.labels(kind).inc()
    return report, md_path, tokens, [s.item for s in top], etag, last_modified
```

Dans `process_feed`, juste après la boucle `for it in items: … scored.append((key, s))` et **avant** le commentaire `# dédup cross-feeds dans ce run`, insérer :

```python
    if settings.delivery_mode == 'split':
        return await _route_split(feed, settings, store, client, models, scored, etag, last_modified,
                                  kev_set=kev_set, epss_map=epss_map, run_ctx=run_ctx, rules=rules)
```

Dans `run_once`, dans la boucle finale `for feed_name, items, etag, lm in pending:`, à l'intérieur du `if delivery.get(feed_name, True) or not settings.discord_enabled or dead_letter:`, **juste avant** `store.mark_seen(...)`, ajouter :

```python
                    if delivery.get(feed_name, True) or not settings.discord_enabled:
                        store.subject_mark_alerted(alert_subjects.get(feed_name, []))  # alerte livrée : sujet publié
```

(`dead_letter` seul ne marque pas le sujet : il pourra être ré-alerté.)

- [ ] **Step 4: Run to verify pass**

Run: `cd agent && uv run --no-sync pytest -q`
Expected: PASS (nouveaux tests + suite existante inchangée)

- [ ] **Step 5: Commit**

```bash
git add agent/src agent/tests
git commit -m "feat(pipeline): livraison scindée — alerte critique, file du digest, dédup par sujet (DELIVERY_MODE=split)"
```

---

### Task 5: Digest quotidien (`digest.py`)

**Files:**
- Create: `agent/src/cybernews_agent/digest.py`
- Modify: `agent/src/cybernews_agent/metrics.py`
- Test: `agent/tests/test_digest.py` (nouveau)

**Interfaces:**
- Consumes: `finalize_report`, `load_watch_rules`, `_anchor_messages` (`pipeline.py`) ; `Store.queue_*`, `subject_mark_digested` ; `notify_reports`
- Produces:
  - `metrics.DIGEST_LAST_SUCCESS` (Gauge), `metrics.DIGEST_ITEMS` (Gauge)
  - `async def run_digest(settings, store, client, models) -> bool | None` — `None` si file vide, `True` si livré (ou Discord désactivé), `False` si échec de livraison (file conservée)

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_digest.py
import httpx
import respx

from cybernews_agent.digest import run_digest
from cybernews_agent.pipeline import run_once
from cybernews_agent.store import Store
from tests.test_pipeline import fake_models
from tests.test_split_delivery import A_URL, B_URL, MINOR, rss, split_settings


async def seed_queue(tmp_path, items, feeds=None):
    settings = split_settings(tmp_path, feeds or {'a': A_URL})
    with respx.mock:
        respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(*items)))
        if B_URL in (feeds or {}).values():
            respx.get(B_URL).mock(return_value=httpx.Response(200, content=rss(*items)))
        await run_once(settings, models=fake_models())
    return settings


async def test_digest_empty_queue_sends_nothing(tmp_path):
    settings = split_settings(tmp_path, {'a': A_URL})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is None
    st.close()


async def test_digest_publishes_once_and_clears_queue(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR])
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
        assert st.queue_all() == []
        assert st.subject_resolve(['CVE-2026-2222'], 'title:x', 'T', 'k0e0p0').digested_at is not None
        assert await run_digest(settings, st, client, fake_models()) is None   # deuxième passage : rien
    st.close()


async def test_digest_groups_same_subject_across_feeds(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR], {'a': A_URL, 'b': B_URL})
    st = Store(settings.db_path)
    assert len(st.queue_all()) == 2 and len({r['subject_id'] for r in st.queue_all()}) == 1
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
    reports = list((settings.reports_dir / 'quotidien').glob('*.json'))
    assert len(reports) == 1
    assert '"alert_kind": "digest"' in reports[0].read_text()
    st.close()


async def test_digest_caps_detailed_items(tmp_path):
    items = [(f'CVE-2026-{5000 + i} minor flaw {i}', f'https://x.test/{i}', 'bug') for i in range(40)]
    settings = (await seed_queue(tmp_path, items)).model_copy(update={'digest_max_items': 5})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
    data = next((settings.reports_dir / 'quotidien').glob('*.json')).read_text()
    assert data.count('"link": "https://x.test/') >= 35  # le reste figure en lignes de digest
    st.close()


async def test_digest_failed_delivery_keeps_queue(tmp_path, monkeypatch):
    from cybernews_agent import digest
    from cybernews_agent.discord import DeliveryResult

    async def failing(*_a, **_k):
        return [DeliveryResult(False)]

    monkeypatch.setattr(digest, 'notify_reports', failing)
    settings = (await seed_queue(tmp_path, [MINOR])).model_copy(
        update={'discord_webhook_url': 'https://discord.test/api/webhooks/1/x'})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is False
    assert len(st.queue_all()) == 1   # retenté au cycle suivant
    st.close()
```

- [ ] **Step 2: Run to verify failure**

Run: `cd agent && uv run --no-sync pytest tests/test_digest.py -q`
Expected: FAIL (`ModuleNotFoundError: cybernews_agent.digest`)

- [ ] **Step 3: Implement**

`metrics.py` (après `ALERTS`) :

```python
DIGEST_LAST_SUCCESS = Gauge('cybernews_digest_last_success_timestamp', 'Dernier digest livré (unix)')
DIGEST_ITEMS = Gauge('cybernews_digest_items', 'Éléments du dernier digest')
```

`digest.py` :

```python
"""Digest quotidien : analyse la file une fois par jour et la poste en un seul rapport."""

import logging
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
from pydantic_ai.models import Model

from . import metrics as M
from .config import FeedConfig, Settings
from .discord import notify_reports
from .feeds import FeedItem
from .pipeline import _anchor_messages, build_models, finalize_report, load_watch_rules
from .report import Change
from .store import Store
from .triage import ScoredItem

log = logging.getLogger('cybernews.digest')
DIGEST_FEED = 'quotidien'


def _scored(row: dict) -> ScoredItem:
    p = row['item']
    item = FeedItem(title=p['title'], link=p['link'], guid=p['guid'], published=p['published'],
                    summary=p['summary'], published_ts=p['published_ts'])
    return ScoredItem(item=item, score=p['score'], cves=p['cves'], watch_tags=p['watch_tags'])


async def run_digest(settings: Settings, store: Store, client: httpx.AsyncClient,
                     models: dict[str, Model]) -> bool | None:
    """None : file vide (rien posté). True : livré (ou Discord désactivé). False : échec, file conservée."""
    rows = store.queue_all()
    if not rows:
        return None
    # un élément par sujet (le meilleur score) : la même CVE vue sur 3 flux n'apparaît qu'une fois
    best: dict[int, tuple[dict, ScoredItem]] = {}
    for r in rows:
        s = _scored(r)
        if r['subject_id'] not in best or s.score > best[r['subject_id']][1].score:
            best[r['subject_id']] = (r, s)
    # le périmètre d'abord, puis le score
    ordered = sorted(best.values(), key=lambda rs: (not rs[1].watch_tags, -rs[1].score))
    top = [s for _r, s in ordered[: settings.digest_max_items]]
    rest = [s for _r, s in ordered[settings.digest_max_items:]]
    updates = [Change(kind='updated', title=r['item']['title'], cve=(r['item']['cves'] or [None])[0])
               for r, _s in ordered if r['item'].get('kind') == 'update']
    feed = FeedConfig(name=DIGEST_FEED, url='', category='digest')
    rules = load_watch_rules(settings, store)
    run_ctx = {'seen': set(), 'corroboration': {}, 'watchlist': rules}
    report, md_path, _tokens = await finalize_report(
        feed, top, rest, settings, store, client, models, epss_map={}, run_ctx=run_ctx, rules=rules,
        alert_kind='digest', extra_changes=updates,
    )
    delivered = True
    if settings.discord_enabled and settings.discord_webhook_url:
        results = await notify_reports(settings.discord_webhook_url, [report], client=client,
                                       fmt=settings.discord_format)
        delivered = bool(results and results[0])
        if delivered:
            _anchor_messages(store, results[0], md_path.with_suffix('.json'), DIGEST_FEED)
    if not delivered:
        M.DISCORD_FAILURES.inc()
        log.warning('digest: livraison Discord en échec, file conservée')
        return False
    store.subject_mark_digested(list(best))
    store.queue_clear([r['id'] for r in rows])
    M.DIGEST_LAST_SUCCESS.set(datetime.now().timestamp())
    M.DIGEST_ITEMS.set(len(best))
    log.info('digest: %d sujet(s) publié(s)', len(best))
    return True
```

Note : `build_models` et `ZoneInfo` sont importés ici pour la Task 6 ; si le linter signale des imports inutilisés à ce stade, les ajouter seulement en Task 6.

- [ ] **Step 4: Run to verify pass**

Run: `cd agent && uv run --no-sync pytest tests/test_digest.py -q`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/src agent/tests
git commit -m "feat(digest): digest quotidien — une analyse par jour, un élément par sujet, file conservée en cas d'échec"
```

---

### Task 6: Planification du digest dans le watcher

**Files:**
- Modify: `agent/src/cybernews_agent/digest.py` (`digest_due`, `maybe_run_digest`)
- Modify: `agent/src/cybernews_agent/watcher.py`
- Test: `agent/tests/test_digest.py` (ajouts)

**Interfaces:**
- Consumes: `run_digest` (Task 5), `Store.get_meta/set_meta`
- Produces:
  - `digest_due(now: datetime, hour: int, last_date: str | None) -> bool`
  - `async def maybe_run_digest(settings: Settings, *, now: datetime | None = None, models: dict | None = None, client: httpx.AsyncClient | None = None) -> bool | None`

- [ ] **Step 1: Write the failing tests** (ajouter à `test_digest.py`)

```python
from datetime import datetime
from zoneinfo import ZoneInfo

from cybernews_agent.digest import digest_due, maybe_run_digest

PARIS = ZoneInfo('Europe/Paris')


def test_digest_due_rules():
    assert not digest_due(datetime(2026, 11, 7, 7, 59, tzinfo=PARIS), 8, None)        # trop tôt
    assert digest_due(datetime(2026, 11, 7, 8, 0, tzinfo=PARIS), 8, None)             # à l'heure
    assert digest_due(datetime(2026, 11, 7, 10, 30, tzinfo=PARIS), 8, '2026-11-06')   # pod arrêté à 08:00 : rattrapage
    assert not digest_due(datetime(2026, 11, 7, 23, 0, tzinfo=PARIS), 8, '2026-11-07')  # déjà fait aujourd'hui


async def test_maybe_run_digest_noop_in_legacy_mode(tmp_path):
    from tests.test_pipeline import make_settings, write_feeds
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': A_URL}))  # legacy
    assert await maybe_run_digest(settings, now=datetime(2026, 11, 7, 9, tzinfo=PARIS), models=fake_models()) is None


async def test_maybe_run_digest_runs_once_per_day(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR])
    now = datetime(2026, 11, 7, 9, 0, tzinfo=PARIS)
    assert await maybe_run_digest(settings, now=now, models=fake_models()) is True
    st = Store(settings.db_path)
    assert st.get_meta('last_digest_date') == '2026-11-07'
    st.close()
    assert await maybe_run_digest(settings, now=now, models=fake_models()) is None   # même jour : pas de second digest


async def test_maybe_run_digest_before_hour_does_nothing(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR])
    assert await maybe_run_digest(settings, now=datetime(2026, 11, 7, 7, 0, tzinfo=PARIS), models=fake_models()) is None
    assert len(queue_rows_of(settings)) == 1


def queue_rows_of(settings):
    st = Store(settings.db_path)
    try:
        return st.queue_all()
    finally:
        st.close()


async def test_maybe_run_digest_empty_queue_still_marks_day(tmp_path):
    settings = split_settings(tmp_path, {'a': A_URL})
    now = datetime(2026, 11, 7, 9, tzinfo=PARIS)
    assert await maybe_run_digest(settings, now=now, models=fake_models()) is None
    st = Store(settings.db_path)
    assert st.get_meta('last_digest_date') == '2026-11-07'   # pas de réessai inutile jusqu'à demain
    st.close()
```

- [ ] **Step 2: Run to verify failure**

Run: `cd agent && uv run --no-sync pytest tests/test_digest.py -q -k "due or maybe"`
Expected: FAIL (`cannot import name 'digest_due'`)

- [ ] **Step 3: Implement**

Ajouter à `digest.py` :

```python
def digest_due(now: datetime, hour: int, last_date: str | None) -> bool:
    """Vrai à partir de `hour` (heure locale de `now`) si aucun digest n'est encore parti ce jour-là."""
    return now.hour >= hour and last_date != now.date().isoformat()


async def maybe_run_digest(settings: Settings, *, now: datetime | None = None,
                           models: dict[str, Model] | None = None,
                           client: httpx.AsyncClient | None = None) -> bool | None:
    """Appelé à chaque cycle. En `legacy` ou hors fenêtre : None. Échec de livraison : retenté au cycle suivant."""
    if settings.delivery_mode != 'split':
        return None
    now = now or datetime.now(ZoneInfo(settings.digest_tz))
    store = Store(settings.db_path)
    own_client = client is None
    try:
        if not digest_due(now, settings.digest_hour, store.get_meta('last_digest_date')):
            return None
        client = client or httpx.AsyncClient()
        result = await run_digest(settings, store, client, models if models is not None else build_models(settings))
        if result is not False:  # None (file vide) ou True : la journée est faite
            store.set_meta('last_digest_date', now.date().isoformat())
        return result
    finally:
        if own_client and client is not None:
            await client.aclose()
        store.close()
```

`watcher.py` : importer `from .digest import maybe_run_digest` et, dans `_poll_loop`, **après** le bloc `try/except` de `run_once` et avant le second `M.heartbeat()` :

```python
        try:
            await maybe_run_digest(settings)
        except Exception:
            log.exception('digest du jour en échec (retenté au cycle suivant)')
            M.CYCLES.labels('exception').inc()
```

- [ ] **Step 4: Run to verify pass**

Run: `cd agent && uv run --no-sync pytest -q`
Expected: PASS (suite complète)

- [ ] **Step 5: Commit**

```bash
git add agent/src agent/tests
git commit -m "feat(watcher): digest quotidien à DIGEST_HOUR (Europe/Paris), rattrapage après redémarrage"
```

---

### Task 7: Helm, README et déploiement en `legacy`

**Files:**
- Modify: `agent/helm/cybernews-agent/values.yaml`, `agent/helm/cybernews-agent/templates/deployment.yaml`
- Modify: `agent/README.md`
- Test: `agent/tests/test_helm.py`

**Interfaces:**
- Consumes: variables d'environnement de la Task 4 (`DELIVERY_MODE`, `DIGEST_HOUR`, `DIGEST_TZ`, `ALERT_CRITERION`, `ESCALATION_EPSS_DELTA`, `DIGEST_MAX_ITEMS`)

- [ ] **Step 1: Write the failing test** (ajouter à `agent/tests/test_helm.py`)

```python
def test_delivery_values_default_to_legacy():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    d = values['delivery']
    assert d['mode'] == 'legacy'
    assert (d['digestHour'], d['digestTz'], d['escalationEpssDelta'], d['digestMaxItems']) == (8, 'Europe/Paris', 0.2, 30)


def test_delivery_env_rendered_if_helm_available():
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    out = subprocess.run(['helm', 'template', str(CHART), '--set', 'delivery.mode=split'],
                         capture_output=True, text=True, check=True).stdout
    dep = next(d for d in yaml.safe_load_all(out) if d and d['kind'] == 'Deployment')
    env = {e['name']: e.get('value') for e in dep['spec']['template']['spec']['containers'][0]['env']}
    assert env['DELIVERY_MODE'] == 'split' and env['DIGEST_HOUR'] == '8' and env['DIGEST_TZ'] == 'Europe/Paris'
```

- [ ] **Step 2: Run to verify failure**

Run: `cd agent && uv run --no-sync pytest tests/test_helm.py -q`
Expected: FAIL (`KeyError: 'delivery'`)

- [ ] **Step 3: Implement**

`values.yaml` (à la racine, à côté de `discordFormat`) :

```yaml
# Livraison scindée : legacy = un rapport par flux et par cycle (comportement historique) ;
# split = alerte immédiate pour les sujets exploités activement + un digest quotidien.
delivery:
  mode: legacy
  digestHour: 8              # heure locale (digestTz) à partir de laquelle le digest du jour part
  digestTz: Europe/Paris
  escalationEpssDelta: 0.2   # palier d'EPSS au-delà duquel une mise à jour est matérielle
  digestMaxItems: 30         # éléments analysés en détail dans le digest ; le reste en lignes
```

`templates/deployment.yaml`, après la variable `DISCORD_FORMAT` (avant `{{- if .Values.bot.enabled }}`) :

```yaml
            - name: DELIVERY_MODE
              value: {{ .Values.delivery.mode | quote }}
            - name: DIGEST_HOUR
              value: {{ .Values.delivery.digestHour | quote }}
            - name: DIGEST_TZ
              value: {{ .Values.delivery.digestTz | quote }}
            - name: ESCALATION_EPSS_DELTA
              value: {{ .Values.delivery.escalationEpssDelta | quote }}
            - name: DIGEST_MAX_ITEMS
              value: {{ .Values.delivery.digestMaxItems | quote }}
```

`README.md` : ajouter une section « Livraison scindée » décrivant `DELIVERY_MODE`, les règles (alerte critique, escalade, digest 08:00, sujet unique), le fait que `WHITELIST_MODE` n'est pas un filtre en `split`, et le retour arrière (`DELIVERY_MODE=legacy`).

- [ ] **Step 4: Run to verify pass**

Run: `cd agent && uv run --no-sync pytest -q`
Expected: PASS (suite complète)

- [ ] **Step 5: Commit**

```bash
git add agent/helm agent/README.md agent/tests/test_helm.py
git commit -m "feat(helm): réglages de livraison scindée (legacy par défaut) et documentation"
```

---

## Déploiement (hors dépôt cybernews, après merge et CI verte)

1. Sauvegarde `/data/state.db` (API de backup SQLite dans le pod), puis image `sha-<merge>` dans `kubernetes-applications/cybernews/cybernews.yaml` avec `DELIVERY_MODE=legacy` explicite : comportement inchangé, schéma v6 migré.
2. Après validation du propriétaire : `DELIVERY_MODE=split` (PR + `kubectl apply`). Vérifier : un seul digest à 08:00, alertes uniquement sur KEV/exploitation, `cybernews_alerts_total`, `cybernews_digest_last_success_timestamp`.
3. Retour arrière : `DELIVERY_MODE=legacy` (les tables v6 restent, inertes).

## Self-Review

- **Couverture du spec** : sujets/dédup (T1–T2), alerte + escalade + file (T4), digest (T5), planification et rattrapage (T6), config/helm/déploiement/retour arrière (T4, T7), schéma v6 additif (T2), métriques `alerts_total`, `digest_*` (T4, T5), tests du spec (dédup 3 flux = T4 deux flux + T5 trois lignes de file, escalade, non matérielle = T1 `decide`, planification = T6, goldens `legacy` inchangés = T3 suite complète). `cybernews_subjects_merged_total` du spec n'est pas implémentée (non utile pour décider) ; écart noté ici.
- **Placeholders** : aucun ; le seul « code coupé » de la Task 3 est un déplacement verbatim avec les trois lignes modifiées nommées.
- **Cohérence des types** : `Subject`, `decide`, `state_hash(kev, epss, patch_hint, epss_delta)`, `subject_resolve(cves, key_fallback, title, state_hash)`, `queue_add(subject_id, item_hash, feed, item)`, `finalize_report(...)`, `run_digest(...)` identiques d'une tâche à l'autre.
- **Point d'attention pour l'exécutant** : les tests de la Task 3 supposent une fabrique `make_report` dans `tests/test_discord.py` ; si le nom diffère, adapter. La CI est le banc d'essai.

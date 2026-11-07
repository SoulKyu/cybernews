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

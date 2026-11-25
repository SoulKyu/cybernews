"""Sous-projet A : sujets, déduplication et décision d'acheminement. Pur, sans I/O.

Ne pas importer triage/feeds ici : store importe ce module, et triage → feeds → store (cycle). normalize_title vient de watchlist (feuille).
"""

import hashlib
from dataclasses import dataclass
from typing import Literal

from .watchlist import normalize_title

PATCH_HINTS = ('patch', 'fixed in', 'security update', 'correctif', 'mise à jour de sécurité')
# Un article qui cite plus de CVE que ça (récapitulatif type Patch Tuesday) ne fusionne pas des sujets sans rapport
MAX_SUBJECT_CVES = 5
# Sujet sans CVE : au-delà de ce délai sans revoir le titre, une nouvelle occurrence est un nouveau sujet
NO_CVE_TTL_DAYS = 7


@dataclass
class Subject:
    id: int
    key: str
    title: str
    alerted_at: str | None
    digested_at: str | None
    is_new: bool = False
    state_changed: bool = False  # l'état matériel (KEV, palier d'EPSS, correctif) a AUGMENTÉ
    fresh_cve: bool = False  # l'élément cite une CVE jamais alertée


def title_key(title: str, item_hash: str) -> str:
    """Clé de sujet sans CVE. Titre vide après normalisation : clé propre à l'élément (jamais de fusion)."""
    norm = normalize_title(title)
    if not norm:
        return f'item:{item_hash}'
    return 'title:' + hashlib.sha256(norm.encode()).hexdigest()[:16]


def has_patch_hint(text: str) -> bool:
    low = text.lower()
    return any(h in low for h in PATCH_HINTS)


def material_state(*, kev: bool, epss: float, patch_hint: bool, epss_delta: float) -> tuple[int, int, int]:
    """État « matériel » d'un élément : (KEV, palier d'EPSS par pas de `epss_delta`, correctif annoncé)."""
    bucket = int(epss / epss_delta) if epss_delta > 0 else 0
    return (int(kev), bucket, int(patch_hint))


DecisionAction = Literal['alerte', 'escalade', 'digest', 'ignoré', 'reporté', 'digest_publié']
DECISION_ACTIONS = ('alerte', 'escalade', 'digest', 'ignoré', 'reporté', 'digest_publié')  # = get_args(DecisionAction)

def decide(subject: Subject, critical: bool) -> DecisionAction:
    """'alert' | 'escalade' | 'queue' | 'ignore' pour un élément rattaché à `subject`."""
    if critical:
        if subject.alerted_at and not subject.fresh_cve:  # un 0-day qui cite une vieille CVE alertée reste alertable
            return 'ignore'
        return 'escalade' if subject.digested_at else 'alert'
    if subject.is_new:
        return 'queue'
    if not subject.alerted_at and not subject.digested_at:
        return 'queue'  # encore en file : on ajoute la source, le digest regroupe par sujet
    return 'queue' if subject.state_changed else 'ignore'


# Journal des décisions : action affichée + code de motif. Les libellés sont produits ICI, jamais par un modèle.
REASON_LABELS = {
    'exploitée_nouvelle': "exploitation active (KEV ou « dans la nature ») sur un sujet jamais alerté : alerte immédiate",
    'alerte_non_confirmée': "l'article parlait d'exploitation, mais l'analyse n'a trouvé ni identifiant, ni exploitation, "
                            "ni composant du périmètre : renvoyé au digest",
    'exploitée_cve_nouvelle': "exploitation active, avec une CVE jamais alertée dans un sujet déjà alerté : alerte immédiate",
    'devenue_exploitée': "sujet déjà publié au digest, devenu exploité (ou avec une CVE exploitée nouvelle) : escalade",
    'nouveau_non_exploité': "nouveau sujet sans exploitation active : mis en file pour le digest de 8 h",
    'mise_à_jour_matérielle': "sujet déjà publié dont l'état a changé (KEV, palier d'EPSS ou correctif) : remis au digest",
    'en_attente_digest': "sujet encore en file : source ajoutée, publié au prochain digest",
    'surplus_alertes': "trop d'alertes d'un coup sur ce flux (plafond) : reporté au digest",
    'déjà_alerté': "déjà alerté, aucune CVE nouvelle : pas de second message",
    'sans_changement_matériel': "déjà publié et aucun changement important (KEV, EPSS, correctif) : ignoré",
    'doublon_du_cycle': "même sujet déjà en cours d'alerte dans ce cycle (autre flux ou autre article) : ignoré",
    'alerte_non_livrée': "alerte décidée mais jamais livrée (Discord en échec répété, abandonnée par le dead-letter)",
    'publié_au_digest': "publié dans le digest quotidien",
}


def explain(subject: Subject, critical: bool, action: DecisionAction) -> tuple[str, str]:
    """(action du journal, code de motif) pour le résultat de `decide`. Le plafond et le doublon de cycle,
    décidés plus tard par le pipeline, remplacent ce couple (`reporté`/`surplus_alertes`, `ignoré`/`doublon_du_cycle`)."""
    if action == 'alert':
        return 'alerte', 'exploitée_cve_nouvelle' if subject.alerted_at else 'exploitée_nouvelle'
    if action == 'escalade':
        return 'escalade', 'devenue_exploitée'
    if action == 'queue':
        if subject.is_new:
            return 'digest', 'nouveau_non_exploité'
        if subject.alerted_at or subject.digested_at:
            return 'digest', 'mise_à_jour_matérielle'
        return 'digest', 'en_attente_digest'
    return 'ignoré', 'déjà_alerté' if critical else 'sans_changement_matériel'

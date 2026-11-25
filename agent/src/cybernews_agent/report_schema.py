"""Schéma domaine partagé (FeedReport et compagnie) : module feuille, importé par tout le monde.

export/ ne contient plus que les formats de sortie (render_markdown, md_escape, safe_url).
"""

import re
from datetime import datetime

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class FeedItemSummary(BaseModel):
    title: str
    link: str
    published: str = ''
    summary: str = ''
    # FR-B: triage + corrélation cross-feeds
    score: float = 0.0
    corroboration: int = 1  # nb de flux rapportant le même item (dédup cross-feeds)


ChangeKind = Literal['new', 'updated', 'escalated', 'resolved']
Severity = Literal['critical', 'high', 'medium', 'low', 'unknown']
AlertKind = Literal['', 'alert', 'escalate', 'digest']  # '' = livraison legacy ; 'escalade' (vieux rapports) toléré en lecture
Priority = Literal['P1', 'P2', 'P3', 'P4', '']


class Change(BaseModel):
    """FR-E: delta vs le rapport précédent du même flux."""

    kind: ChangeKind
    title: str
    cve: str | None = None
    detail: str = ''


_ID = re.compile(r'(CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})(?![-\w])', re.IGNORECASE)
_COMMENT = re.compile(r'\s+(?:\(|—|–|- )')  # « X (non vérifié…) », « X — allégué… » : le commentaire va dans la description
_SEVERITIES = ('critical', 'high', 'medium', 'low', 'unknown')
_STEP_NUMBER = re.compile(r'^\s*\d{1,2}[.)]\s+')


# Ordre des sévérités (vocabulaire fermé du champ Vulnerability.severity) : une seule définition, partagée.
SEVERITY_ORDER = {'unknown': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}


class Vulnerability(BaseModel):
    identifier: str = Field(description='The identifier ONLY: CVE-…, GHSA-…, or the vendor advisory id; when none exists, a short '
                            'product-based name. Never a comment or a status ("unverified", "hypothesis"): that goes to description.')
    severity: Severity = Field(description='Exactly one of: critical, high, medium, low, unknown. No comment.')

    @field_validator('identifier', mode='before')
    @classmethod
    def _bare_identifier(cls, v: object) -> object:
        """L'alerte affiche ce champ tel quel, sur 60 caractères : un commentaire y masquait l'identifiant."""
        if not isinstance(v, str):
            return v
        if m := _ID.match(v.strip()):
            return m.group(1).upper() if m.group(1).upper().startswith('CVE') else m.group(1)
        return _COMMENT.split(v.strip(), maxsplit=1)[0][:80] or v.strip()[:80]

    @field_validator('severity', mode='before')
    @classmethod
    def _one_level(cls, v: object) -> object:
        if not isinstance(v, str):
            return v
        low = v.lower()
        found = [(low.find(s), s) for s in _SEVERITIES if s in low]
        return min(found)[1] if found else 'unknown'
    cvss: float | None = None
    affected: list[str] = Field(
        default_factory=list,
        description='Affected products, each entry self-contained: product name first, then the vulnerable '
        'version range if the source states it (e.g. "FortiOS 7.4.0-7.4.4"). Never "same as above", never an '
        'invented or placeholder version such as "< 0.0".',
    )
    exploited_in_wild: bool = False
    description: str = Field(default='', description='Full technical description in French (several sentences allowed).')
    summary: str = Field(
        default='',
        description='ONE French sentence, at most 120 characters, saying what an attacker can do, in plain words '
        '(e.g. "Une image malveillante peut s\'échapper vers l\'hôte via un lien symbolique."). No product name, '
        'no CVE id, no URL.',
    )
    # FR-A: enrichissement déterministe (écrase/valide les affirmations du LLM)
    kev_listed: bool = False  # présent dans le catalogue CISA KEV
    epss: float | None = None  # score EPSS 0-1
    patch: str = Field(
        default='',
        description='Fixed version or update id ONLY (e.g. "7.4.5", "KB5041585", "6.6-2"). Empty when the source '
        'does not name one. Never a sentence: remediation advice goes to the report mitigations.',
    )
    watch_tags: list[str] = Field(default_factory=list)  # PR-A: technos whitelist matchées (post-review)
    # Carte d'architecture : renseignés par le système après la revue (jamais par le modèle)
    layer: str = Field(default='', description='Laisser vide : renseigné par le système.')
    priority: Priority = Field(default='', description='Laisser vide : renseigné par le système.')
    fix_within: str = Field(default='', description='Laisser vide : renseigné par le système.')


class AttackerPerspective(BaseModel):
    """How an attacker would proceed — high-level TTPs for defensive prioritization.

    No weaponized exploit code: attack chain, ATT&CK mapping, prerequisites, IoCs only.
    """

    attack_chain: list[str] = Field(default_factory=list, description='Ordered steps, one sentence each, WITHOUT numbering.')
    mitre_attack_ttps: list[str] = Field(default_factory=list)  # e.g. T1190

    @field_validator('attack_chain', mode='before')
    @classmethod
    def _unnumbered(cls, v: object) -> object:
        return [_STEP_NUMBER.sub('', s) if isinstance(s, str) else s for s in v] if isinstance(v, list) else v
    prerequisites: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)


class ReviewVerdict(BaseModel):
    reviewer_model: str
    approved: bool
    issues: list[str] = Field(default_factory=list)
    suggestions: list[str] = Field(default_factory=list)
    reviewed_at: datetime


class FeedReport(BaseModel):
    feed_name: str
    generated_at: datetime
    period: str  # e.g. 2026-11-05
    items: list[FeedItemSummary] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    attacker_perspective: AttackerPerspective = Field(default_factory=AttackerPerspective)
    mitigations: list[str] = Field(default_factory=list)
    detection: list[str] = Field(default_factory=list)  # sigma/yara/ids rules
    sources: list[str] = Field(default_factory=list, description='URLs only, one per entry, no comment.')
    reviews: list[ReviewVerdict] = Field(default_factory=list)

    @field_validator('sources', mode='before')
    @classmethod
    def _urls_only(cls, v: object) -> object:
        """Une remarque collée à l'URL (« … (source unique) ») finissait encodée dans le lien, qui ne s'ouvrait plus."""
        if not isinstance(v, list):
            return v
        return [s.split()[0] if isinstance(s, str) and s.lower().startswith(('http://', 'https://')) else s for s in v if s]
    run_tokens: int = 0  # LLM tokens consumed for this report (analyst + reviewers)
    # FR-E: delta vs rapport précédent
    changes: list[Change] = Field(default_factory=list)
    # FR-B: items écartés du rapport détaillé (score < seuil) → section digest
    digest: list[FeedItemSummary] = Field(default_factory=list)
    # PR-A: union des watch_tags des vulnérabilités
    watch_tags: list[str] = Field(default_factory=list)
    # Livraison scindée : '' (legacy) | 'alert' | 'escalade' | 'digest' — pilote l'en-tête Discord
    alert_kind: AlertKind = ''



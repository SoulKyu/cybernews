"""PR-A: moteur de whitelist technos — pur, sans I/O ni regex utilisateur.

La normalisation (NFKD/lower/ponctuation/versions) est partagée par les patterns et les textes :
un pattern "FortiOS 7.4" matche "FortiOS 7.6.1". Les kinds sont 'term' (frontières des deux côtés)
et 'prefix' (vendeur, frontière gauche seulement). Jamais de regex utilisateur (ReDoS).
"""

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable, Literal, TypedDict

# termes trop larges pour être utiles seuls — warning d'entrée, pas de blocage
AMBIGUOUS_TERMS = {
    'java', 'windows', 'linux', 'exchange', 'office', 'php', 'python', 'apache',
    'chrome', 'firefox', 'wordpress', 'server', 'cloud', 'network',
} | {'cve', 'cve id', 'ioc', 'ghsa', 'oval'}

DEFAULT_MAX_ENTRIES = 200
MIN_LEN = 3

_NON_ALNUM = re.compile(r'[^a-z0-9]+')
_VERSION_TOKEN = re.compile(r'v?\d[\d.]*')
_LEFT = r'(?<![a-z0-9])'


def normalize_title(title: str) -> str:
    """Normalisation de titre partagée (triage, subjects) : NFKD, minuscules, hors [a-z0-9] → espace."""
    t = unicodedata.normalize('NFKD', title.lower())
    return re.sub(r'[^a-z0-9]+', ' ', t).strip()


def normalize(s: str) -> str:
    """NFKD + lower + ponctuation→espace + collapse + retrait des tokens version/nombres courts.

    "FortiOS 7.4.x" → "fortios" ; "Café-K8s" → "cafe k8s". Appliqué aux patterns ET aux textes.
    """
    t = unicodedata.normalize('NFKD', (s or '').lower())
    t = ''.join(c for c in t if not unicodedata.combining(c))  # accents NFKD retirés, pas remplacés par un espace
    t = _NON_ALNUM.sub(' ', t)
    return ' '.join(tok for tok in t.split() if len(tok) >= 2 and not _VERSION_TOKEN.fullmatch(tok))


RuleKind = Literal['term', 'prefix']


class WatchlistRow(TypedDict, total=False):
    """Ligne de la table tech_whitelist telle que la rend Store.watchlist_all / whitelist_rows."""
    id: int
    scope: str
    pattern: str
    norm: str
    kind: str
    aliases: list[str]
    source: str
    added_by: str
    added_at: str
    hits: int
    last_hit: str | None


@dataclass
class CompiledRule:
    pattern: str  # forme d'affichage (saisie d'origine)
    norm: str
    kind: RuleKind
    aliases: list[str] = field(default_factory=list)  # normalisés, norm incluse
    ambiguous: bool = False
    id: int | None = None  # ligne store (pour bump hits)
    _re: re.Pattern | None = None

    def _regex(self) -> re.Pattern:
        if self._re is None:
            alts = '|'.join(sorted({self.norm, *self.aliases}, key=len, reverse=True))
            self._re = re.compile(_LEFT + f'(?:{alts})' + ('' if self.kind == 'prefix' else r'(?![a-z0-9])'))
        return self._re

    def add_aliases(self, new_aliases: Iterable[str]) -> None:
        """Fusionne des alias normalisés et invalide le cache regex (seul propriétaire de _re)."""
        merged = sorted({*self.aliases, *new_aliases})
        if merged != self.aliases:
            self.aliases = merged
            self._re = None


# Allowlist de formats d'avis réels (et non "MOT-chiffre" générique, qui rejetait RHEL-9, SHA-256, ISO-27001)
_CVE_LIKE_RE = re.compile(
    r'^(CVE-\d{4}-\d|GHSA(-[a-z0-9]{4}){3}|CNVD-\d{4}-|JVNDB-\d{4}-|RHSA-\d{4}:|DSA-\d{4,}|USN-\d+-\d+'
    r'|MS\d{2}-\d{3}|VMSA-\d{4}-|ICSA-\d{2}-|ALAS\d*-\d{4}-|(open)?SUSE-SU-\d{4}:|CERTFR-\d{4}-|ZDI-\d{2}-|APSB\d{2}-)',
    re.IGNORECASE,
)


def is_advisory_id(text: str) -> bool:
    """True si `text` a la forme d'un identifiant d'avis réel (CVE, GHSA, RHSA…), pas d'un mot-chiffre générique."""
    return bool(_CVE_LIKE_RE.match(text))


def compile_rules(rows: Iterable[WatchlistRow], max_entries: int = DEFAULT_MAX_ENTRIES) -> tuple[list[CompiledRule], list[str]]:
    """Compile les lignes du store (pattern/kind/aliases) en règles matchables.

    Retourne (rules, warnings) : patterns < 3 chars ou aliases < 3 chars ignorés avec warning,
    termes ambigus conservés avec warning, cap à max_entries règles.
    """
    rules: list[CompiledRule] = []
    warnings: list[str] = []
    for r in rows:
        pattern = (r.get('pattern') or '').strip()
        norm = normalize(pattern)
        if _CVE_LIKE_RE.match(pattern):
            warnings.append(f'pattern {pattern!r} ressemble à un identifiant CVE/avis, pas une techno — ignoré')
            continue
        if len(norm) < MIN_LEN:
            warnings.append(f'pattern ignoré ( trop court après normalisation) : {pattern!r}')
            continue
        aliases = sorted({a for a in (normalize(x) for x in r.get('aliases') or []) if len(a) >= MIN_LEN})
        short = [x for x in (r.get('aliases') or []) if len(normalize(x)) < MIN_LEN]
        if short:
            warnings.append(f'alias ignorés ( trop courts) dans {pattern!r} : {short}')
        cr = CompiledRule(
            pattern=pattern, norm=norm, kind=r.get('kind') or 'term', aliases=aliases,
            ambiguous=norm in AMBIGUOUS_TERMS, id=r.get('id'),
        )
        if cr.ambiguous:
            warnings.append(f'terme ambigu {norm!r} : match large, préférer une techno précise')
        rules.append(cr)
    if len(rules) > max_entries:
        warnings.append(f'whitelist cappée à {max_entries} entrées — les suivantes sont ignorées')
        rules = rules[:max_entries]
    return rules, warnings


def match_text(text: str, rules: Iterable[CompiledRule]) -> list[str]:
    """Patterns (forme d'affichage) des règles qui matchent le texte, dédupliqués, en ordre des règles."""
    hay = normalize(text)
    hits: list[str] = []
    seen: set[str] = set()
    for rule in rules:
        if rule.pattern not in seen and rule._regex().search(hay):
            seen.add(rule.pattern)
            hits.append(rule.pattern)
    return hits

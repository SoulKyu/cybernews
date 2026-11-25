"""Helpers texte partagés entre les deux formats Discord (embed et components).

Module feuille : n'importe que .report — discord.py et discord_components.py importent ici,
ce qui rend la dépendance unidirectionnelle (plus de cycle entre les deux formats).
"""

import re
from urllib.parse import urlparse

from ..report_schema import Vulnerability

URL_IN_TEXT_RE = re.compile(r'https?://\S+', re.IGNORECASE)
VERSION_RE = re.compile(r'^(KB\d+|v?\d+(?:\.\d+)+[-\w]*)', re.IGNORECASE)
SENTENCE_END_RE = re.compile(r'(?<=[.!?])\s')
CVE_IN_TEXT = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
UNKNOWN = '—'
DELTA_EMOJI = {'new': '🆕', 'updated': '🔄', 'escalated': '⬆️', 'resolved': '✅'}
DELTA_LABELS = {  # (singulier, pluriel), dans l'ordre d'affichage
    'escalated': ('aggravée', 'aggravées'), 'updated': ('mise à jour', 'mises à jour'), 'new': ('nouvelle', 'nouvelles'),
    'resolved': ('résolue', 'résolues'),
}


def clen(s: str) -> int:
    """UTF-16 code-unit length — what Discord actually counts against its limits."""
    return len(s.encode('utf-16-le')) // 2


def truncate(s: str, max_units: int) -> str:
    """Tronque à max_units unités UTF-16 sans jamais couper une paire supplétive (surrogate)."""
    while clen(s) > max_units and s:
        s = s[:-1]
    if s and '\ud800' <= s[-1] <= '\udbff':  # surrogate haut orphelin → on le retire
        s = s[:-1]
    return s


def short_url_label(url: str) -> str:
    """Label court pour un lien masqué : domaine, sans www."""
    try:
        host = (urlparse(url).hostname or url)[:40]
    except ValueError:  # URL malformée venue d'un flux : pas de libellé plutôt qu'un rapport perdu
        return ''
    return host.removeprefix('www.')  # échappement au call site (évite le double escape)


def clean_prose(text: str, max_len: int) -> str:
    """Prose compacte : URLs remplacées par leur domaine (jamais d'URL longue %20 en clair), tronquée."""
    text = URL_IN_TEXT_RE.sub(lambda m: short_url_label(m.group(0)), text)
    return truncate(text, max_len)


def count_label(vulns: list[Vulnerability]) -> str:
    """« 2 CVE » seulement si ce sont des CVE : une faille sans identifiant CVE n'en est pas une."""
    n = len(vulns)
    if all(v.identifier.upper().startswith('CVE-') for v in vulns):
        return f'{n} CVE'
    return f'{n} vulnérabilité' + 's' * (n > 1)


def version(text: str) -> str:
    """Token version/KB en tête du texte (« 7.4.5 ou supérieur » → « 7.4.5 »), sinon '' : jamais de prose."""
    m = VERSION_RE.match(text.strip())
    return m.group(0) if m else ''


def cut_on_word(text: str, max_units: int) -> str:
    """Tronque sur une frontière de mot avec « … » : jamais « malveilla »."""
    text = ' '.join(text.split())
    if clen(text) <= max_units:
        return text
    head = truncate(text, max_units - 1)
    if ' ' in head:
        head = head[: head.rindex(' ')]
    return head.rstrip(' ,;:—-') + '…'


def sentence(v: Vulnerability) -> str:
    """Phrase de la puce : `summary` du modèle, sinon la 1re phrase de la description.
    Une fin de phrase exige une majuscule derrière et 20 caractères devant : « e.g. », « v1.2. » ne coupent pas."""
    text = URL_IN_TEXT_RE.sub(lambda m: short_url_label(m.group(0)), (v.summary or '').strip() or v.description)
    text = ' '.join(text.split())
    for m in SENTENCE_END_RE.finditer(text):
        if m.start() >= 20 and text[m.end():m.end() + 1].isupper():
            text = text[: m.start()]
            break
    return cut_on_word(text, 120)

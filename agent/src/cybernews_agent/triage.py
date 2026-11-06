"""FR-B: triage déterministe pré-LLM — score, ranking, dédup cross-feeds.

Évite de dépenser des tokens LLM sur du bruit et de répéter 3x la même CVE.
"""

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field

from .config import FeedConfig
from .feeds import FeedItem
from .watchlist import CompiledRule, match_text

# mots-clés à fort signal (poids 10 chacun)
KEYWORDS = [
    'exploit', 'exploited', 'in the wild', 'actively exploited', '0-day', 'zero-day',
    'ransomware', 'rce', 'remote code execution', 'critical', 'kev', 'cisa',
    'proof of concept', 'poc', 'unauthenticated', 'privilege escalation', 'cve-',
]


@dataclass
class ScoredItem:
    item: FeedItem
    score: float
    cves: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    watch_tags: list[str] = field(default_factory=list)  # PR-A: patterns whitelist matchés (title+summary)


def normalize_title(title: str) -> str:
    t = unicodedata.normalize('NFKD', title.lower())
    t = re.sub(r'[^a-z0-9]+', ' ', t).strip()
    return t


def dedup_key(item: FeedItem, cves: list[str]) -> str:
    """Clé de dédup cross-feeds : premier CVE s'il y en a, sinon hash du titre normalisé."""
    if cves:
        return 'cve:' + cves[0].upper()
    return 'title:' + hashlib.sha256(normalize_title(item.title).encode()).hexdigest()[:16]


def score_item(item: FeedItem, feed: FeedConfig, kev_set: set[str], epss: dict[str, float],
               cves: list[str], rules: list[CompiledRule] | None = None,
               whitelist_bonus: float = 0.0) -> ScoredItem:
    score = 0.0
    reasons: list[str] = []
    text = f'{item.title} {item.summary}'.lower()
    hits = [k for k in KEYWORDS if k in text]
    if hits:
        score += 10 * len(hits)
        reasons.append(f'mots-clés: {", ".join(hits[:3])}')
    kev_hits = [c for c in cves if c.upper() in kev_set]
    if kev_hits:
        score += 100
        reasons.append(f'KEV: {", ".join(kev_hits)}')
    if cves:
        score += 20
        reasons.append(f'CVE: {", ".join(cves[:2])}')
        top_epss = max((epss.get(c.upper(), 0.0) for c in cves), default=0.0)
        if top_epss:
            score += 50 * top_epss
            reasons.append(f'EPSS {top_epss:.2f}')
    # bonus récence : 0-10 selon l'âge en jours (0j = 10)
    if item.published_ts:
        import time

        age_days = max(0.0, (time.time() - item.published_ts) / 86400)
        score += max(0.0, 10 - age_days)
    score *= feed.weight
    # PR-A: bonus whitelist APRÈS la multiplication par le poids du flux
    watch_tags: list[str] = []
    if rules:
        watch_tags = match_text(f'{item.title} {item.summary}', rules)
        if watch_tags:
            score += whitelist_bonus
            reasons.append(f'périmètre: {", ".join(watch_tags[:3])}')
    return ScoredItem(item=item, score=round(score, 2), cves=cves, reasons=reasons, watch_tags=watch_tags)


def is_kev_or_itw(scored: ScoredItem, kev_set: set[str]) -> bool:
    """Plancher non négociable du mode strict : CVE listée KEV ou texte exploitée dans la nature."""
    if any(c in kev_set for c in scored.cves):
        return True
    text = f'{scored.item.title} {scored.item.summary}'.lower()
    return any(k in text for k in ('exploited', 'in the wild', 'exploitée', 'exploitee', 'dans la nature', 'activement exploit'))


def rank(scored: list[ScoredItem]) -> list[ScoredItem]:
    return sorted(scored, key=lambda s: s.score, reverse=True)

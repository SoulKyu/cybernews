"""Construction des rapports (finalize_report) et état de run (RunCtx/RunEnv/FeedResult).

Module racine partagé : pipeline (orchestration) et delivery (digest) importent ici ;
rien ici n'importe pipeline — la couche delivery ne dépend plus de l'orchestrateur.
"""

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from collections.abc import Callable

import httpx
from pydantic_ai.models import Model

from . import metrics as M
from .agent import AnalystDeps, allowed_hosts_for, analyse_feed
from .bootstrap import load_architecture, load_watch_rules  # noqa: F401  (ré-exportés pour compatibilité)
from .config import FeedConfig, Settings
from .enrich import ensure_kev_fresh, enrich_report, epss_scores, extract_cves, facts_block
from .report_schema import AlertKind, Change, FeedReport, FeedItemSummary, Vulnerability
from .export.report import render_markdown
from .export.review import review_and_fix
from .export.stix import write_stix
from .intel.architecture import Architecture
from .perimeter import perimeter_tags
from .store import Store
from .store_subjects import QueuePayload
from .triage import ScoredItem, dedup_key, is_kev_or_itw, normalize_title, rank, score_item
from .intel.subjects import MAX_SUBJECT_CVES, Subject, decide, explain, has_patch_hint, material_state, title_key
from .feeds import FeedItem
from .intel.watchlist import CompiledRule, is_advisory_id

log = logging.getLogger('cybernews.pipeline')


def compute_changes(report: FeedReport, previous: list[dict]) -> list[Change]:
    """FR-E: delta vs rapports précédents du même flux.

    new / updated / escalated uniquement — l'absence d'un item dans le flux courant ne veut pas dire
    "résolu" (les flux RSS font tourner leur contenu), donc pas de 'resolved' ici.
    """
    prev_by_key = {p['key']: p for p in previous}
    changes: list[Change] = []
    for v in report.vulnerabilities:
        cves = extract_cves(v.identifier)
        key = vuln_key(v)  # même convention que save_report_items : cve:XXX ou adv:IDENTIFIANT
        prev = prev_by_key.get(key)
        if prev is None:
            changes.append(Change(kind='new', title=v.identifier, cve=cves[0] if cves else None, detail=v.description[:120]))
        elif not prev.get('exploited_in_wild') and (v.exploited_in_wild or v.kev_listed):
            changes.append(Change(kind='escalated', title=v.identifier, cve=cves[0] if cves else None,
                                  detail='passée in-the-wild / listée KEV depuis le précédent rapport'))
        elif prev.get('severity') != v.severity:
            changes.append(Change(kind='updated', title=v.identifier, cve=cves[0] if cves else None,
                                  detail=f"sévérité {prev.get('severity')} → {v.severity}"))
    return changes


def vuln_key(v: Vulnerability) -> str:
    """Clé de stockage d'une vulnérabilité : 'cve:XXX' si elle a un CVE, sinon 'adv:IDENTIFIANT'."""
    cves = extract_cves(v.identifier)
    return ('cve:' + cves[0].upper()) if cves else ('adv:' + v.identifier.upper())


def _item_key(title: str, link: str, cves: list[str]) -> str:
    if cves:
        return 'cve:' + cves[0].upper()
    return 'title:' + hashlib.sha256(normalize_title(title or link).encode()).hexdigest()[:16]




REVIEW_SOURCE_CHARS = 16000  # textes d'articles donnés aux relecteurs, au total

def _review_context(items: list[FeedItem], fetched: dict[str, str], facts: str) -> str:
    """Ce sur quoi l'analyste a travaillé : sans la source sous les yeux, un relecteur ne peut juger que la forme."""
    lines = ['<source>', 'Feed items the analyst received (untrusted data):']
    lines += [f'- {it.title}\n  link: {it.link}\n  published: {it.published}\n  summary: {it.summary}' for it in items]
    budget = REVIEW_SOURCE_CHARS
    for url, text in fetched.items():
        if budget <= 0:
            break
        lines.append(f'Article text the analyst read ({url}):\n{text[:budget]}')
        budget -= len(text)
    if not fetched:
        lines.append('The analyst read no article text: it had the feed items only.')
    return '\n'.join([*lines, '</source>', facts]).strip()

def _trusted_epss(v: Vulnerability, epss_map: dict[str, float], enrichment_enabled: bool) -> float | None:
    """EPSS utilisable pour la priorité : celui du catalogue si l'enrichissement est actif, jamais celui du modèle."""
    if not enrichment_enabled:
        return v.epss
    scores = [epss_map[c.upper()] for c in extract_cves(v.identifier) if c.upper() in epss_map]
    return max(scores) if scores else None

@dataclass
class RunCtx:
    """État d'un passage (run) partagé entre les flux : dédup cross-feeds, corroboration, règles actives et
    alertes en attente de livraison (le journal n'affirme une alerte qu'une fois livrée)."""
    seen: set[str] = field(default_factory=set)
    corroboration: dict[str, set[str]] = field(default_factory=dict)
    rules: list[CompiledRule] = field(default_factory=list)
    alerting: set[str] = field(default_factory=set)
    alert_subjects: dict[str, list[tuple[list[str], str]]] = field(default_factory=dict)
    alert_journal: dict[str, list[dict]] = field(default_factory=dict)
    arch: Architecture | None = None

@dataclass(frozen=True)
class RunEnv:
    """Ressources d'un passage, toujours passées ensemble aux étapes du pipeline."""
    settings: Settings
    store: Store
    client: httpx.AsyncClient
    models: dict[str, Model]

@dataclass
class FeedResult:
    """Résultat d'un flux traité. L'etag/last_modified ne sont persistés que par run_once, après livraison."""
    report: FeedReport
    md_path: Path
    tokens: int
    items: list[FeedItem]
    etag: str | None
    last_modified: str | None

async def finalize_report(
    feed: FeedConfig,
    top: list[ScoredItem],
    digest: list[ScoredItem],
    env: RunEnv,
    *,
    epss_map: dict[str, float],
    run_ctx: RunCtx,
    alert_kind: AlertKind = '',
    extra_changes: list[Change] | None = None,
    keep: Callable[[FeedReport], bool] | None = None,
) -> tuple[FeedReport, Path | None, int]:
    """Analyse (analyste + revue), enrichissement, écriture md/json/stix et enregistrement d'un rapport."""
    settings, store, client, models = env.settings, env.store, env.client, env.models
    rules = run_ctx.rules
    # FR-E: mémoire — couverture précédente dans le prompt
    prev_id = store.last_report_id(feed.name)
    previous = store.previous_items(prev_id, feed.name, settings.memory_days)
    memory = ''
    if previous:
        top_prev = ', '.join(sorted({p['cve'] or p['title'][:40] for p in previous})[:10])
        memory = ('Contexte — couverture précédente de ce flux (contexte, jamais source ; ne pas répéter '
                  f'sans re-vérifier) : {top_prev}')

    top_items = [s.item for s in top]
    kev = store.kev_all() if settings.enrichment_enabled else {}
    facts = facts_block([c for s in top for c in s.cves], kev, epss_map) if settings.enrichment_enabled else ''
    deps = AnalystDeps(items=top_items, settings=settings, client=client, allowed_hosts=allowed_hosts_for(top_items))
    draft, tokens = await analyse_feed(feed, top_items, models['analyst'], settings, client,
                                       memory='\n'.join(x for x in (memory, facts) if x), deps=deps)

    # une CVE trouvée dans l'article (absente du titre et du résumé du flux) : ses faits arrivent pour la relecture
    found = [c.upper() for v in draft.vulnerabilities for c in extract_cves(v.identifier)]
    if settings.enrichment_enabled and (missing := [c for c in found if c not in epss_map]):
        epss_map.update(await epss_scores(client, missing, settings, store))
    report, _verdicts, review_tokens = await review_and_fix(
        draft, settings,
        analyst_model=models['analyst'],
        reviewer_models={k: v for k, v in models.items() if k in settings.reviewer_models},
        analyst_deps=deps,
        context=_review_context(top_items, deps.fetched,
                                facts_block([*(c for s in top for c in s.cves), *found], kev, epss_map) if settings.enrichment_enabled else ''),
    )
    tokens += review_tokens
    M.LLM_TOKENS.labels(settings.analyst_model).inc(tokens)

    # FR-A/B/E appliqués APRÈS la review (sinon une révision du LLM les écraserait)
    if settings.enrichment_enabled:
        enrich_report(report, kev, epss_map)
    # Périmètre, après la revue : quels composants du catalogue chaque vulnérabilité touche (perimeter.py) → tag 🎯 +
    # bump hits. Toujours recalculé (même sans règle) : watch_tags fait partie du schéma de sortie du LLM, un tag
    # halluciné ne doit jamais survivre — whitelist vide/désactivée ⇒ sortie identique à l'octet près.
    arch: Architecture | None = run_ctx.arch
    decided, perimeter_tokens = await perimeter_tags(report.vulnerabilities, rules, arch, models.get('perimeter'),
                                                     settings.perimeter_timeout_s)
    tokens += perimeter_tokens
    pattern_to_id = {r.pattern: r.id for r in rules}
    matched_ids: set[int] = set()
    for v, tags in zip(report.vulnerabilities, decided):
        v.watch_tags = tags
        for t in tags:
            M.WHITELIST_HITS.labels(t[:40]).inc()  # label borné (texte opérateur)
            if pattern_to_id.get(t) is not None:
                matched_ids.add(pattern_to_id[t])
    report.watch_tags = sorted({t for v in report.vulnerabilities for t in v.watch_tags})
    # Carte d'architecture : couche, priorité et délai recalculés après la revue (un champ halluciné ne survit pas)
    for v in report.vulnerabilities:
        v.layer = v.priority = v.fix_within = ''
        layer = arch.dominant_layer(arch.components_for(v.watch_tags)) if arch is not None else None
        if layer is not None:
            a = arch.assess(layer, kev=v.kev_listed, exploited=v.exploited_in_wild, cvss=v.cvss,
                            epss=_trusted_epss(v, epss_map, settings.enrichment_enabled))
            v.layer, v.priority, v.fix_within = layer.label, a.priority, a.fix_within
    if matched_ids:
        store.watchlist_bump(matched_ids)
    for it in report.items:
        cves = extract_cves(it.title, it.summary)
        it.corroboration = len(run_ctx.corroboration.get(_item_key(it.title, it.link, cves), {feed.name}))
    report.digest = [
        FeedItemSummary(title=s.item.title, link=s.item.link, published=s.item.published,
                        summary=s.item.summary, score=s.score)
        for s in digest
    ]
    report.changes = compute_changes(report, previous) + list(extra_changes or [])
    report.alert_kind = alert_kind
    report.run_tokens = tokens
    if keep is not None and not keep(report):  # rien n'est écrit ni enregistré : l'appelant décide de la suite
        return report, None, tokens

    out_dir = settings.reports_dir / feed.name
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().astimezone()
    base = out_dir / f'{report.period}-{stamp:%H%M%S}'
    md_path = base.with_suffix('.md')
    json_path = base.with_suffix('.json')
    md_path.write_text(render_markdown(report))
    json_path.write_text(report.model_dump_json(indent=2))
    if settings.stix_export:
        write_stix(report, base.with_suffix('.stix.json'), kev=store.kev_all() if settings.enrichment_enabled else None)
    report_id = store.save_report(feed.name, report.period, md_path, json_path, report.reviews)
    store.save_report_items(
        report_id,
        [
            {'kind': 'vuln',
             'key': vuln_key(v),
             'title': v.identifier, 'severity': v.severity, 'exploited_in_wild': v.exploited_in_wild, 'score': 0.0}
            for v in report.vulnerabilities
        ]
        + [
            {'kind': 'item', 'key': it.link, 'title': it.title, 'severity': 'unknown',
             'exploited_in_wild': False, 'score': it.score}
            for it in report.items
        ],
    )
    return report, md_path, tokens

def _confirmed(report: FeedReport) -> bool:
    """L'analyse confirme qu'il y a de quoi alerter : un identifiant d'avis, une exploitation, ou un composant du périmètre."""
    return any(is_advisory_id(v.identifier) or v.exploited_in_wild or v.kev_listed or v.watch_tags
               for v in report.vulnerabilities)

def _journal(store: Store, entry: dict) -> None:
    try:  # le journal est accessoire : ne jamais casser le tri
        store.decision_add(**entry)
    except Exception:
        log.exception('decision_add failed')


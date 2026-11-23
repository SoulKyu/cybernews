import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel

from . import metrics as M
from .architecture import Architecture, load_seed
from .agent import AnalystDeps, allowed_hosts_for, analyze_feed
from .config import FeedConfig, Settings
from .discord import notify_error, notify_reports
from .enrich import ensure_kev_fresh, enrich_report, epss_scores, extract_cves, facts_block
from .feeds import all_feeds, item_hash, new_items
from .models import mistral_responses
from .report import Change, FeedReport, FeedItemSummary, render_markdown
from .review import review_and_fix
from .store import Store
from .stix import write_stix
from .subjects import MAX_SUBJECT_CVES, Subject, decide, explain, has_patch_hint, material_state, title_key
from .triage import ScoredItem, dedup_key, is_kev_or_itw, normalize_title, rank, score_item
from .perimeter import perimeter_tags
from .watchlist import _CVE_LIKE_RE as ADVISORY_ID
from .watchlist import compile_rules
import hashlib

log = logging.getLogger('cybernews.pipeline')


def public_error(e: Exception) -> str:
    """Résumé d'erreur publiable sur Discord : jamais d'URL interne, de chemin ni de détail (ils restent dans les logs)."""
    if isinstance(e, httpx.HTTPStatusError):
        return f'HTTP {e.response.status_code}'
    return type(e).__name__


def build_models(settings: Settings) -> dict[str, Model]:
    """Real models via Mistral Responses API. Analyst first, then reviewers in order."""
    analyst: Model = mistral_responses(settings.analyst_model, settings)
    if settings.fallback_model:
        analyst = FallbackModel(analyst, mistral_responses(settings.fallback_model, settings))
    models: dict[str, Model] = {'analyst': analyst}
    reviewing = settings.model_copy(update={'reasoning_efforts': {**settings.reasoning_efforts, **settings.review_reasoning_efforts}})
    for name in settings.reviewer_models:
        models[name] = mistral_responses(name, reviewing)
    if settings.perimeter_model:
        models['perimeter'] = mistral_responses(settings.perimeter_model, settings)
    return models


def _anchor_messages(store: Store | None, delivered: object, json_path: Path, feed: str) -> None:
    """Ids des messages postés → rapport : un thread ouvert dessus a le même id (Q&A en thread)."""
    ids = getattr(delivered, 'message_ids', ())
    if store is None or not ids:
        return
    try:
        store.discord_messages_save(ids, json_path, feed)
    except Exception:  # le Q&A est accessoire : ne jamais casser la comptabilité de livraison
        log.exception('discord_messages_save failed')


def compute_changes(report: FeedReport, previous: list[dict]) -> list[Change]:
    """FR-E: delta vs rapports précédents du même flux.

    new / updated / escalated uniquement — l'absence d'un item dans le flux courant ne veut pas dire
    "résolu" (les flux RSS font tourner leur contenu), donc pas de 'resolved' ici.
    """
    prev_by_key = {p['key']: p for p in previous}
    changes: list[Change] = []
    for v in report.vulnerabilities:
        cves = extract_cves(v.identifier)
        # même convention de clé que save_report_items : cve:XXX ou adv:IDENTIFIANT
        key = ('cve:' + cves[0].upper()) if cves else ('adv:' + v.identifier.upper())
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


def _item_key(title: str, link: str, cves: list[str]) -> str:
    if cves:
        return 'cve:' + cves[0].upper()
    return 'title:' + hashlib.sha256(normalize_title(title or link).encode()).hexdigest()[:16]


def load_architecture(settings: Settings, store: Store) -> Architecture | None:
    """Carte d'architecture courante (graine YAML complétée, puis lue du magasin) ; None si désactivée ou vide."""
    if not settings.architecture_enabled:
        return None
    sla = None
    if settings.architecture_config:
        try:
            seed = load_seed(settings.architecture_config)
            store.arch_seed(seed)
            sla = seed['sla'] or None
        except Exception:  # YAML invalide, TypeError d'un champ mal typé… : jamais bloquer les rapports pour ça
            log.exception('architecture: graine illisible, carte courante conservée')
    layers = store.arch_layers()
    if not layers:
        return None
    arch = Architecture(layers, store.arch_deps(), store.arch_components(), sla=sla,
                        max_components=settings.architecture_max_components)
    for w in arch.warnings:
        log.warning('architecture: %s', w)
    return arch


def load_watch_rules(settings: Settings, store: Store, arch: Architecture | None = None) -> list:
    """Règles de périmètre : whitelist (seed GitOps inclus) puis composants de la carte. Une fois par run."""
    rules: list = []
    if settings.whitelist_enabled:
        for p in settings.whitelist_seed:
            store.watchlist_add(p, source='values')  # INSERT OR IGNORE : ne supprime jamais les entrées du bot
        rules, wwarnings = compile_rules(store.watchlist_all(), max_entries=settings.whitelist_max_entries)
        for w in wwarnings:
            log.warning('watchlist: %s', w)
    if arch is not None:
        by_norm = {r.norm: r for r in rules}
        for r in arch.rules:
            mine = by_norm.get(r.norm)
            if mine is None:
                rules.append(r)
            elif not set(r.aliases) <= set(mine.aliases):  # la whitelist garde son tag, la carte lui prête ses alias
                mine.aliases = sorted({*mine.aliases, *r.aliases})
                mine._re = None
    return rules


REVIEW_SOURCE_CHARS = 16000  # textes d'articles donnés aux relecteurs, au total


def _review_context(items: list, fetched: dict[str, str], facts: str) -> str:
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


def _trusted_epss(v, epss_map: dict[str, float], enrichment_enabled: bool) -> float | None:
    """EPSS utilisable pour la priorité : celui du catalogue si l'enrichissement est actif, jamais celui du modèle."""
    if not enrichment_enabled:
        return v.epss
    scores = [epss_map[c.upper()] for c in extract_cves(v.identifier) if c.upper() in epss_map]
    return max(scores) if scores else None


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
    keep: Callable[[FeedReport], bool] | None = None,
) -> tuple[FeedReport, Path | None, int]:
    """Analyse (analyste + revue), enrichissement, écriture md/json/stix et enregistrement d'un rapport."""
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
    draft, tokens = await analyze_feed(feed, top_items, models['analyst'], settings, client,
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
    arch: Architecture | None = run_ctx.get('arch')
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
        it.corroboration = len(run_ctx['corroboration'].get(_item_key(it.title, it.link, cves), {feed.name}))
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
             'key': ('cve:' + extract_cves(v.identifier)[0].upper()) if extract_cves(v.identifier) else ('adv:' + v.identifier.upper()),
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
    return any(ADVISORY_ID.match(v.identifier) or v.exploited_in_wild or v.kev_listed or v.watch_tags
               for v in report.vulnerabilities)


def _journal(store: Store, entry: dict) -> None:
    try:  # le journal est accessoire : ne jamais casser le tri
        store.decision_add(**entry)
    except Exception:
        log.exception('decision_add failed')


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
    alert_keys: list[tuple[list[str], str]] = []  # (CVE, clé de repli) de chaque alerte : le marquage résout par CVE
    done_hashes: list[str] = []  # file ou ignoré : persisté en base, donc marqué vu tout de suite
    for _key, s in sorted(scored, key=lambda ks: -ks[1].score):  # les plus pertinents d'abord (plafond d'alertes)
        it = s.item
        ih = item_hash(it)
        # un récapitulatif qui cite beaucoup de CVE ne doit pas souder des sujets sans rapport
        merge = len(s.cves) <= MAX_SUBJECT_CVES
        sub_cves = s.cves if merge else []
        key = title_key(it.title, ih) if merge else f'item:{ih}'
        top_epss = max((epss_map.get(c.upper(), 0.0) for c in s.cves), default=0.0)
        state = material_state(kev=any(c.upper() in kev_set for c in s.cves), epss=top_epss,
                               patch_hint=has_patch_hint(f'{it.title} {it.summary}'),
                               epss_delta=settings.escalation_epss_delta)
        subj = store.subject_resolve(sub_cves, key, it.title, state)
        critical = is_kev_or_itw(s, kev_set)
        action = decide(subj, critical)
        journal = explain(subj, critical, action)
        tokens = {c.upper() for c in sub_cves} or {key}
        if action in ('alert', 'escalade'):
            if tokens <= run_ctx['alerting']:
                action, journal = 'ignore', ('ignoré', 'doublon_du_cycle')  # même sujet déjà en alerte dans ce run
            elif len(alerts) >= settings.max_items_per_feed:
                action, journal = 'queue', ('reporté', 'surplus_alertes')  # flux neuf : le surplus part au digest
        entry = dict(feed=feed.name, action=journal[0], code=journal[1], item_hash=ih, subject_id=subj.id,
                     cves=s.cves, title=it.title, detail={'score': s.score, 'périmètre': s.watch_tags[:5], 'cves': len(s.cves)})
        if action in ('alert', 'escalade'):
            run_ctx['alert_journal'].setdefault(feed.name, []).append(entry)  # écrit par run_once, une fois livrée
        else:
            _journal(store, entry)
        if action in ('alert', 'escalade'):
            run_ctx['alerting'] |= tokens
            alerts.append((s, subj, action))
            alert_keys.append((sub_cves, key))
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
    run_ctx['alert_subjects'][feed.name] = alert_keys
    log.info('feed %s: %d alerte(s) (%s), %d en file', feed.name, len(alerts), kind, len(done_hashes))
    has_cve = any(s.cves for s in top)
    report, md_path, tokens = await finalize_report(
        feed, top, [], settings, store, client, models,
        epss_map=epss_map, run_ctx=run_ctx, rules=rules, alert_kind=kind,
        keep=lambda r: has_cve or _confirmed(r),
    )
    if md_path is None:
        # L'article disait « exploited » ; l'analyse n'y trouve ni identifiant, ni exploitation, ni composant du
        # périmètre (rumeur, démonstration en laboratoire) : pas d'alerte, le sujet attend le digest.
        for s, subj, _a in alerts:
            store.queue_add(subj.id, item_hash(s.item), feed.name,
                            _queue_payload(s, 'update' if subj.alerted_at or subj.digested_at else 'new'))
        for entry in run_ctx['alert_journal'].pop(feed.name, []):
            _journal(store, {**entry, 'action': 'reporté', 'code': 'alerte_non_confirmée'})
        run_ctx['alert_subjects'].pop(feed.name, None)
        store.mark_seen(feed.name, [item_hash(s.item) for s in top])
        now = datetime.now().astimezone()
        store.feed_state_update(feed.name, etag=etag, last_modified=last_modified,
                                last_success=now.isoformat(), consecutive_failures=0)
        log.info('feed %s: %d alerte(s) non confirmée(s) par l\'analyse, renvoyée(s) au digest (%d tokens)', feed.name, len(alerts), tokens)
        return None
    M.ALERTS.labels(kind).inc()
    return report, md_path, tokens, [s.item for s in top], etag, last_modified


async def process_feed(
    feed: FeedConfig,
    settings: Settings,
    store: Store,
    client: httpx.AsyncClient,
    models: dict[str, Model],
    *,
    kev_set: set[str],
    epss_map: dict[str, float],
    run_ctx: dict,
) -> tuple[FeedReport, Path, int, list, str | None, str | None] | None:
    """Traite un flux. Retourne (report, md_path, tokens, items, etag, last_modified) ou None.

    L'etag/last_modified ne sont PAS persistés ici : run_once les écrit avec mark_seen, uniquement
    après livraison Discord réussie — sinon un crash/webhook en panne + 304 = perte de rapport.
    """
    state = store.feed_state(feed.name)
    if state and state.get('paused_until'):  # pause humaine (/feed pause), distincte du backoff auto
        try:
            if datetime.fromisoformat(state['paused_until']) > datetime.now().astimezone():
                log.info('feed %s: paused until %s', feed.name, state['paused_until'])
                return None
        except ValueError:
            pass
    if state and state.get('disabled_until'):
        try:
            if datetime.fromisoformat(state['disabled_until']) > datetime.now().astimezone():
                log.info('feed %s: disabled until %s (backoff)', feed.name, state['disabled_until'])
                return None
        except ValueError:
            pass
    try:
        result = await new_items(
            feed, store, client=client,
            timeout_s=settings.fetch_timeout_s, max_bytes=settings.fetch_max_bytes,
            limit=settings.candidate_pool_size, state=state,
        )
    except httpx.HTTPError as e:
        failures = (state.get('consecutive_failures', 0) if state else 0) + 1
        backoff_s = min(2 ** failures * settings.poll_interval_s, 24 * 3600)
        store.feed_state_update(
            feed.name, consecutive_failures=failures,
            disabled_until=(datetime.now().astimezone() + timedelta(seconds=backoff_s)).isoformat()
            if failures >= 2 else None,
        )
        M.FEED_FAILURES.labels(feed.name).set(failures)
        log.warning('feed %s: fetch failed (%s), failures=%d', feed.name, e, failures)
        raise
    now = datetime.now().astimezone()
    if result is None:  # 304 — le flux n'a pas changé
        store.feed_state_update(feed.name, consecutive_failures=0, last_success=now.isoformat())
        M.FEED_LAST_SUCCESS.labels(feed.name).set(now.timestamp())
        M.FEED_FAILURES.labels(feed.name).set(0)
        log.info('feed %s: 304 not modified', feed.name)
        return None
    items, etag, last_modified = result
    if not items:
        store.feed_state_update(feed.name, etag=etag, last_modified=last_modified,
                                last_success=now.isoformat(), consecutive_failures=0)
        M.FEED_LAST_SUCCESS.labels(feed.name).set(now.timestamp())
        M.FEED_FAILURES.labels(feed.name).set(0)
        return None
    M.ITEMS_NEW.labels(feed.name).inc(len(items))

    # FR-B: scoring pré-LLM (KEV + EPSS batché en amont + mots-clés + récence × poids du flux)
    all_cves = extract_cves(*[it.title + ' ' + it.summary for it in items])
    if settings.enrichment_enabled and all_cves:
        fresh = await epss_scores(client, all_cves, settings, store)
        epss_map.update(fresh)
    scored = []
    rules: list = run_ctx.get('watchlist') or []
    for it in items:
        cves = extract_cves(it.title, it.summary)
        s = score_item(it, feed, kev_set, epss_map, cves, rules=rules,
                       whitelist_bonus=settings.whitelist_score_bonus)
        key = dedup_key(it, cves)
        run_ctx['corroboration'].setdefault(key, set()).add(feed.name)
        scored.append((key, s))
    if settings.delivery_mode == 'split':
        return await _route_split(feed, settings, store, client, models, scored, etag, last_modified,
                                  kev_set=kev_set, epss_map=epss_map, run_ctx=run_ctx, rules=rules)
    # dédup cross-feeds dans ce run : seule la 1re occurrence est analysée
    # (les clés ne sont consommées qu'après la décision strict — voir plus bas)
    to_analyze = [s for key, s in scored if key not in run_ctx['seen']]
    ranked = rank(to_analyze)
    # split par seuil de score, puis cap à max_items_per_feed ; le reste → digest
    top = [s for s in ranked if s.score >= settings.digest_score_threshold][: settings.max_items_per_feed]
    digest = ranked[len(top):]  # top est un préfixe de ranked
    if settings.whitelist_mode == 'strict' and rules:
        # strict : le périmètre EST le filtre — les matchs sont analysés même sous le seuil de score
        keep = [s for s in ranked if s.watch_tags or (settings.whitelist_strict_exempt_kev and is_kev_or_itw(s, kev_set))]
        if not keep:
            M.WHITELIST_STRICT_EMPTY.labels(feed.name).inc()
            log.info('feed %s: mode strict sans match whitelist — pas de rapport', feed.name)
            return None  # pas de fallback analyze-best en strict
        top = keep[: settings.max_items_per_feed]
        top_ids = {id(s) for s in top}
        digest = [s for s in ranked if id(s) not in top_ids]
    elif not top:
        # tout est sous le seuil → on analyse quand même le meilleur item (rien ne doit disparaître)
        top = ranked[:1]
        digest = ranked[1:]
    if not top:
        return None
    # dédup cross-feeds : on ne consomme les clés QUE du livré (analysé ou digest) —
    # un refus strict ne doit pas priver un autre flux de sa copie de la même CVE
    delivered = {id(s) for s in top} | {id(s) for s in digest}
    for key, s in scored:
        if id(s) in delivered:
            run_ctx['seen'].add(key)
    log.info('feed %s: %d new, %d analysés, %d en digest', feed.name, len(items), len(top), len(digest))

    report, md_path, tokens = await finalize_report(
        feed, top, digest, settings, store, client, models,
        epss_map=epss_map, run_ctx=run_ctx, rules=rules,
    )
    return report, md_path, tokens, items, etag, last_modified


async def run_once(
    settings: Settings,
    *,
    store: Store | None = None,
    client: httpx.AsyncClient | None = None,
    models: dict[str, Model] | None = None,
    feeds: list[FeedConfig] | None = None,
) -> list[tuple[FeedReport, Path]]:
    """Un passage sur les flux. Items + etag marqués vus UNIQUEMENT après livraison Discord réussie
    (ou Discord désactivé) — un webhook en panne ne fait ni perdre ni dupliquer de rapport."""
    started = datetime.now().astimezone()
    own_store = store is None
    own_client = client is None
    reports: list[tuple[FeedReport, Path]] = []
    errors: list[str] = []
    feed_errors: list[str] = []  # échecs de relevé isolés : journalisés et comptés, pas annoncés dans le salon
    # (feed, items, etag, last_modified) en attente de livraison
    pending: list[tuple[str, list, str | None, str | None]] = []
    tokens = 0
    alert_subjects: dict[str, list[tuple[list[str], str]]] = {}
    alert_journal: dict[str, list[dict]] = {}
    try:
        if store is None:
            store = Store(settings.db_path)
        if client is None:
            client = httpx.AsyncClient()
        if models is None:
            models = build_models(settings)
        kev_set: set[str] = set()
        epss_map: dict[str, float] = {}
        if settings.enrichment_enabled:
            await ensure_kev_fresh(client, settings, store)
            kev_set = set(store.kev_all().keys())
        arch = load_architecture(settings, store)
        run_ctx = {'seen': set(), 'corroboration': {}, 'watchlist': load_watch_rules(settings, store, arch),
                   'alerting': set(), 'alert_subjects': alert_subjects, 'alert_journal': alert_journal, 'arch': arch}
        for feed in feeds if feeds is not None else all_feeds(settings, store):
            try:
                result = await process_feed(feed, settings, store, client, models, kev_set=kev_set,
                                            epss_map=epss_map, run_ctx=run_ctx)
                if result is not None:
                    report, path, feed_tokens, items, etag, lm = result
                    tokens += feed_tokens
                    reports.append((report, path))
                    pending.append((feed.name, items, etag, lm))
            except Exception as e:
                log.exception('feed %s failed', feed.name)
                failures = (store.feed_state(feed.name) or {}).get('consecutive_failures', 0)
                if isinstance(e, httpx.HTTPError) and failures:
                    # relevé du flux en échec : un échec isolé se rattrape au cycle suivant. Une panne est annoncée
                    # une fois, au N-ième échec d'affilée ; /feed list montre la suite.
                    if failures != settings.feed_failure_alert_after:
                        feed_errors.append(f'{feed.name}: {public_error(e)}')
                    else:
                        errors.append(f'{feed.name}: flux en échec x{failures} consécutifs ({public_error(e)}, backoff actif)')
                else:
                    errors.append(f'{feed.name}: {public_error(e)}')
    except Exception as e:
        log.exception('run failed')
        errors.append(f'pipeline: {public_error(e)}')
    finally:
        # livraison par flux : on ne marque vu que ce qui a été livré
        delivery: dict[str, object] = {feed: True for feed, *_ in pending}  # bool ou DeliveryResult (truthy)
        if settings.discord_enabled and settings.discord_webhook_url:
            try:
                notify_client = client or httpx.AsyncClient()
                try:
                    if reports:
                        results = await notify_reports(
                            settings.discord_webhook_url, [r for r, _p in reports], client=notify_client,
                            fmt=settings.discord_format,
                        )
                        for (report, md_path), ok in zip(reports, results):
                            delivery[report.feed_name] = delivery.get(report.feed_name, True) and ok
                            _anchor_messages(store, ok, md_path.with_suffix('.json'), report.feed_name)
                        if not all(results):
                            M.DISCORD_FAILURES.inc()
                    if errors:
                        await notify_error(settings.discord_webhook_url, '\n'.join(errors), client=notify_client)
                finally:
                    if client is None:
                        await notify_client.aclose()
            except Exception:
                log.exception('discord notification failed')
                for feed, *_ in pending:
                    delivery[feed] = False
        if store is not None:
            now = datetime.now().astimezone()
            # dead-letter: un webhook cassé en permanence ne doit pas re-brûler des tokens LLM indéfiniment
            streak = int(store.get_meta('discord_fail_streak') or 0)
            if reports and settings.discord_enabled and not all(delivery.get(f, True) for f, *_ in pending):
                streak += 1
                errors.append(f'discord: échec de livraison x{streak} (dead-letter après {settings.discord_fail_mark_seen_after})')
            else:
                streak = 0
            store.set_meta('discord_fail_streak', str(streak))
            dead_letter = streak >= settings.discord_fail_mark_seen_after
            for feed_name, items, etag, lm in pending:
                if delivery.get(feed_name, True) or not settings.discord_enabled or dead_letter:
                    if delivery.get(feed_name, True) or not settings.discord_enabled:
                        for a_cves, a_key in alert_subjects.get(feed_name, []):
                            store.alert_mark(a_cves, a_key)  # alerte livrée : CVE et sujet publiés
                        for entry in alert_journal.get(feed_name, []):
                            _journal(store, entry)  # alerte livrée : le journal n'affirme que ce qui est parti
                    else:
                        for entry in alert_journal.get(feed_name, []):  # dead-letter : jamais envoyée
                            _journal(store, {**entry, 'action': 'ignoré', 'code': 'alerte_non_livrée'})
                    store.mark_seen(feed_name, [item_hash(it) for it in items])
                    if delivery.get(feed_name, True) or not settings.discord_enabled:
                        # last_success reflète une LIVRAISON réussie (pas un dead-letter)
                        store.feed_state_update(feed_name, etag=etag, last_modified=lm,
                                                last_success=now.isoformat(), consecutive_failures=0)
                        M.FEED_LAST_SUCCESS.labels(feed_name).set(now.timestamp())
                        M.FEED_FAILURES.labels(feed_name).set(0)
                    else:
                        # dead-letter : on marque vu pour ne pas re-brûler de tokens, mais on garde l'etag courant
                        store.feed_state_update(feed_name, etag=etag, last_modified=lm)
            try:
                store.record_run(started, ok=not (errors or feed_errors), error='\n'.join(errors + feed_errors) or None, tokens=tokens)
            except Exception:
                log.exception('record_run failed')
        M.CYCLES.labels('ok' if not (errors or feed_errors) else 'error').inc()
        if own_client and client is not None:
            await client.aclose()
        if own_store and store is not None:
            store.close()
    log.info('run finished: %d report(s), %d error(s), %d tokens', len(reports), len(errors) + len(feed_errors), tokens)
    return reports

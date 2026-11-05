import logging
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel

from .agent import AnalystDeps, allowed_hosts_for, analyze_feed
from .config import FeedConfig, Settings, load_feeds
from .discord import notify_error, notify_reports
from .enrich import ensure_kev_fresh, enrich_report, epss_score, extract_cves
from .feeds import item_hash, new_items
from . import metrics as M
from .models import mistral_responses
from .report import Change, FeedReport, FeedItemSummary, render_markdown
from .review import review_and_fix
from .store import Store
from .stix import write_stix
from .triage import dedup_key, rank, score_item

log = logging.getLogger('cybernews.pipeline')


def build_models(settings: Settings) -> dict[str, Model]:
    """Real models via Mistral Responses API. Analyst first, then reviewers in order."""
    analyst: Model = mistral_responses(settings.analyst_model, settings)
    if settings.fallback_model:
        analyst = FallbackModel(analyst, mistral_responses(settings.fallback_model, settings))
    models: dict[str, Model] = {'analyst': analyst}
    for name in settings.reviewer_models:
        models[name] = mistral_responses(name, settings)
    return models


def compute_changes(report: FeedReport, previous: list[dict]) -> list[Change]:
    """FR-E: delta vs rapports précédents du même flux (new / updated / escalated / resolved)."""
    prev_by_cve = {p['cve']: p for p in previous if p.get('cve')}
    prev_by_link = {p['link']: p for p in previous}
    changes: list[Change] = []
    seen_keys: set[str] = set()
    for v in report.vulnerabilities:
        cve = v.identifier.upper()
        prev = prev_by_cve.get(cve)
        if prev is None:
            changes.append(Change(kind='new', title=v.identifier, cve=cve, detail=v.description[:120]))
            seen_keys.add('cve:' + cve)
        else:
            seen_keys.add('cve:' + cve)
            if not prev.get('exploited_in_wild') and (v.exploited_in_wild or v.kev_listed):
                changes.append(Change(kind='escalated', title=v.identifier, cve=cve,
                                      detail='passée in-the-wild / listée KEV depuis le précédent rapport'))
            elif prev.get('severity') != v.severity:
                changes.append(Change(kind='updated', title=v.identifier, cve=cve,
                                      detail=f"sévérité {prev.get('severity')} → {v.severity}"))
    for it in report.items:
        key = 'link:' + it.link
        if key in seen_keys:
            continue
        seen_keys.add(key)
    for p in previous:
        key = ('cve:' + p['cve']) if p.get('cve') else ('link:' + p['link'])
        if key not in seen_keys:
            changes.append(Change(kind='resolved', title=p['title'], cve=p.get('cve'),
                                  detail='plus présent dans le flux'))
    return changes


async def process_feed(
    feed: FeedConfig,
    settings: Settings,
    store: Store,
    client: httpx.AsyncClient,
    models: dict[str, Model],
    *,
    kev_set: set[str],
    run_ctx: dict,
) -> tuple[FeedReport, Path, int, list] | None:
    """Traite un flux : fetch conditionnel → triage/dédup → analyse → enrichissement → delta → review → fichiers.

    Ne marque PAS les items comme vus : c'est run_once qui le fait après livraison Discord réussie.
    Retourne (report, md_path, tokens, items) ou None si rien de nouveau / flux désactivé.
    """
    # FR-D: santé du flux — backoff auto après échecs répétés
    state = store.feed_state(feed.name)
    if state and state.get('disabled_until'):
        try:
            if datetime.fromisoformat(state['disabled_until']) > datetime.now().astimezone():
                log.info('feed %s: disabled until %s (backoff)', feed.name, state['disabled_until'])
                return None
        except ValueError:
            pass
    try:
        result = await new_items(
            feed,
            store,
            client=client,
            timeout_s=settings.fetch_timeout_s,
            max_bytes=settings.fetch_max_bytes,
            limit=settings.max_items_per_feed,
            state=state,
        )
    except httpx.HTTPError as e:
        failures = (state.get('consecutive_failures', 0) if state else 0) + 1
        backoff_s = min(2 ** failures * settings.poll_interval_s, 24 * 3600)
        store.feed_state_update(
            feed.name,
            consecutive_failures=failures,
            disabled_until=(datetime.now().astimezone() + timedelta(seconds=backoff_s)).isoformat()
            if failures >= 2 else None,
        )
        M.FEED_FAILURES.labels(feed.name).set(failures)
        log.warning('feed %s: fetch failed (%s), failures=%d', feed.name, e, failures)
        raise
    if result is None:  # 304
        store.feed_state_update(feed.name, consecutive_failures=0)
        log.info('feed %s: 304 not modified', feed.name)
        return None
    items, etag, last_modified = result
    store.feed_state_update(
        feed.name, etag=etag, last_modified=last_modified,
        last_success=datetime.now().astimezone().isoformat(), consecutive_failures=0,
    )
    M.FEED_LAST_SUCCESS.labels(feed.name).set(datetime.now().astimezone().timestamp())
    if not items:
        return None
    M.ITEMS_NEW.labels(feed.name).inc(len(items))

    # FR-B: scoring + dédup cross-feeds dans ce run
    scored = []
    for it in items:
        cves = extract_cves(it.title, it.summary)
        s = score_item(it, feed, kev_set, {}, cves)
        key = dedup_key(it, cves)
        run_ctx['corroboration'].setdefault(key, set()).add(feed.name)
        scored.append((key, s))
    to_analyze = [s for key, s in scored if key not in run_ctx['seen']]
    for key, _s in scored:
        run_ctx['seen'].add(key)
    ranked = rank(to_analyze)
    top = ranked[: settings.max_items_per_feed]
    digest = ranked[settings.max_items_per_feed :]
    if not top:
        log.info('feed %s: %d item(s) déjà vus cross-feeds, rien à analyser', feed.name, len(items))
        return None
    log.info('feed %s: %d new, %d analysés (top score), %d en digest', feed.name, len(items), len(top), len(digest))

    # FR-E: mémoire — couverture précédente injectée dans le prompt
    prev_id = store.last_report_id(feed.name)
    previous = store.previous_items(prev_id, feed.name, settings.memory_days)
    memory = ''
    if previous:
        top_prev = ', '.join(sorted({p['cve'] or p['title'][:40] for p in previous})[:10])
        memory = (
            'Contexte — couverture précédente de ce flux (traite-la comme contexte, jamais comme source, '
            f'ne la répète pas sans re-vérifier) : {top_prev}'
        )

    draft, tokens = await analyze_feed(
        feed, [s.item for s in top], models['analyst'], settings, client, memory=memory
    )

    # FR-A: enrichissement déterministe post-LLM (KEV fait foi)
    if settings.enrichment_enabled:
        all_cves = extract_cves(*[it.title + ' ' + it.summary for it in items], *[v.identifier for v in draft.vulnerabilities])
        epss_map: dict[str, float] = {}
        for cve in all_cves:
            score = await epss_score(client, cve, settings, store)
            if score is not None:
                epss_map[cve] = score
        kev = store.kev_all()
        enrich_report(draft, kev, epss_map)

    # FR-B: dédup — corroboration par nb de flux + section digest
    for it in draft.items:
        cves = extract_cves(it.title, it.summary)
        key = dedup_key_from_parts(it.title, it.link, cves)
        it.corroboration = len(run_ctx['corroboration'].get(key, {feed.name}))
    draft.digest = [
        FeedItemSummary(title=s.item.title, link=s.item.link, published=s.item.published,
                        summary=s.item.summary, score=s.score)
        for s in digest
    ]

    # FR-E: delta vs précédent
    draft.changes = compute_changes(draft, previous)

    deps = AnalystDeps(items=[s.item for s in top], settings=settings, client=client, allowed_hosts=allowed_hosts_for([s.item for s in top]))
    report, _verdicts, review_tokens = await review_and_fix(
        draft, settings,
        analyst_model=models['analyst'],
        reviewer_models={k: v for k, v in models.items() if k != 'analyst'},
        analyst_deps=deps,
    )
    tokens += review_tokens
    report.run_tokens = tokens
    M.LLM_TOKENS.labels(settings.analyst_model).inc(tokens)

    out_dir = settings.reports_dir / feed.name
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().astimezone()
    base = out_dir / f'{report.period}-{stamp:%H%M%S}'
    md_path = base.with_suffix('.md')
    json_path = base.with_suffix('.json')
    md_path.write_text(render_markdown(report))
    json_path.write_text(report.model_dump_json(indent=2))
    if settings.stix_export:
        write_stix(report, base.with_suffix('.stix.json'))  # FR-J
    report_id = store.save_report(feed.name, report.period, md_path, json_path, report.reviews)
    store.save_report_items(
        report_id,
        [
            {'cve': v.identifier if v.identifier.upper().startswith('CVE-') else None,
             'title': v.identifier, 'link': (report.sources[0] if report.sources else ''),
             'severity': v.severity, 'exploited_in_wild': v.exploited_in_wild, 'score': 0.0}
            for v in report.vulnerabilities
        ]
        + [
            {'cve': cves[0] if (cves := extract_cves(it.title, it.summary)) else None,
             'title': it.title, 'link': it.link, 'severity': 'unknown',
             'exploited_in_wild': False, 'score': it.score}
            for it in report.items
        ],
    )
    return report, md_path, tokens, items


def dedup_key_from_parts(title: str, link: str, cves: list[str]) -> str:
    from .triage import dedup_key as _dk, normalize_title
    import hashlib

    if cves:
        return 'cve:' + cves[0].upper()
    return 'title:' + hashlib.sha256(normalize_title(title or link).encode()).hexdigest()[:16]


async def run_once(
    settings: Settings,
    *,
    store: Store | None = None,
    client: httpx.AsyncClient | None = None,
    models: dict[str, Model] | None = None,
    feeds: list[FeedConfig] | None = None,
) -> list[tuple[FeedReport, Path]]:
    """Un passage sur les flux. Les items ne sont marqués vus qu'après livraison Discord réussie
    (ou si Discord est désactivé) — un webhook en panne ne fait pas perdre de rapport."""
    started = datetime.now().astimezone()
    own_store = store is None
    own_client = client is None
    reports: list[tuple[FeedReport, Path]] = []
    errors: list[str] = []
    pending: list[tuple[str, list]] = []  # (feed, items) à marquer vus après livraison
    tokens = 0
    try:
        if store is None:
            store = Store(settings.db_path)
        if client is None:
            client = httpx.AsyncClient()
        if models is None:
            models = build_models(settings)
        kev_set: set[str] = set()
        if settings.enrichment_enabled:
            await ensure_kev_fresh(client, settings, store)
            kev_set = set(store.kev_all().keys())
        run_ctx = {'seen': set(), 'corroboration': {}}
        for feed in feeds if feeds is not None else load_feeds(settings.feeds_config):
            try:
                result = await process_feed(feed, settings, store, client, models, kev_set=kev_set, run_ctx=run_ctx)
                if result is not None:
                    report, path, feed_tokens, items = result
                    tokens += feed_tokens
                    reports.append((report, path))
                    pending.append((feed.name, items))
            except Exception as e:
                log.exception('feed %s failed', feed.name)
                errors.append(f'{feed.name}: {type(e).__name__}: {e}')
                st = store.feed_state(feed.name) or {}
                if st.get('consecutive_failures', 0) >= settings.feed_failure_alert_after:
                    errors.append(f'{feed.name}: flux en échec x{st["consecutive_failures"]} consécutifs (backoff actif)')
    except Exception as e:
        log.exception('run failed')
        errors.append(f'pipeline: {type(e).__name__}: {e}')
    finally:
        delivered = True
        if settings.discord_enabled and settings.discord_webhook_url:
            try:
                notify_client = client or httpx.AsyncClient()
                try:
                    if reports:
                        delivered = await notify_reports(
                            settings.discord_webhook_url, [r for r, _p in reports], client=notify_client
                        )
                        if not delivered:
                            M.DISCORD_FAILURES.inc()
                    if errors:
                        await notify_error(settings.discord_webhook_url, '\n'.join(errors), client=notify_client)
                finally:
                    if client is None:
                        await notify_client.aclose()
            except Exception:
                log.exception('discord notification failed')
                delivered = False
        # mark seen seulement si livré (ou pas de Discord) → pas de perte de rapport
        if store is not None and (delivered or not settings.discord_enabled):
            for feed_name, items in pending:
                store.mark_seen(feed_name, [item_hash(it) for it in items])
        if store is not None:
            try:
                store.record_run(started, ok=not errors, error='\n'.join(errors) or None, tokens=tokens)
            except Exception:
                log.exception('record_run failed')
        M.CYCLES.labels('ok' if not errors else 'error').inc()
        if own_client and client is not None:
            await client.aclose()
        if own_store and store is not None:
            store.close()
    log.info('run finished: %d report(s), %d error(s), %d tokens', len(reports), len(errors), tokens)
    return reports

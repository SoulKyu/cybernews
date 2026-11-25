import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel

from . import metrics as M
from .intel.architecture import Architecture, load_seed
from .agent import AnalystDeps, allowed_hosts_for, analyse_feed
from .config import FeedConfig, Settings
from .delivery.discord import notify_error, notify_reports
from .enrich import ensure_kev_fresh, enrich_report, epss_scores, extract_cves, facts_block
from .feeds import all_feeds, item_hash, new_items
from .bootstrap import anchor_messages, load_architecture, load_watch_rules
from .models import build_models, mistral_responses
from .reporting import FeedResult, RunCtx, RunEnv, _confirmed, _journal, finalize_report
from .report_schema import Change, FeedReport, FeedItemSummary, Vulnerability
from .export.report import render_markdown
from .export.review import review_and_fix
from .store import CLEAR, Store
from .store_subjects import QueuePayload
from .export.stix import write_stix
from .intel.subjects import MAX_SUBJECT_CVES, Subject, decide, explain, has_patch_hint, material_state, title_key
from .triage import ScoredItem, dedup_key, is_kev_or_itw, normalize_title, rank, score_item
from .perimeter import perimeter_tags
from .intel.watchlist import is_advisory_id
from .intel.watchlist import compile_rules
import hashlib

log = logging.getLogger('cybernews.pipeline')

def public_error(e: Exception) -> str:
    """Résumé d'erreur publiable sur Discord : jamais d'URL interne, de chemin ni de détail (ils restent dans les logs)."""
    if isinstance(e, httpx.HTTPStatusError):
        return f'HTTP {e.response.status_code}'
    return type(e).__name__







def _queue_payload(s: ScoredItem, kind: str) -> QueuePayload:
    it = s.item
    return {'title': it.title, 'link': it.link, 'guid': it.guid, 'published': it.published,
            'summary': it.summary, 'published_ts': it.published_ts, 'score': s.score,
            'cves': s.cves, 'watch_tags': s.watch_tags, 'kind': kind}

def _mark_feed_success(store: Store, feed_name: str, now: datetime, *, etag: str | None = None,
                       last_modified: str | None = None) -> None:
    """Relévé/livraison OK : état en base + les deux jauges, toujours ensemble (elles ne doivent jamais diverger)."""
    store.feed_state_update(feed_name, etag=etag, last_modified=last_modified,
                            last_success=now.isoformat(), consecutive_failures=0)
    M.FEED_LAST_SUCCESS.labels(feed_name).set(now.timestamp())
    M.FEED_FAILURES.labels(feed_name).set(0)

async def _route_split(
    feed: FeedConfig, env: RunEnv,
    scored: list[tuple[str, ScoredItem]], etag: str | None, last_modified: str | None, *,
    kev_set: set[str], epss_map: dict[str, float], run_ctx: RunCtx,
) -> FeedResult | None:
    """Livraison scindée : alerte (analysée tout de suite) / file du digest / ignoré. Aucun LLM hors alerte."""
    settings, store, client, models = env.settings, env.store, env.client, env.models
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
            if tokens <= run_ctx.alerting:
                action, journal = 'ignore', ('ignoré', 'doublon_du_cycle')  # même sujet déjà en alerte dans ce run
            elif len(alerts) >= settings.max_items_per_feed:
                action, journal = 'queue', ('reporté', 'surplus_alertes')  # flux neuf : le surplus part au digest
        entry = dict(feed=feed.name, action=journal[0], code=journal[1], item_hash=ih, subject_id=subj.id,
                     cves=s.cves, title=it.title, detail={'score': s.score, 'périmètre': s.watch_tags[:5], 'cves': len(s.cves)})
        if action in ('alert', 'escalade'):
            run_ctx.alert_journal.setdefault(feed.name, []).append(entry)  # écrit par run_once, une fois livrée
        else:
            _journal(store, entry)
        if action in ('alert', 'escalade'):
            run_ctx.alerting |= tokens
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
        _mark_feed_success(store, feed.name, now, etag=etag, last_modified=last_modified)
        return None
    kind = 'escalate' if all(a in ('escalade', 'escalate') for _s, _sub, a in alerts) else 'alert'
    top = [s for s, _sub, _a in alerts]
    run_ctx.alert_subjects[feed.name] = alert_keys
    log.info('feed %s: %d alerte(s) (%s), %d en file', feed.name, len(alerts), kind, len(done_hashes))
    has_cve = any(s.cves for s in top)
    report, md_path, tokens = await finalize_report(
        feed, top, [], env,
        epss_map=epss_map, run_ctx=run_ctx, alert_kind=kind,
        keep=lambda r: has_cve or _confirmed(r),
    )
    if md_path is None:
        # L'article disait « exploited » ; l'analyse n'y trouve ni identifiant, ni exploitation, ni composant du
        # périmètre (rumeur, démonstration en laboratoire) : pas d'alerte, le sujet attend le digest.
        for s, subj, _a in alerts:
            store.queue_add(subj.id, item_hash(s.item), feed.name,
                            _queue_payload(s, 'update' if subj.alerted_at or subj.digested_at else 'new'))
        for entry in run_ctx.alert_journal.pop(feed.name, []):
            _journal(store, {**entry, 'action': 'reporté', 'code': 'alerte_non_confirmée'})
        run_ctx.alert_subjects.pop(feed.name, None)
        store.mark_seen(feed.name, [item_hash(s.item) for s in top])
        now = datetime.now().astimezone()
        _mark_feed_success(store, feed.name, now, etag=etag, last_modified=last_modified)
        log.info('feed %s: %d alerte(s) non confirmée(s) par l\'analyse, renvoyée(s) au digest (%d tokens)', feed.name, len(alerts), tokens)
        return None
    M.ALERTS.labels(kind).inc()
    return FeedResult(report, md_path, tokens, [s.item for s in top], etag, last_modified)

def _deferred_until(state: dict | None, key: str, now: datetime) -> str | None:
    """Valeur ISO du champ `key` (paused_until/disabled_until) si elle est encore dans le futur, sinon None.
    Une valeur illisible en base est loguée et ignorée (fail-open)."""
    raw = (state or {}).get(key)
    if not raw:
        return None
    try:
        until = datetime.fromisoformat(raw)
    except ValueError:
        log.warning('feed state: %s illisible en base (%r), ignoré', key, raw)
        return None
    return raw if until > now else None

async def process_feed(
    feed: FeedConfig,
    env: RunEnv,
    *,
    kev_set: set[str],
    epss_map: dict[str, float],
    run_ctx: RunCtx,
) -> FeedResult | None:
    """Traite un flux. Retourne le FeedResult ou None.

    L'etag/last_modified ne sont PAS persistés ici : run_once les écrit avec mark_seen, uniquement
    après livraison Discord réussie — sinon un crash/webhook en panne + 304 = perte de rapport.
    """
    settings, store, client, models = env.settings, env.store, env.client, env.models
    state = store.feed_state(feed.name)
    now = datetime.now().astimezone()
    if paused := _deferred_until(state, 'paused_until', now):  # pause humaine (/feed pause), distincte du backoff auto
        log.info('feed %s: paused until %s', feed.name, paused)
        return None
    if backoff := _deferred_until(state, 'disabled_until', now):
        log.info('feed %s: disabled until %s (backoff)', feed.name, backoff)
        return None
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
            if failures >= 2 else CLEAR,
        )
        M.FEED_FAILURES.labels(feed.name).set(failures)
        log.warning('feed %s: fetch failed (%s), failures=%d', feed.name, e, failures)
        raise
    now = datetime.now().astimezone()
    if result is None:  # 304 — le flux n'a pas changé
        _mark_feed_success(store, feed.name, now)
        log.info('feed %s: 304 not modified', feed.name)
        return None
    items, etag, last_modified = result
    if not items:
        _mark_feed_success(store, feed.name, now, etag=etag, last_modified=last_modified)
        return None
    M.ITEMS_NEW.labels(feed.name).inc(len(items))

    # FR-B: scoring pré-LLM (KEV + EPSS batché en amont + mots-clés + récence × poids du flux)
    all_cves = extract_cves(*[it.title + ' ' + it.summary for it in items])
    if settings.enrichment_enabled and all_cves:
        fresh = await epss_scores(client, all_cves, settings, store)
        epss_map.update(fresh)
    scored = []
    rules: list = run_ctx.rules
    for it in items:
        cves = extract_cves(it.title, it.summary)
        s = score_item(it, feed, kev_set, epss_map, cves, rules=rules,
                       whitelist_bonus=settings.whitelist_score_bonus)
        key = dedup_key(it, cves)
        run_ctx.corroboration.setdefault(key, set()).add(feed.name)
        scored.append((key, s))
    if settings.delivery_mode == 'split':
        return await _route_split(feed, env, scored, etag, last_modified,
                                  kev_set=kev_set, epss_map=epss_map, run_ctx=run_ctx)
    # dédup cross-feeds dans ce run : seule la 1re occurrence est analysée
    # (les clés ne sont consommées qu'après la décision strict — voir plus bas)
    to_analyze = [s for key, s in scored if key not in run_ctx.seen]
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
    key_by_id = {id(s): key for key, s in scored}  # les listes top/digest réutilisent les objets de scored
    for s in top + digest:
        run_ctx.seen.add(key_by_id[id(s)])
    log.info('feed %s: %d new, %d analysés, %d en digest', feed.name, len(items), len(top), len(digest))

    report, md_path, tokens = await finalize_report(
        feed, top, digest, env,
        epss_map=epss_map, run_ctx=run_ctx,
    )
    return FeedResult(report, md_path, tokens, items, etag, last_modified)

def _confirm_delivery(store: Store, pending: list, delivery: dict, run_ctx: RunCtx, *, discord_enabled: bool,
                      dead_letter: bool, now: datetime) -> None:
    """Comptabilité post-livraison : ne marque vu/état que ce qui a été livré (ou dead-letter), et le journal
    des alertes n'affirme que ce qui est réellement parti."""
    for feed_name, items, etag, lm in pending:
        delivered = delivery.get(feed_name, True) or not discord_enabled
        if delivered or dead_letter:
            if delivered:
                for a_cves, a_key in run_ctx.alert_subjects.get(feed_name, []):
                    store.alert_mark(a_cves, a_key)  # alerte livrée : CVE et sujet publiés
                for entry in run_ctx.alert_journal.get(feed_name, []):
                    _journal(store, entry)  # alerte livrée : le journal n'affirme que ce qui est parti
            else:
                for entry in run_ctx.alert_journal.get(feed_name, []):  # dead-letter : jamais envoyée
                    _journal(store, {**entry, 'action': 'ignoré', 'code': 'alerte_non_livrée'})
            store.mark_seen(feed_name, [item_hash(it) for it in items])
            if delivered:
                # last_success reflète une LIVRAISON réussie (pas un dead-letter)
                _mark_feed_success(store, feed_name, now, etag=etag, last_modified=lm)
            else:
                # dead-letter : on marque vu pour ne pas re-brûler de tokens, mais on garde l'etag courant
                store.feed_state_update(feed_name, etag=etag, last_modified=lm)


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
            await ensure_kev_fresh(settings, store, client)
            kev_set = set(store.kev_all().keys())
        arch = load_architecture(settings, store)
        env = RunEnv(settings=settings, store=store, client=client, models=models)
        run_ctx = RunCtx(rules=load_watch_rules(settings, store, arch), arch=arch)
        for feed in feeds if feeds is not None else all_feeds(settings, store):
            try:
                result = await process_feed(feed, env, kev_set=kev_set, epss_map=epss_map, run_ctx=run_ctx)
                if result is not None:
                    tokens += result.tokens
                    reports.append((result.report, result.md_path))
                    pending.append((feed.name, result.items, result.etag, result.last_modified))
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
                            anchor_messages(store, ok, md_path.with_suffix('.json'), report.feed_name)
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
            _confirm_delivery(store, pending, delivery, run_ctx, discord_enabled=settings.discord_enabled,
                              dead_letter=dead_letter, now=now)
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

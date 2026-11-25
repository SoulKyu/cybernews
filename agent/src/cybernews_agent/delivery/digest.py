"""Digest quotidien : analyse la file une fois par jour et la poste en un seul rapport."""

import logging
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from typing import cast

import httpx
from pydantic_ai.models import Model

from .. import metrics as M
from ..config import FeedConfig, Settings
from .discord import notify_reports
from ..enrich import epss_scores
from ..feeds import FeedItem
from ..bootstrap import anchor_messages, load_architecture, load_watch_rules
from ..models import build_models
from ..reporting import FeedResult, RunCtx, RunEnv, finalize_report
from ..store_subjects import QueuePayload
from ..report_schema import Change
from ..store import Store
from ..triage import ScoredItem

log = logging.getLogger('cybernews.digest')
DIGEST_FEED = 'quotidien'
DIGEST_MAX_LINES = 100  # sujets listés en une ligne après les `digest_max_items` analysés ; le surplus reste en file
DIGEST_RETRY_AFTER = timedelta(hours=1)  # pause après un échec : pas de ré-analyse LLM à chaque cycle de 10 min


def _scored(row: dict) -> ScoredItem:
    p = cast('QueuePayload', row['item'])
    item = FeedItem(title=p['title'], link=p['link'], guid=p['guid'], published=p['published'],
                    summary=p['summary'], published_ts=p['published_ts'])
    return ScoredItem(item=item, score=p['score'], cves=p['cves'], watch_tags=p['watch_tags'])


async def run_digest(settings: Settings, store: Store, client: httpx.AsyncClient,
                     models: dict[str, Model]) -> bool | None:
    """None : file vide (rien posté). True : livré (ou Discord désactivé). False : échec, file conservée."""
    rows = store.queue_all()
    if not rows:
        return None
    # un élément par sujet (le meilleur score) : la même CVE vue sur 3 flux n'apparaît qu'une fois
    best: dict[int, tuple[dict, ScoredItem]] = {}
    for r in rows:
        s = _scored(r)
        if r['subject_id'] not in best or s.score > best[r['subject_id']][1].score:
            best[r['subject_id']] = (r, s)
    # le périmètre d'abord, puis le score ; seuls les sujets réellement rendus sont publiés, le reste attend demain
    ordered = sorted(best.values(), key=lambda rs: (not rs[1].watch_tags, -rs[1].score))
    included = ordered[: settings.digest_max_items + DIGEST_MAX_LINES]
    top = [s for _r, s in included[: settings.digest_max_items]]
    rest = [s for _r, s in included[settings.digest_max_items:]]
    updates = [Change(kind='updated', title=r['item']['title'], cve=(r['item']['cves'] or [None])[0])
               for r, _s in included if r['item'].get('kind') == 'update']
    feed = FeedConfig(name=DIGEST_FEED, url='', category='digest')
    arch = load_architecture(settings, store)
    rules = load_watch_rules(settings, store, arch)
    run_ctx = RunCtx(rules=rules, arch=arch)
    epss_map: dict[str, float] = {}
    if settings.enrichment_enabled:
        cves = sorted({c for s in top for c in s.cves})
        if cves:
            epss_map = await epss_scores(client, cves, settings, store)
    env = RunEnv(settings=settings, store=store, client=client, models=models)
    report, md_path, _tokens = await finalize_report(
        feed, top, rest, env, epss_map=epss_map, run_ctx=run_ctx,
        alert_kind='digest', extra_changes=updates,
    )
    delivered = True
    if settings.discord_enabled and settings.discord_webhook_url:
        results = await notify_reports(settings.discord_webhook_url, [report], client=client, fmt=settings.discord_format,
                                       thread_token=settings.discord_bot_token if settings.digest_thread else '')
        delivered = bool(results and results[0])
        if delivered:
            anchor_messages(store, results[0], md_path.with_suffix('.json'), DIGEST_FEED)
    if not delivered:
        M.DISCORD_FAILURES.inc()
        log.warning('digest: livraison Discord en échec, file conservée')
        return False
    published = {r['subject_id'] for r, _s in included}
    for r, sc in included:
        try:
            store.decision_add(feed=DIGEST_FEED, action='digest_publié', code='publié_au_digest', item_hash=r['item_hash'],
                               subject_id=r['subject_id'], cves=sc.cves, title=sc.item.title,
                               detail={'score': sc.score, 'périmètre': sc.watch_tags[:5]})
        except Exception:
            log.exception('decision_add failed')
    store.subject_mark_digested(published)
    store.queue_clear([r['id'] for r in rows if r['subject_id'] in published])
    M.DIGEST_LAST_SUCCESS.set(datetime.now().timestamp())
    M.DIGEST_ITEMS.set(len(published))
    log.info('digest: %d sujet(s) publié(s), %d reporté(s)', len(published), len(best) - len(published))
    return True


def digest_due(now: datetime, hour: int, last_date: str | None) -> bool:
    """Vrai à partir de `hour` (heure locale de `now`) si aucun digest n'est encore parti ce jour-là."""
    return now.hour >= hour and last_date != now.date().isoformat()


async def maybe_run_digest(settings: Settings, *, now: datetime | None = None,
                           models: dict[str, Model] | None = None,
                           client: httpx.AsyncClient | None = None) -> bool | None:
    """Appelé à chaque cycle. En `legacy` ou hors fenêtre : None. Échec de livraison : retenté au cycle suivant."""
    if settings.delivery_mode != 'split':
        return None
    now = now or datetime.now(ZoneInfo(settings.digest_tz))
    store = Store(settings.db_path)
    own_client = client is None
    try:
        if not digest_due(now, settings.digest_hour, store.get_meta('last_digest_date')):
            return None
        retry_after = store.get_meta('digest_retry_after')
        if retry_after and now < datetime.fromisoformat(retry_after):
            return None  # échec récent : on ne ré-analyse pas toutes les 10 minutes
        client = client or httpx.AsyncClient()
        try:
            result = await run_digest(settings, store, client,
                                      models if models is not None else build_models(settings))
        except Exception:
            store.set_meta('digest_retry_after', (now + DIGEST_RETRY_AFTER).isoformat())
            raise
        if result is False:
            streak = int(store.get_meta('digest_fail_streak') or 0) + 1
            if streak >= settings.discord_fail_mark_seen_after:
                # dead-letter : un message refusé en boucle ne doit pas reposter chaque heure les autres en double
                log.error('digest: %d échecs de livraison consécutifs, file abandonnée', streak)
                rows = store.queue_all()
                store.subject_mark_digested({r['subject_id'] for r in rows})
                store.queue_clear([r['id'] for r in rows])
                store.set_meta('digest_fail_streak', '0')
                store.set_meta('digest_retry_after', '')
                store.set_meta('last_digest_date', now.date().isoformat())
            else:
                store.set_meta('digest_fail_streak', str(streak))
                store.set_meta('digest_retry_after', (now + DIGEST_RETRY_AFTER).isoformat())
        else:  # None (file vide) ou True : la journée est faite
            store.set_meta('digest_fail_streak', '0')
            store.set_meta('digest_retry_after', '')
            store.set_meta('last_digest_date', now.date().isoformat())
        return result
    finally:
        if own_client and client is not None:
            await client.aclose()
        store.close()

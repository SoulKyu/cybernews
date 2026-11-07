"""Digest quotidien : analyse la file une fois par jour et la poste en un seul rapport."""

import logging
from datetime import datetime

import httpx
from pydantic_ai.models import Model

from . import metrics as M
from .config import FeedConfig, Settings
from .discord import notify_reports
from .feeds import FeedItem
from .pipeline import _anchor_messages, finalize_report, load_watch_rules
from .report import Change
from .store import Store
from .triage import ScoredItem

log = logging.getLogger('cybernews.digest')
DIGEST_FEED = 'quotidien'


def _scored(row: dict) -> ScoredItem:
    p = row['item']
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
    # le périmètre d'abord, puis le score
    ordered = sorted(best.values(), key=lambda rs: (not rs[1].watch_tags, -rs[1].score))
    top = [s for _r, s in ordered[: settings.digest_max_items]]
    rest = [s for _r, s in ordered[settings.digest_max_items:]]
    updates = [Change(kind='updated', title=r['item']['title'], cve=(r['item']['cves'] or [None])[0])
               for r, _s in ordered if r['item'].get('kind') == 'update']
    feed = FeedConfig(name=DIGEST_FEED, url='', category='digest')
    rules = load_watch_rules(settings, store)
    run_ctx = {'seen': set(), 'corroboration': {}, 'watchlist': rules}
    report, md_path, _tokens = await finalize_report(
        feed, top, rest, settings, store, client, models, epss_map={}, run_ctx=run_ctx, rules=rules,
        alert_kind='digest', extra_changes=updates,
    )
    delivered = True
    if settings.discord_enabled and settings.discord_webhook_url:
        results = await notify_reports(settings.discord_webhook_url, [report], client=client,
                                       fmt=settings.discord_format)
        delivered = bool(results and results[0])
        if delivered:
            _anchor_messages(store, results[0], md_path.with_suffix('.json'), DIGEST_FEED)
    if not delivered:
        M.DISCORD_FAILURES.inc()
        log.warning('digest: livraison Discord en échec, file conservée')
        return False
    store.subject_mark_digested(list(best))
    store.queue_clear([r['id'] for r in rows])
    M.DIGEST_LAST_SUCCESS.set(datetime.now().timestamp())
    M.DIGEST_ITEMS.set(len(best))
    log.info('digest: %d sujet(s) publié(s)', len(best))
    return True

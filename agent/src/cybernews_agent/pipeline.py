import logging
from datetime import datetime
from pathlib import Path

import httpx
from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel

from .agent import AnalystDeps, allowed_hosts_for, analyze_feed
from .config import FeedConfig, Settings, load_feeds
from .discord import notify_error, notify_reports
from .feeds import item_hash, new_items
from .models import mistral_responses
from .report import FeedReport, render_markdown
from .review import review_and_fix
from .store import Store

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


async def process_feed(
    feed: FeedConfig,
    settings: Settings,
    store: Store,
    client: httpx.AsyncClient,
    models: dict[str, Model],
) -> tuple[FeedReport, Path, int] | None:
    """Analyze one feed if it has new items; write md+json; mark seen. None = nothing new."""
    items = await new_items(
        feed,
        store,
        client=client,
        timeout_s=settings.fetch_timeout_s,
        max_bytes=settings.fetch_max_bytes,
        limit=settings.max_items_per_feed,
    )
    if not items:
        log.info('feed %s: no new items', feed.name)
        return None
    log.info('feed %s: %d new item(s)', feed.name, len(items))
    draft, tokens = await analyze_feed(feed, items, models['analyst'], settings, client)
    # revision passes must be able to re-fetch the same allowlisted article links
    deps = AnalystDeps(items=items, settings=settings, client=client, allowed_hosts=allowed_hosts_for(items))
    report, _verdicts, review_tokens = await review_and_fix(
        draft,
        settings,
        analyst_model=models['analyst'],
        reviewer_models={k: v for k, v in models.items() if k != 'analyst'},
        analyst_deps=deps,
    )
    tokens += review_tokens
    report.run_tokens = tokens
    out_dir = settings.reports_dir / feed.name
    out_dir.mkdir(parents=True, exist_ok=True)
    # time-suffixed name: two runs on the same day must not overwrite each other
    stamp = datetime.now().astimezone()
    base = out_dir / f'{report.period}-{stamp:%H%M%S}'
    md_path = base.with_suffix('.md')
    json_path = base.with_suffix('.json')
    md_path.write_text(render_markdown(report))
    json_path.write_text(report.model_dump_json(indent=2))
    store.mark_seen(feed.name, [item_hash(it) for it in items])
    store.save_report(feed.name, report.period, md_path, json_path, report.reviews)
    return report, md_path, tokens


async def run_once(
    settings: Settings,
    *,
    store: Store | None = None,
    client: httpx.AsyncClient | None = None,
    models: dict[str, Model] | None = None,
    feeds: list[FeedConfig] | None = None,
) -> list[tuple[FeedReport, Path]]:
    """One pass over the feeds. Per-feed failures are isolated; a Discord alert is sent on failure."""
    started = datetime.now().astimezone()
    own_store = store is None
    own_client = client is None
    reports: list[tuple[FeedReport, Path]] = []
    errors: list[str] = []
    tokens = 0
    try:
        # construction inside the try: a broken PVC or missing API key must be recorded + alerted, not raised bare
        if store is None:
            store = Store(settings.db_path)
        if client is None:
            client = httpx.AsyncClient()
        if models is None:
            models = build_models(settings)
        for feed in feeds if feeds is not None else load_feeds(settings.feeds_config):
            try:
                result = await process_feed(feed, settings, store, client, models)
                if result is not None:
                    report, path, feed_tokens = result
                    tokens += feed_tokens
                    reports.append((report, path))
            except Exception as e:
                log.exception('feed %s failed', feed.name)
                errors.append(f'{feed.name}: {type(e).__name__}: {e}')
    except Exception as e:
        log.exception('run failed')
        errors.append(f'pipeline: {type(e).__name__}: {e}')
    finally:
        if store is not None:
            try:
                store.record_run(started, ok=not errors, error='\n'.join(errors) or None, tokens=tokens)
            except Exception:
                log.exception('record_run failed')
        if settings.discord_enabled and settings.discord_webhook_url:
            try:
                notify_client = client or httpx.AsyncClient()
                try:
                    if reports:
                        await notify_reports(
                            settings.discord_webhook_url, [r for r, _path in reports], client=notify_client
                        )
                    if errors:
                        await notify_error(settings.discord_webhook_url, '\n'.join(errors), client=notify_client)
                finally:
                    if client is None:  # ephemeral client must always be closed
                        await notify_client.aclose()
            except Exception:
                log.exception('discord notification failed')
        if own_client and client is not None:
            await client.aclose()
        if own_store and store is not None:
            store.close()
    log.info('run finished: %d report(s), %d error(s), %d tokens', len(reports), len(errors), tokens)
    return reports

import json
import logging
from datetime import datetime
from pathlib import Path

import httpx
from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel

from .agent import AnalystDeps, analyze_feed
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
    models: dict[str, Model] = {'analyst': mistral_responses(settings.analyst_model, settings)}
    if settings.fallback_model:
        models['analyst'] = FallbackModel(models['analyst'], mistral_responses(settings.fallback_model, settings))
    for name in settings.reviewer_models:
        models[name] = mistral_responses(name, settings)
    return models


async def process_feed(
    feed: FeedConfig,
    settings: Settings,
    store: Store,
    client: httpx.AsyncClient,
    models: dict[str, Model],
) -> tuple[FeedReport, Path] | None:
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
    draft = await analyze_feed(feed, items, models['analyst'], settings, client)
    deps = AnalystDeps(items=items, settings=settings, client=client)
    report, _verdicts = await review_and_fix(
        draft,
        settings,
        analyst_model=models['analyst'],
        reviewer_models={k: v for k, v in models.items() if k != 'analyst'},
        analyst_deps=deps,
    )
    out_dir = settings.reports_dir / feed.name
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report.period
    md_path = base.with_suffix('.md')
    json_path = base.with_suffix('.json')
    md_path.write_text(render_markdown(report))
    json_path.write_text(report.model_dump_json(indent=2))
    store.mark_seen(feed.name, [item_hash(it) for it in items])
    store.save_report(feed.name, report.period, md_path, json_path, report.reviews)
    return report, md_path


async def run_once(
    settings: Settings,
    *,
    store: Store | None = None,
    client: httpx.AsyncClient | None = None,
    models: dict[str, Model] | None = None,
) -> list[tuple[FeedReport, Path]]:
    """One pass over all feeds. Per-feed failures are isolated; a Discord alert is sent on failure."""
    started = datetime.now().astimezone()
    own_store = store is None
    store = store or Store(settings.db_path)
    own_client = client is None
    client = client or httpx.AsyncClient()
    models = models or build_models(settings)
    reports: list[tuple[FeedReport, Path]] = []
    errors: list[str] = []
    try:
        for feed in load_feeds(settings.feeds_config):
            try:
                result = await process_feed(feed, settings, store, client, models)
                if result is not None:
                    reports.append(result)
            except Exception as e:
                log.exception('feed %s failed', feed.name)
                errors.append(f'{feed.name}: {type(e).__name__}: {e}')
    finally:
        store.record_run(started, ok=not errors, error='\n'.join(errors) or None, tokens=0)
        if settings.discord_enabled:
            try:
                if reports:
                    await notify_reports(settings.discord_webhook_url, reports, client=client)  # type: ignore[arg-type]
                if errors:
                    await notify_error(settings.discord_webhook_url, '\n'.join(errors), client=client)  # type: ignore[arg-type]
            except Exception:
                log.exception('discord notification failed')
        if own_client:
            await client.aclose()
        if own_store:
            store.close()
    log.info('run finished: %d report(s), %d error(s)', len(reports), len(errors))
    return reports

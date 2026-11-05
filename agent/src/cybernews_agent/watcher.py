import asyncio
import logging

from .config import Settings
from .pipeline import run_once

log = logging.getLogger('cybernews.watcher')


async def watch(settings: Settings, *, max_cycles: int | None = None) -> None:
    """Poll all feeds every settings.poll_interval_s; process only new items.

    Event-like on RSS updates: RSS has no push, so the loop + dedupe means a report
    is produced exactly when a feed publishes something new.
    """
    cycle = 0
    while max_cycles is None or cycle < max_cycles:
        cycle += 1
        try:
            await run_once(settings)
        except Exception:
            log.exception('cycle %d failed', cycle)
        if max_cycles is not None and cycle >= max_cycles:
            return
        await asyncio.sleep(settings.poll_interval_s)

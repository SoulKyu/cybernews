import calendar
import hashlib
from dataclasses import dataclass

import feedparser
import httpx

from .config import FeedConfig
from .store import Store


@dataclass(frozen=True)
class FeedItem:
    title: str
    link: str
    guid: str
    published: str
    summary: str
    published_ts: float = 0.0  # epoch seconds, 0 when unparsed — sorts last


def item_hash(item: FeedItem) -> str:
    return hashlib.sha256((item.guid or item.link).encode()).hexdigest()


async def fetch_feed(url: str, *, client: httpx.AsyncClient, timeout_s: float, max_bytes: int) -> bytes:
    """GET a feed, reading at most max_bytes. Raises httpx.HTTPError on failure or HTTP >= 400."""
    async with client.stream('GET', url, timeout=timeout_s, follow_redirects=True) as resp:
        resp.raise_for_status()
        chunks: list[bytes] = []
        size = 0
        async for chunk in resp.aiter_bytes(65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                break
    return b''.join(chunks)


def _ts(entry: dict) -> float:
    parsed = entry.get('published_parsed') or entry.get('updated_parsed')
    if parsed:
        try:
            return calendar.timegm(parsed)  # feedparser struct_time is UTC; timegm avoids local-TZ skew
        except (OverflowError, ValueError):
            return 0.0
    return 0.0


def parse_feed(content: bytes) -> list[FeedItem]:
    """Parse RSS/Atom; never raises on garbage — returns [] so one bad feed can't kill the run."""
    parsed = feedparser.parse(content)
    if parsed.bozo and not parsed.entries:
        return []
    items: list[FeedItem] = []
    for e in parsed.entries:
        link = str(e.get('link', '')).strip()
        guid = str(e.get('id', e.get('guid', '')) or link)
        items.append(
            FeedItem(
                title=str(e.get('title', '')).strip(),
                link=link,
                guid=guid,
                published=str(e.get('published') or e.get('updated', '')),
                summary=str(e.get('summary', '')),
                published_ts=_ts(e),
            )
        )
    return items


async def new_items(
    feed: FeedConfig,
    store: Store,
    *,
    client: httpx.AsyncClient,
    timeout_s: float,
    max_bytes: int,
    limit: int,
) -> list[FeedItem]:
    content = await fetch_feed(feed.url, client=client, timeout_s=timeout_s, max_bytes=max_bytes)
    items = parse_feed(content)
    fresh = [it for it in items if (it.guid or it.link) and not store.is_seen(feed.name, item_hash(it))]
    fresh.sort(key=lambda it: it.published_ts, reverse=True)  # newest first, unparsed last
    return fresh[:limit]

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


def parse_feed(content: bytes) -> list[FeedItem]:
    """Parse RSS/Atom; never raises on garbage — returns [] so one bad feed can't kill the run."""
    parsed = feedparser.parse(content)
    if parsed.bozo and not parsed.entries:
        return []
    items: list[FeedItem] = []
    for e in parsed.entries:
        items.append(
            FeedItem(
                title=str(e.get('title', '')).strip(),
                link=str(e.get('link', '')).strip(),
                guid=str(e.get('id', e.get('guid', '')) or e.get('link', '')),
                published=str(e.get('published', '')),
                summary=str(e.get('summary', '')),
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
    fresh = [it for it in items if it.link and not store.is_seen(feed.name, item_hash(it))]
    fresh.sort(key=lambda it: it.published, reverse=True)
    return fresh[:limit]

from pathlib import Path

import httpx
import pytest
import respx

from cybernews_agent.config import FeedConfig
from cybernews_agent.feeds import fetch_feed, item_hash, new_items, parse_feed
from cybernews_agent.store import Store

FIXTURE = (Path(__file__).parent / 'fixtures' / 'feed.xml').read_bytes()


def test_parse_feed():
    items = parse_feed(FIXTURE)
    assert len(items) == 2
    assert items[0].title == 'CVE-2026-9999 announced'
    assert item_hash(items[0]) == item_hash(items[0])  # stable
    assert item_hash(items[0]) != item_hash(items[1])


def test_parse_garbage_returns_empty():
    assert parse_feed(b'<not-xml') == []
    assert parse_feed(b'') == []


@respx.mock
async def test_fetch_feed_truncates():
    big = b'<rss>' + b'x' * 100 + b'</rss>'
    respx.get('https://example.com/big').mock(return_value=httpx.Response(200, content=big))
    async with httpx.AsyncClient() as client:
        content = await fetch_feed('https://example.com/big', client=client, timeout_s=5, max_bytes=50)
    assert 50 <= len(content) < 50 + 65536  # one streaming chunk of slack


@respx.mock
async def test_fetch_error_raises():
    respx.get('https://example.com/down').mock(side_effect=httpx.ConnectError('down'))
    async with httpx.AsyncClient() as client:
        with pytest.raises(httpx.HTTPError):
            await fetch_feed('https://example.com/down', client=client, timeout_s=5, max_bytes=100)


@respx.mock
async def test_fetch_http_error_raises():
    respx.get('https://example.com/500').mock(return_value=httpx.Response(500))
    async with httpx.AsyncClient() as client:
        with pytest.raises(httpx.HTTPStatusError):
            await fetch_feed('https://example.com/500', client=client, timeout_s=5, max_bytes=100)


@respx.mock
async def test_new_items_dedupes(tmp_path):
    respx.get('https://example.com/rss').mock(return_value=httpx.Response(200, content=FIXTURE))
    store = Store(tmp_path / 'state.db')
    feed = FeedConfig(name='t', url='https://example.com/rss')
    async with httpx.AsyncClient() as client:
        first = await new_items(feed, store, client=client, timeout_s=5, max_bytes=10**6, limit=20)
        assert len(first) == 2
        # newest first
        assert first[0].title == 'Second item'
        store.mark_seen(feed.name, [item_hash(it) for it in first])
        second = await new_items(feed, store, client=client, timeout_s=5, max_bytes=10**6, limit=20)
        assert second == []
    store.close()


@respx.mock
async def test_new_items_limit(tmp_path):
    respx.get('https://example.com/rss').mock(return_value=httpx.Response(200, content=FIXTURE))
    store = Store(tmp_path / 'state.db')
    feed = FeedConfig(name='t', url='https://example.com/rss')
    async with httpx.AsyncClient() as client:
        items = await new_items(feed, store, client=client, timeout_s=5, max_bytes=10**6, limit=1)
        assert len(items) == 1
    store.close()

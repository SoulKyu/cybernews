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
        content, _etag, _lm = await fetch_feed('https://example.com/big', client=client, timeout_s=5, max_bytes=50)
    assert 50 <= len(content) < 50 + 65536  # one streaming chunk of slack


@respx.mock
async def test_fetch_error_raises():
    respx.get('https://example.com/down').mock(side_effect=httpx.ConnectError('down'))
    async with httpx.AsyncClient() as client:
        with pytest.raises(httpx.HTTPError):
            await fetch_feed('https://example.com/down', client=client, timeout_s=5, max_bytes=100)


@respx.mock
async def test_fetch_feed_304_returns_none_with_conditional_headers():
    route = respx.get('https://example.com/rss2').mock(return_value=httpx.Response(304))
    async with httpx.AsyncClient() as client:
        out = await fetch_feed('https://example.com/rss2', client=client, timeout_s=5, max_bytes=100,
                               state={'etag': '"abc"', 'last_modified': 'Wed, 05 Nov 2026 10:00:00 GMT'})
    assert out is None
    req = route.calls.last.request
    assert req.headers['If-None-Match'] == '"abc"'
    assert req.headers['If-Modified-Since'] == 'Wed, 05 Nov 2026 10:00:00 GMT'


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
        first, _etag, _lm = await new_items(feed, store, client=client, timeout_s=5, max_bytes=10**6, limit=20)
        assert len(first) == 2
        # newest first
        assert first[0].title == 'Second item'
        store.mark_seen(feed.name, [item_hash(it) for it in first])
        second = await new_items(feed, store, client=client, timeout_s=5, max_bytes=10**6, limit=20)
        assert second[0] == []
    store.close()


@respx.mock
async def test_new_items_limit(tmp_path):
    respx.get('https://example.com/rss').mock(return_value=httpx.Response(200, content=FIXTURE))
    store = Store(tmp_path / 'state.db')
    feed = FeedConfig(name='t', url='https://example.com/rss')
    async with httpx.AsyncClient() as client:
        items, _e, _l = await new_items(feed, store, client=client, timeout_s=5, max_bytes=10**6, limit=1)
        assert len(items) == 1
    store.close()


def test_parse_feed_published_ts_sorts_newest_first():
    items = parse_feed(FIXTURE)
    ts = {it.guid: it.published_ts for it in items}
    assert ts['g2'] > ts['g1']  # 11:00 > 10:00


def test_parse_feed_atom():
    atom = b'''<?xml version="1.0"?>
    <feed xmlns="http://www.w3.org/2005/Atom"><title>a</title>
    <entry><title>Atom item</title><link href="https://example.com/atom1"/><id>urn:a1</id>
    <updated>2026-11-05T09:00:00Z</updated><summary>s</summary></entry>
    </feed>'''
    items = parse_feed(atom)
    assert len(items) == 1
    assert items[0].title == 'Atom item' and items[0].guid == 'urn:a1' and items[0].published_ts > 0

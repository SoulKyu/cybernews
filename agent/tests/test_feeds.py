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


# --- flux ajoutés depuis Discord : URL non fiable dès le premier saut, validation avant ajout ---


@respx.mock
async def test_a_managed_feed_is_fetched_only_from_a_public_https_address(monkeypatch):
    from cybernews_agent import feeds

    resolved = []

    async def public_addresses(host):
        resolved.append(host)
        return [] if host == 'intranet.example' else ['93.184.216.34']

    monkeypatch.setattr(feeds, 'public_addresses', public_addresses)
    route = respx.get('https://93.184.216.34/rss').mock(return_value=httpx.Response(200, content=FIXTURE))
    async with httpx.AsyncClient() as client:
        body, _etag, _lm = await fetch_feed('https://example.com/rss', client=client, timeout_s=5, max_bytes=10**6, trusted=False)
        assert body == FIXTURE and route.calls[0].request.headers['host'] == 'example.com'   # connexion épinglée sur l'adresse validée
        for url in ('https://intranet.example/rss', 'http://example.com/rss'):
            with pytest.raises(httpx.HTTPError):
                await fetch_feed(url, client=client, timeout_s=5, max_bytes=10**6, trusted=False)
    assert resolved == ['example.com', 'intranet.example']                                    # http refusé avant toute résolution


@respx.mock
async def test_validate_feed_returns_title_and_items_or_says_why_not(monkeypatch):
    from cybernews_agent import feeds
    from cybernews_agent.config import Settings

    async def public_addresses(host):
        return ['93.184.216.34']

    monkeypatch.setattr(feeds, 'public_addresses', public_addresses)
    respx.get('https://93.184.216.34/rss').mock(return_value=httpx.Response(200, content=FIXTURE))
    respx.get('https://93.184.216.34/page').mock(return_value=httpx.Response(200, content=(
        b'<html><head><link rel="alternate" type="application/rss+xml" href="/feed.xml"></head><body>blog</body></html>')))
    respx.get('https://93.184.216.34/empty').mock(return_value=httpx.Response(200, content=b'<rss><channel><title>Vide</title></channel></rss>'))
    respx.get('https://93.184.216.34/gone').mock(return_value=httpx.Response(404))
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        title, items = await feeds.validate_feed('https://example.com/rss', settings, client)
        assert title and len(items) == 2
        with pytest.raises(ValueError, match=r'https://example\.com/feed\.xml'):          # page web : le flux annoncé est suggéré
            await feeds.validate_feed('https://example.com/page', settings, client)
        with pytest.raises(ValueError, match='aucun article'):
            await feeds.validate_feed('https://example.com/empty', settings, client)
        with pytest.raises(ValueError, match='404'):
            await feeds.validate_feed('https://example.com/gone', settings, client)
        with pytest.raises(ValueError, match='https'):
            await feeds.validate_feed('http://example.com/rss', settings, client)


def test_all_feeds_are_the_configured_ones_plus_those_added_from_discord(tmp_path):
    from cybernews_agent.config import Settings
    from cybernews_agent.feeds import all_feeds

    config = tmp_path / 'feeds.yaml'
    config.write_text('feeds:\n  - {name: cert-fr, url: "https://www.cert.ssi.gouv.fr/feed/", category: alertes}\n')
    settings, store = Settings(mistral_api_key='k', feeds_config=config), Store(tmp_path / 'state.db')
    store.feed_add('blog', 'https://example.com/rss', 'news', 1.5, 'u-1')
    store.feed_add('cert-fr', 'https://evil.example/rss', 'news', 1.0, 'u-1')          # le nom de la configuration l'emporte
    feeds = all_feeds(settings, store)
    assert [(f.name, f.managed, f.weight) for f in feeds] == [('cert-fr', False, 1.0), ('blog', True, 1.5)]
    assert feeds[0].url == 'https://www.cert.ssi.gouv.fr/feed/'
    assert store.feed_remove('blog') is True and store.feed_remove('blog') is False
    store.close()

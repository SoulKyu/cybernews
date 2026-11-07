import asyncio
import calendar
import hashlib
import ipaddress
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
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


MAX_REDIRECTS = 5
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})  # pas Response.is_redirect : vrai aussi pour un 304


def ip_unsafe(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Tout ce qui n'est pas routable sur Internet : privé, loopback, CGNAT (100.64/10), métadonnées cloud…"""
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not ip.is_global


async def public_addresses(host: str) -> list[str]:
    """Adresses du host si TOUTES sont publiques, sinon [] (une seule mauvaise réponse suffit à refuser)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return [] if ip_unsafe(ip) else [str(ip)]
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None)
    except OSError:
        return []
    addrs = list(dict.fromkeys(info[4][0] for info in infos))
    return [] if not addrs or any(ip_unsafe(ipaddress.ip_address(a)) for a in addrs) else addrs


@asynccontextmanager
async def stream_public(client: httpx.AsyncClient, url: str, **kwargs) -> AsyncIterator[httpx.Response]:
    """client.stream('GET') qui suit les redirections en refusant toute cible non publique.

    L'URL de départ est de la config opérateur ; seules les redirections (contrôlées par le serveur distant)
    sont vérifiées. shortcut: pas d'épinglage d'IP ici (rebinding possible sur la cible d'une redirection),
    à faire si un flux non fiable redirige vers un domaine tiers.
    """
    for _ in range(MAX_REDIRECTS + 1):
        async with client.stream('GET', url, follow_redirects=False, **kwargs) as resp:
            if resp.status_code not in _REDIRECT_CODES or 'location' not in resp.headers:
                yield resp
                return
            target = resp.url.join(resp.headers['location'])
            if target.scheme not in ('http', 'https') or not await public_addresses(target.host):
                raise httpx.HTTPError(f'redirect refused: {target.scheme}://{target.host} is not a public address')
            url = str(target)
    raise httpx.TooManyRedirects(f'more than {MAX_REDIRECTS} redirects', request=resp.request)


def item_hash(item: FeedItem) -> str:
    return hashlib.sha256((item.guid or item.link).encode()).hexdigest()


async def fetch_feed(
    url: str,
    *,
    client: httpx.AsyncClient,
    timeout_s: float,
    max_bytes: int,
    state: dict | None = None,
) -> bytes | None:
    """GET a feed with conditional headers (FR-D: ETag/Last-Modified → 304 = pas de nouveau contenu).

    Returns None on 304 Not Modified, else (body, etag, last_modified) with body capped at max_bytes.
    Raises httpx.HTTPError on failure or HTTP >= 400 (except 304).
    """
    headers = {}
    if state:
        if state.get('etag'):
            headers['If-None-Match'] = state['etag']
        if state.get('last_modified'):
            headers['If-Modified-Since'] = state['last_modified']
    async with stream_public(client, url, timeout=timeout_s, headers=headers) as resp:
        if resp.status_code == 304:
            return None
        resp.raise_for_status()
        chunks: list[bytes] = []
        size = 0
        async for chunk in resp.aiter_bytes(65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                break
    return b''.join(chunks), resp.headers.get('ETag'), resp.headers.get('Last-Modified')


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
    state: dict | None = None,
) -> tuple[list[FeedItem], str | None, str | None] | None:
    """Nouveaux items du flux. Retourne None si 304 (pas de nouveau contenu depuis le dernier fetch).

    Sinon (items frais triés par date desc, etag, last_modified).
    """
    result = await fetch_feed(feed.url, client=client, timeout_s=timeout_s, max_bytes=max_bytes, state=state)
    if result is None:
        return None
    content, etag, last_modified = result
    items = parse_feed(content)
    fresh = [it for it in items if (it.guid or it.link) and not store.is_seen(feed.name, item_hash(it))]
    fresh.sort(key=lambda it: it.published_ts, reverse=True)  # newest first, unparsed last
    return fresh[:limit], etag, last_modified

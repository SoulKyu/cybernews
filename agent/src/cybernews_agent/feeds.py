import asyncio
import calendar
import hashlib
import ipaddress
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from urllib.parse import urlparse

import feedparser
import httpx

from .config import FeedConfig, Settings, load_feeds
from .errors import URLRefused, UserInputError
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


# préfixes qui embarquent une IPv4 que Python juge « globale » : NAT64 (64:ff9b::/96, /48 local) et IPv4-compatible
_EMBEDDED_V4 = tuple(ipaddress.ip_network(n) for n in ('64:ff9b::/96', '64:ff9b:1::/48', '::/96'))
_VALIDATORS = ('if-none-match', 'if-modified-since')  # conditionnels propres à l'hôte d'origine


def ip_unsafe(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Tout ce qui n'est pas routable sur Internet : privé, loopback, CGNAT (100.64/10), métadonnées cloud…"""
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif any(ip in net for net in _EMBEDDED_V4):
            return True
    return not ip.is_global


def url_host(url: str) -> str:
    """Hôte d'une URL non fiable, '' si elle est malformée (urlparse lève sur « http://a]b/ »)."""
    try:
        return (urlparse(url).hostname or '').lower()
    except ValueError:
        return ''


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
    except (OSError, UnicodeError):  # UnicodeError : label vide ou > 63 caractères (« http://../ »)
        return []
    addrs = list(dict.fromkeys(info[4][0] for info in infos))
    return [] if not addrs or any(ip_unsafe(ipaddress.ip_address(a)) for a in addrs) else addrs


def pinned(url: httpx.URL, address: str) -> dict:
    """Requête vers l'adresse VALIDÉE (pas de 2e résolution DNS → pas de rebinding) ; Host et SNI gardent le
    vrai nom : routage vhost et vérification du certificat inchangés."""
    return {'url': url.copy_with(host=address), 'host': url.netloc.decode(), 'extensions': {'sni_hostname': url.host}}


@asynccontextmanager
async def stream_public(
    client: httpx.AsyncClient, url: str, *, headers: dict | None = None, params: dict | None = None, trusted: bool = True, **kwargs
) -> AsyncIterator[httpx.Response]:
    """client.stream('GET') qui suit les redirections vers des cibles publiques seulement, connexion épinglée.

    L'URL de départ est de la config opérateur ; chaque redirection (contrôlée par le serveur distant) doit être
    https si l'origine l'était, résoudre en adresses publiques, et la connexion se fait sur l'adresse validée.
    `trusted=False` (flux ajouté depuis Discord) : l'URL de départ subit les mêmes règles, https obligatoire.
    """
    target, addresses, headers = httpx.URL(url), [], dict(headers or {})
    if not trusted:
        if target.scheme != 'https':
            raise URLRefused('refused: https required')
        addresses = await public_addresses(target.host)
        if not addresses:
            raise URLRefused(f'refused: {target.host} is not a public address')
    for _ in range(MAX_REDIRECTS + 1):
        resp = await _send(client, target, addresses, headers, params, kwargs)
        try:
            if resp.status_code not in _REDIRECT_CODES or 'location' not in resp.headers:
                yield resp
                return
            nxt = target.join(resp.headers['location'])
            if nxt.scheme not in ('http', 'https') or (target.scheme == 'https' and nxt.scheme != 'https'):
                raise URLRefused(f'redirect refused: {target.scheme} → {nxt.scheme} (https required)')
            addresses = await public_addresses(nxt.host)
            if not addresses:
                raise URLRefused(f'redirect refused: {nxt.host} is not a public address')
            if nxt.host != target.host:
                headers = {k: v for k, v in headers.items() if k.lower() not in _VALIDATORS}
            target, params = nxt, None  # params : déjà dans l'URL d'origine, pas ailleurs
        finally:
            await resp.aclose()
    raise httpx.TooManyRedirects(f'more than {MAX_REDIRECTS} redirects', request=resp.request)


async def _send(client: httpx.AsyncClient, target: httpx.URL, addresses: list[str], headers: dict,
                params: dict | None, kwargs: dict) -> httpx.Response:
    """1er saut : URL opérateur telle quelle. Sauts suivants : chaque adresse validée, la suivante si injoignable."""
    if not addresses:
        request = client.build_request('GET', target, headers=headers, params=params, **kwargs)
        return await client.send(request, stream=True, follow_redirects=False)
    error: Exception | None = None
    for address in addresses:
        pin = pinned(target, address)
        request = client.build_request('GET', pin['url'], headers={**headers, 'Host': pin['host']},
                                       extensions=pin['extensions'], **kwargs)
        try:
            return await client.send(request, stream=True, follow_redirects=False)
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            error = e
    raise error


def item_hash(item: FeedItem) -> str:
    return hashlib.sha256((item.guid or item.link).encode()).hexdigest()


async def fetch_feed(
    url: str,
    *,
    client: httpx.AsyncClient,
    timeout_s: float,
    max_bytes: int,
    state: dict | None = None,
    trusted: bool = True,
) -> tuple[bytes, str | None, str | None] | None:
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
    async with stream_public(client, url, timeout=timeout_s, headers=headers, trusted=trusted) as resp:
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
    result = await fetch_feed(feed.url, client=client, timeout_s=timeout_s, max_bytes=max_bytes, state=state, trusted=not feed.managed)
    if result is None:
        return None
    content, etag, last_modified = result
    items = parse_feed(content)
    fresh = [it for it in items if (it.guid or it.link) and not store.is_seen(feed.name, item_hash(it))]
    fresh.sort(key=lambda it: it.published_ts, reverse=True)  # newest first, unparsed last
    return fresh[:limit], etag, last_modified


def all_feeds(settings: Settings, store: Store) -> list[FeedConfig]:
    """Les flux de la configuration (feeds.yaml), puis ceux ajoutés depuis Discord ; à nom égal la configuration l'emporte."""
    configured = load_feeds(settings.feeds_config) if settings.feeds_config.exists() else []
    names = {f.name for f in configured}
    return configured + [FeedConfig(name=r['name'], url=r['url'], category=r['category'], weight=r['weight'], managed=True)
                         for r in store.feeds_added() if r['name'] not in names]


_ALTERNATE = re.compile(rb'<link\b[^>]*type=["\']application/(?:rss|atom)\+xml["\'][^>]*>', re.IGNORECASE)
_HREF = re.compile(rb'href=["\']([^"\'<> ]{1,300})["\']', re.IGNORECASE)


async def validate_feed(url: str, settings: Settings, client: httpx.AsyncClient) -> tuple[str, list[FeedItem]]:
    """(titre, articles) d'un flux proposé depuis Discord, ou ValueError avec la raison à afficher. Relevé comme il le
    sera ensuite : https, adresse publique épinglée, redirections vers des adresses publiques seulement, taille bornée."""
    try:
        target = httpx.URL(url)
    except httpx.InvalidURL:
        target = None
    if target is None or target.scheme != 'https' or not target.host:
        raise UserInputError('il faut une adresse `https://…`.')
    try:
        content, _etag, _modified = await fetch_feed(url, client=client, timeout_s=settings.fetch_timeout_s,
                                                     max_bytes=settings.fetch_max_bytes, trusted=False)
    except httpx.HTTPStatusError as e:
        raise UserInputError(f'le site répond {e.response.status_code}.') from e
    except URLRefused as e:
        raise UserInputError("ce nom est introuvable, ou ce n'est pas une adresse publique.") from e
    except httpx.HTTPError as e:
        raise UserInputError(f'le site est injoignable ({type(e).__name__}).') from e
    items = [it for it in parse_feed(content) if it.guid or it.link]
    if not items:
        parsed = feedparser.parse(content)
        if parsed.feed.get('title') and not parsed.bozo:
            raise UserInputError('ce flux ne contient aucun article pour le moment.')
        found = _HREF.search(m.group(0)) if (m := _ALTERNATE.search(content)) else None
        hint = f' Cette page annonce un flux : `{target.join(found.group(1).decode(errors="replace"))}`' if found else ''
        raise UserInputError('ce lien ne renvoie pas un flux RSS ou Atom.' + hint)
    return str(feedparser.parse(content).feed.get('title') or target.host).strip()[:80], items

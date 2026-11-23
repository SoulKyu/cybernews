"""FR-A: enrichissement déterministe des CVE (CISA KEV + EPSS), cache SQLite.

Le LLM produit le récit ; KEV/EPSS produisent les faits qui pilotent l'alerte
(exploited_in_wild, sévérité). Aucune donnée enrichie n'est laissée au modèle.
"""

import asyncio
import logging
import re
from datetime import datetime, timedelta
from urllib.parse import urlparse

import httpx

from .config import Settings
from .report import FeedReport, Vulnerability
from .store import Store

log = logging.getLogger('cybernews.enrich')

CVE_RE = re.compile(r'\bCVE-\d{4}-\d+\b', re.IGNORECASE)
KEV_MAX_BYTES = 20 * 1024 * 1024  # le catalogue KEV fait ~2 Mo ; on cappe à 20 Mo


def extract_cves(*texts: str) -> list[str]:
    """CVE ids trouvés dans les textes (dédupliqués, normalisés en majuscules)."""
    found: list[str] = []
    for t in texts:
        for m in CVE_RE.findall(t or ''):
            cve = m.upper()
            if cve not in found:
                found.append(cve)
    return found


def url_host_public(url: str) -> bool:
    """Garde-fou SSRF light pour les URLs d'enrichissement (config opérateur) : scheme http(s) + pas d'IP privée/loopback."""
    import ipaddress

    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return True  # hostname — la résolution réelle est faite par httpx (pas de feed-controlled ici)


async def _get_capped(client: httpx.AsyncClient, url: str, *, params: dict | None = None, max_bytes: int) -> httpx.Response:
    """GET avec plafond de taille (évite OOM sur un payload géant/hijacké)."""
    from .feeds import stream_public

    async with stream_public(client, url, params=params, timeout=60) as resp:
        resp.raise_for_status()
        chunks: list[bytes] = []
        size = 0
        async for chunk in resp.aiter_bytes(65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                raise ValueError(f'payload trop grand (> {max_bytes} octets) pour {url}')
        # aiter_bytes a déjà décompressé: ne pas garder Content-Encoding/Length, sinon httpx re-décompresse (« incorrect header check »)
        headers = {k: v for k, v in resp.headers.items() if k.lower() not in ('content-encoding', 'content-length')}
        return httpx.Response(resp.status_code, content=b''.join(chunks), headers=headers)


async def refresh_kev(client: httpx.AsyncClient, settings: Settings, store: Store) -> int:
    """Télécharge le catalogue KEV CISA (JSON, taille cappée) et le met en cache. Retourne le nb d'entrées."""
    if not url_host_public(settings.kev_url):
        raise ValueError(f'kev_url non autorisée (hôte privé/interdit): {settings.kev_url}')
    resp = await _get_capped(client, settings.kev_url, max_bytes=KEV_MAX_BYTES)
    data = resp.json()
    entries = {e['cveID'].upper(): e for e in data.get('vulnerabilities', [])}
    if not entries:
        raise ValueError('catalogue KEV vide ou malformé — cache existant conservé')
    store.kev_set(entries)  # prune les CVE retirées du catalogue
    store.set_meta('kev_fetched_at', datetime.now().astimezone().isoformat())
    store.set_meta('kev_count', str(len(entries)))
    log.info('KEV refresh: %d entrées', len(entries))
    return len(entries)


async def ensure_kev_fresh(client: httpx.AsyncClient, settings: Settings, store: Store) -> None:
    fetched_at = store.get_meta('kev_fetched_at')
    stale = True
    if fetched_at:
        try:
            stale = datetime.now().astimezone() - datetime.fromisoformat(fetched_at) > timedelta(
                seconds=settings.enrichment_refresh_s
            )
        except ValueError:
            stale = True
    if stale or not store.kev_all():
        try:
            await refresh_kev(client, settings, store)
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            # un KEV corrompu ne doit pas tuer tout le run : on garde le cache existant
            log.warning('KEV refresh failed (%s: %s), cache existant conservé', type(e).__name__, e)


async def epss_scores(
    client: httpx.AsyncClient, cves: list[str], settings: Settings, store: Store, concurrency: int = 5
) -> dict[str, float]:
    """Scores EPSS (0-1) pour une liste de CVE, en batch concurrenciel avec cache SQLite (TTL 24h)."""
    sem = asyncio.Semaphore(concurrency)
    out: dict[str, float] = {}

    async def one(cve: str) -> None:
        cached = store.epss_get(cve)
        if cached is not None:
            out[cve] = cached
            return
        async with sem:
            try:
                if not url_host_public(settings.epss_api_url):
                    return
                resp = await _get_capped(
                    client, settings.epss_api_url, params={'cve': cve}, max_bytes=1024 * 1024
                )
                data = resp.json().get('data', [])
                if data:
                    score = float(data[0]['epss'])
                    store.epss_set(cve, score)
                    out[cve] = score
            except (httpx.HTTPError, ValueError, KeyError, IndexError) as e:
                log.warning('EPSS lookup failed for %s: %s', cve, e)

    await asyncio.gather(*(one(c) for c in cves))
    return out


async def epss_score(client: httpx.AsyncClient, cve: str, settings: Settings, store: Store) -> float | None:
    """Score EPSS d'une seule CVE (compat)."""
    return (await epss_scores(client, [cve], settings, store)).get(cve.upper())


def facts_block(cves: list[str], kev: dict[str, dict], epss: dict[str, float]) -> str:
    """Ce que le système sait de chaque CVE, pour l'analyste et les relecteurs : sans cela une CVE listée au KEV était
    déclarée « identifiant non vérifié »."""
    lines = []
    for cve in dict.fromkeys(c.upper() for c in cves):
        k, score = kev.get(cve), epss.get(cve)
        listed = (f'CISA KEV: listed since {k.get("dateAdded", "?")} — {k.get("vendorProject", "")} {k.get("product", "")}: '
                  f'{k.get("vulnerabilityName", "")}. {k.get("shortDescription", "")}' if k else 'CISA KEV: not listed')
        lines.append(f'- {cve} — {listed}' + (f' — EPSS {score:.3f}' if score is not None else ''))
    if not lines:
        return ''
    return ('<facts>\nEstablished by the system (CISA KEV catalogue, FIRST EPSS). A KEV entry proves the identifier exists '
            'and the flaw is exploited.\n' + '\n'.join(lines) + '\n</facts>')


def enrich_report(report: FeedReport, kev: dict[str, dict], epss: dict[str, float]) -> FeedReport:
    """Override déterministe des champs de fait — dans les DEUX sens quand l'enrichissement est actif.

    Règles : CVE listée KEV → exploited_in_wild=True, kev_listed=True ; non-KEV → exploited_in_wild=False
    (le LLM ne peut pas inventer un in-the-wild) ; EPSS ≥ 0.9 → critical, ≥ 0.5 → high minimum.
    """
    order = {'unknown': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
    for v in report.vulnerabilities:
        cves = extract_cves(v.identifier)
        cve = cves[0].upper() if cves else v.identifier.upper()
        # reset des champs de fait avant application déterministe. Sans CVE, le KEV n'a rien à dire : l'exploitation
        # rapportée par l'analyse (relue contre la source) est gardée.
        v.kev_listed = False
        v.exploited_in_wild = v.exploited_in_wild and not cves
        if cve in kev:
            v.exploited_in_wild = True
            v.kev_listed = True
        score = epss.get(cve)
        if score is not None:
            v.epss = score
            if score >= 0.9:
                v.severity = 'critical'
            elif score >= 0.5 and order.get(v.severity, 0) < 3:
                v.severity = 'high'
    return report

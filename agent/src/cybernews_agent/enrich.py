"""FR-A: enrichissement déterministe des CVE (CISA KEV + EPSS), cache SQLite.

Le LLM produit le récit ; KEV/EPSS produisent les faits qui pilotent l'alerte
(exploited_in_wild, sévérité). Aucune donnée enrichie n'est laissée au modèle.
"""

import logging
import re
from datetime import datetime, timedelta

import httpx

from .config import Settings
from .report import FeedReport, Vulnerability
from .store import Store

log = logging.getLogger('cybernews.enrich')

CVE_RE = re.compile(r'\bCVE-\d{4}-\d+\b', re.IGNORECASE)


def extract_cves(*texts: str) -> list[str]:
    """CVE ids trouvés dans les textes (dédupliqués, normalisés en majuscules)."""
    found: list[str] = []
    for t in texts:
        for m in CVE_RE.findall(t or ''):
            cve = m.upper()
            if cve not in found:
                found.append(cve)
    return found


async def refresh_kev(client: httpx.AsyncClient, settings: Settings, store: Store) -> int:
    """Télécharge le catalogue KEV CISA (JSON) et le met en cache. Retourne le nb d'entrées."""
    resp = await client.get(settings.kev_url, timeout=60, follow_redirects=True)
    resp.raise_for_status()
    data = resp.json()
    entries = {e['cveID'].upper(): e for e in data.get('vulnerabilities', [])}
    store.kev_set(entries)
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
        except httpx.HTTPError as e:
            log.warning('KEV refresh failed (%s), on garde le cache existant', e)


async def epss_score(client: httpx.AsyncClient, cve: str, settings: Settings, store: Store) -> float | None:
    """Score EPSS (0-1) via l'API first.org, avec cache SQLite (l'API est rate-limitée)."""
    cached = store.epss_get(cve)
    if cached is not None:
        return cached
    try:
        resp = await client.get(settings.epss_api_url, params={'cve': cve}, timeout=15)
        resp.raise_for_status()
        data = resp.json().get('data', [])
        if data:
            score = float(data[0]['epss'])
            store.epss_set(cve, score)
            return score
    except (httpx.HTTPError, KeyError, ValueError, IndexError) as e:
        log.warning('EPSS lookup failed for %s: %s', cve, e)
    return None


def enrich_report(report: FeedReport, kev: dict[str, dict], epss: dict[str, float]) -> FeedReport:
    """Override déterministe des champs de fait sur les vulnérabilités du rapport.

    Règles : une CVE listée KEV → exploited_in_wild=True (jamais downgradé par le LLM) ;
    EPSS ≥ 0.5 → sévérité au moins 'high' ; EPSS ≥ 0.9 → 'critical'.
    """
    order = {'unknown': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
    for v in report.vulnerabilities:
        cve = v.identifier.upper()
        if cve in kev:
            v.exploited_in_wild = True
            v.kev_listed = True
        epss_score = epss.get(cve)
        if epss_score is not None:
            v.epss = epss_score
            if epss_score >= 0.9:
                v.severity = 'critical'
            elif epss_score >= 0.5 and order.get(v.severity, 0) < 3:
                v.severity = 'high'
    return report

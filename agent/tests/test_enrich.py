import json
from datetime import UTC, datetime

import httpx
import respx

from cybernews_agent.config import Settings
from cybernews_agent.enrich import enrich_report, epss_scores, ensure_kev_fresh, extract_cves, refresh_kev
from cybernews_agent.report_schema import FeedReport, Vulnerability
from cybernews_agent.store import Store

KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
KEV_BODY = {
    'vulnerabilities': [
        {
            'cveID': 'CVE-2026-1',
            'vendorProject': 'Acme',
            'product': 'Widget',
            'vulnerabilityName': 'RCE',
            'dateAdded': '2026-11-01',
            'knownRansomwareCampaignUse': 'Known',
            'requiredAction': 'patch',
        }
    ]
}


def test_extract_cves():
    assert extract_cves('CVE-2026-1 and cve-2026-2 twice CVE-2026-1', '') == ['CVE-2026-1', 'CVE-2026-2']
    assert extract_cves('no cve here', '') == []


def make_report() -> FeedReport:
    return FeedReport(
        feed_name='t',
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[],
        vulnerabilities=[
            Vulnerability(identifier='CVE-2026-1', severity='medium', description='x'),
            Vulnerability(identifier='CVE-2026-9', severity='low', description='y'),
        ],
    )


def test_enrich_kev_overrides_exploited_in_wild():
    r = enrich_report(make_report(), {'CVE-2026-1': KEV_BODY['vulnerabilities'][0]}, {})
    v1 = next(v for v in r.vulnerabilities if v.identifier == 'CVE-2026-1')
    assert v1.exploited_in_wild is True and v1.kev_listed is True
    v9 = next(v for v in r.vulnerabilities if v.identifier == 'CVE-2026-9')
    assert v9.exploited_in_wild is False and v9.kev_listed is False


def test_enrich_epss_raises_severity():
    r = enrich_report(make_report(), {}, {'CVE-2026-9': 0.95})
    v9 = next(v for v in r.vulnerabilities if v.identifier == 'CVE-2026-9')
    assert v9.severity == 'critical' and v9.epss == 0.95
    r2 = enrich_report(make_report(), {}, {'CVE-2026-9': 0.6})
    assert next(v for v in r2.vulnerabilities if v.identifier == 'CVE-2026-9').severity == 'high'


@respx.mock
async def test_refresh_kev_caches(tmp_path):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=KEV_BODY))
    store = Store(tmp_path / 's.db')
    settings = Settings(mistral_api_key='k', kev_url=KEV_URL)
    async with httpx.AsyncClient() as client:
        n = await refresh_kev(settings, store, client)
    assert n == 1
    kev = store.kev_all()
    assert 'CVE-2026-1' in kev
    assert store.get_meta('kev_count') == '1'
    store.close()


@respx.mock
async def test_ensure_kev_fresh_skips_when_fresh(tmp_path):
    route = respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=KEV_BODY))
    store = Store(tmp_path / 's.db')
    settings = Settings(mistral_api_key='k', kev_url=KEV_URL)
    async with httpx.AsyncClient() as client:
        await ensure_kev_fresh(settings, store, client)
        await ensure_kev_fresh(settings, store, client)  # 2e appel: cache frais → pas de re-fetch
    assert route.call_count == 1
    store.close()


@respx.mock
async def test_epss_cached(tmp_path):
    route = respx.get('https://api.first.org/data/v1/epss').mock(
        return_value=httpx.Response(200, json={'data': [{'cve': 'CVE-2026-1', 'epss': '0.42'}]})
    )
    store = Store(tmp_path / 's.db')
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        s1 = (await epss_scores(client, ['CVE-2026-1'], settings, store)).get('CVE-2026-1')
        s2 = (await epss_scores(client, ['CVE-2026-1'], settings, store)).get('CVE-2026-1')  # cache
    assert s1 == s2 == 0.42
    assert route.call_count == 1
    store.close()


@respx.mock
async def test_epss_failure_returns_none(tmp_path):
    respx.get('https://api.first.org/data/v1/epss').mock(return_value=httpx.Response(500))
    store = Store(tmp_path / 's.db')
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        assert (await epss_scores(client, ['CVE-2026-1'], settings, store)).get('CVE-2026-1') is None
    store.close()


async def test_get_capped_handles_gzip_responses():
    """Régression: KEV/EPSS sont servis en gzip; la réponse reconstruite ne doit pas être décompressée deux fois."""
    import gzip
    import json

    import httpx

    from cybernews_agent.enrich import _get_capped

    payload = json.dumps({'ok': True, 'data': 'x' * 1000}).encode()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=gzip.compress(payload), headers={'content-encoding': 'gzip', 'content-type': 'application/json'})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        resp = await _get_capped(client, 'https://example.test/kev.json', max_bytes=1_000_000)
    assert resp.json()['ok'] is True


def test_a_flaw_without_cve_keeps_the_exploitation_the_analysis_reports():
    """Le KEV ne liste que des CVE : il ne peut ni confirmer ni démentir une faille sans CVE (GL.iNet GoodCloud, exploitée
    selon l'éditeur, sortait « aucune exploitée, P3 sous 14 j »)."""
    from datetime import UTC, datetime

    from cybernews_agent.report_schema import FeedReport, Vulnerability

    report = FeedReport(feed_name='t', generated_at=datetime(2026, 11, 22, tzinfo=UTC), period='2026-11-22', vulnerabilities=[
        Vulnerability(identifier='GLINET-GOODCLOUD-2026-11', severity='critical', exploited_in_wild=True),
        Vulnerability(identifier='CVE-2026-9', severity='high', exploited_in_wild=True)])
    enrich_report(report, {}, {})
    assert [v.exploited_in_wild for v in report.vulnerabilities] == [True, False]      # avec une CVE, le KEV reste seul juge


def test_facts_block_gives_what_the_system_knows_about_each_cve():
    from cybernews_agent.enrich import facts_block

    kev = {'CVE-2026-123890': {'vendorProject': 'Broadcom', 'product': 'VMware vCenter', 'vulnerabilityName': 'Authentication Bypass',
                               'dateAdded': '2026-11-20', 'shortDescription': 'bypass in the Directory Service'}}
    block = facts_block(['cve-2026-123890', 'CVE-2026-5'], kev, {'CVE-2026-123890': 0.035})
    assert 'CVE-2026-123890' in block and 'VMware vCenter' in block and '2026-11-20' in block and '0.035' in block
    assert 'CVE-2026-5' in block and 'not listed' in block
    assert facts_block([], kev, {}) == ''

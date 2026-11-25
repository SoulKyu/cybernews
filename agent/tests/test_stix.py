import json
from datetime import UTC, datetime

from cybernews_agent.report_schema import FeedReport, Vulnerability
from cybernews_agent.export.stix import build_stix_bundle, ioc_type, write_stix


def test_ioc_type_classification():
    assert ioc_type('1.2.3.4') == 'ipv4-addr'
    assert ioc_type('2001:db8::1') == 'ipv6-addr'
    assert ioc_type('evil.example.com') == 'domain-name'
    assert ioc_type('https://evil.example/x') == 'url'
    assert ioc_type('d41d8cd98f00b204e9800998ecf8427e') == 'md5'
    assert ioc_type('a' * 64) == 'sha256'
    assert ioc_type('a' * 40) == 'sha1'
    assert ioc_type('admin@evil.example') == 'email-addr'
    assert ioc_type('CVE-2026-1') is None  # les CVE vont dans les objets vulnerability, pas des indicators
    assert ioc_type('not an ioc at all !!') is None
    assert ioc_type('`1.2.3.4`') == 'ipv4-addr'  # backticks from markdown stripped


def make_report() -> FeedReport:
    return FeedReport(
        feed_name='t',
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[],
        vulnerabilities=[
            Vulnerability(identifier='CVE-2026-1', severity='critical', cvss=9.8, exploited_in_wild=True,
                          kev_listed=True, epss=0.9, description='RCE', affected=['prod'])
        ],
        attacker_perspective={'attack_chain': ['x'], 'mitre_attack_ttps': ['T1190'], 'prerequisites': [],
                              'iocs': ['1.2.3.4', 'evil.example.com', 'https://evil.example/payload', 'junk ioc']},
    )


def test_build_stix_bundle():
    bundle = build_stix_bundle(make_report(), kev={'CVE-2026-1': {'dateAdded': '2026-11-01', 'knownRansomwareCampaignUse': 'Known'}})
    assert bundle['type'] == 'bundle'
    vulns = [o for o in bundle['objects'] if o['type'] == 'vulnerability']
    inds = [o for o in bundle['objects'] if o['type'] == 'indicator']
    assert len(vulns) == 1 and vulns[0]['name'] == 'CVE-2026-1'
    assert vulns[0]['x_severity_cvss'] == 9.8 and vulns[0]['x_epss'] == 0.9
    assert any('CISA KEV' == r['source_name'] for r in vulns[0]['external_references'])
    assert len(inds) == 3  # junk ioc dropped
    patterns = {o['pattern'] for o in inds}
    assert "[ipv4-addr:value = '1.2.3.4']" in patterns
    assert "[domain-name:value = 'evil.example.com']" in patterns
    assert "[url:value = 'https://evil.example/payload']" in patterns


def test_write_stix(tmp_path):
    p = write_stix(make_report(), tmp_path / 'r.stix.json')
    data = json.loads(p.read_text())
    assert data['type'] == 'bundle' and data['objects']


def test_stix_pattern_escapes_quotes():
    from cybernews_agent.export.stix import ioc_type, build_stix_bundle
    from cybernews_agent.report_schema import AttackerPerspective

    r = make_report()
    r.attacker_perspective = AttackerPerspective(
        attack_chain=[], mitre_attack_ttps=[], prerequisites=[],
        iocs=["https://evil.example/x?a='1'"],
    )
    bundle = build_stix_bundle(r)
    pat = next(o['pattern'] for o in bundle['objects'] if o['type'] == 'indicator')
    assert pat == "[url:value = 'https://evil.example/x?a=\\'1\\'']"

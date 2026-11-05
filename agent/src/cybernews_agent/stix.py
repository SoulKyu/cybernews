"""FR-J: export STIX 2.1 du rapport + typage des IoC (ip/domain/url/hash/email)."""

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .report import FeedReport

_IPV4_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
_IPV6_RE = re.compile(r'^[0-9a-fA-F:]+:[0-9a-fA-F:]+$')
_DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$', re.IGNORECASE)
_URL_RE = re.compile(r'^https?://\S+$', re.IGNORECASE)
_MD5_RE = re.compile(r'^[0-9a-f]{32}$', re.IGNORECASE)
_SHA1_RE = re.compile(r'^[0-9a-f]{40}$', re.IGNORECASE)
_SHA256_RE = re.compile(r'^[0-9a-f]{64}$', re.IGNORECASE)
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[a-z]{2,}$', re.IGNORECASE)
_CVE_RE = re.compile(r'^CVE-\d{4}-\d+$', re.IGNORECASE)


def ioc_type(value: str) -> str | None:
    v = value.strip().strip('`')
    if _CVE_RE.match(v):
        return 'cve'
    if _IPV4_RE.match(v):
        return 'ipv4-addr'
    if _IPV6_RE.match(v):
        return 'ipv6-addr'
    if _URL_RE.match(v):
        return 'url'
    if _MD5_RE.match(v):
        return 'file:hashes.md5'
    if _SHA1_RE.match(v):
        return 'file:hashes.sha1'
    if _SHA256_RE.match(v):
        return 'file:hashes.sha256'
    if _EMAIL_RE.match(v):
        return 'email-addr'
    if _DOMAIN_RE.match(v):
        return 'domain-name'
    return None


def _stix_id(stix_type: str) -> str:
    return f'{stix_type}--{uuid.uuid4()}'


def _now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def build_stix_bundle(report: FeedReport, kev: dict[str, dict] | None = None) -> dict:
    """Bundle STIX 2.1 : un vulnerability par CVE (réf externe KEV si listée) + un indicator par IoC typé."""
    kev = kev or {}
    objects: list[dict] = []
    for v in report.vulnerabilities:
        cve = v.identifier.upper()
        if not _CVE_RE.match(cve):
            continue
        vuln: dict = {
            'type': 'vulnerability',
            'spec_version': '2.1',
            'id': _stix_id('vulnerability'),
            'created': _now(),
            'modified': _now(),
            'name': cve,
            'description': v.description or v.identifier,
            'external_references': [{'source_name': 'NVD', 'external_id': cve, 'url': f'https://nvd.nist.gov/vuln/detail/{cve}'}],
        }
        if cve in kev:
            entry = kev[cve]
            vuln['external_references'].append({
                'source_name': 'CISA KEV',
                'external_id': cve,
                'url': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                'description': f"dateAdded={entry.get('dateAdded')} ransomware={entry.get('knownRansomwareCampaignUse')}",
            })
        if v.cvss is not None:
            vuln['x_severity_cvss'] = v.cvss
        if v.epss is not None:
            vuln['x_epss'] = v.epss
        objects.append(vuln)
    for raw in report.attacker_perspective.iocs:
        t = ioc_type(raw)
        if not t:
            continue
        pattern = f"[{t} = '{raw.strip().strip(chr(96))}']" if not t.startswith('file:') else f"[file:hashes.'{t.split('.')[1]}' = '{raw.strip().strip(chr(96))}']"
        objects.append({
            'type': 'indicator',
            'spec_version': '2.1',
            'id': _stix_id('indicator'),
            'created': _now(),
            'modified': _now(),
            'name': f'IoC ({t}) {raw[:60]}',
            'pattern': pattern,
            'pattern_type': 'stix',
            'valid_from': _now(),
        })
    return {
        'type': 'bundle',
        'id': _stix_id('bundle'),
        'objects': objects,
    }


def write_stix(report: FeedReport, path: Path, kev: dict[str, dict] | None = None) -> Path:
    path.write_text(json.dumps(build_stix_bundle(report, kev), indent=2))
    return path

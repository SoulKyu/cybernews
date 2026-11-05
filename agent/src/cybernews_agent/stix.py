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


# type interne -> propriété STIX 2.1 valide dans un pattern d'indicator
_STIX_PROP = {
    'ipv4-addr': 'ipv4-addr:value',
    'ipv6-addr': 'ipv6-addr:value',
    'domain-name': 'domain-name:value',
    'url': 'url:value',
    'email-addr': 'email-addr:value',
    'md5': "file:hashes.MD5",
    'sha1': "file:hashes.SHA-1",
    'sha256': "file:hashes.SHA-256",
}

_STIX_ESCAPE = str.maketrans({'\\': '\\\\', "'": "\\'"})


def ioc_type(value: str) -> str | None:
    """Classifie un IoC brut. Retourne la clé interne ('ipv4-addr', 'md5', ...) ou None. Les CVE ne sont
    pas des IoC : elles vont dans les objets vulnerability."""
    v = value.strip().strip('`')
    if _CVE_RE.match(v):
        return None
    if _IPV4_RE.match(v):
        return 'ipv4-addr'
    if _IPV6_RE.match(v):
        return 'ipv6-addr'
    if _URL_RE.match(v):
        return 'url'
    if _MD5_RE.match(v):
        return 'md5'
    if _SHA1_RE.match(v):
        return 'sha1'
    if _SHA256_RE.match(v):
        return 'sha256'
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
        if not t or t not in _STIX_PROP:
            continue  # CVE et junk exclus : les CVE sont des objets vulnerability
        value = raw.strip().strip('`').translate(_STIX_ESCAPE)
        objects.append({
            'type': 'indicator',
            'spec_version': '2.1',
            'id': _stix_id('indicator'),
            'created': _now(),
            'modified': _now(),
            'name': f'IoC ({t}) {raw[:60]}',
            'pattern': f"[{_STIX_PROP[t]} = '{value}']",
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

import pytest
from datetime import UTC, datetime

from cybernews_agent.report_schema import FeedReport, ReviewVerdict
from cybernews_agent.export.report import render_markdown


def sample_report() -> FeedReport:
    return FeedReport(
        feed_name='cert-fr',
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[{'title': 'CVE-2026-1234', 'link': 'https://x', 'published': '2026-11-05', 'summary': 'RCE'}],
        vulnerabilities=[
            {
                'identifier': 'CVE-2026-1234',
                'severity': 'critical',
                'cvss': 9.8,
                'affected': ['product 1.0'],
                'exploited_in_wild': True,
                'description': 'RCE distante',
            }
        ],
        attacker_perspective={
            'attack_chain': ['recon', 'exploitation'],
            'mitre_attack_ttps': ['T1190'],
            'prerequisites': ['accès réseau'],
            'iocs': ['1.2.3.4'],
        },
        mitigations=['patch 1.0.1'],
        detection=['règle sigma X'],
        sources=['https://x'],
    )


def test_schema_roundtrip():
    r = sample_report()
    assert FeedReport.model_validate_json(r.model_dump_json()) == r


def test_render_markdown_contains_sections():
    md = render_markdown(sample_report())
    assert '# Rapport de veille — cert-fr' in md
    assert 'CVE-2026-1234' in md
    assert 'erspective attaquant' in md
    assert 'T1190' in md
    assert '1.2.3.4' in md


def test_render_escapes_pipes_in_table():
    r = sample_report()
    r.vulnerabilities[0].affected = ['a|b']
    md = render_markdown(r)
    assert 'a\\|b' in md


def test_review_verdict():
    v = ReviewVerdict(
        reviewer_model='zai-glm-5-3',
        approved=False,
        issues=['i1'],
        suggestions=[],
        reviewed_at=datetime(2026, 11, 5, tzinfo=UTC),
    )
    assert not v.approved
    md = render_markdown(sample_report())
    assert 'Avis des reviewers' not in md  # no reviews yet
    r2 = sample_report()
    r2.reviews.append(v)
    assert 'CHANGEMENTS DEMANDÉS' in render_markdown(r2)


def test_render_keeps_url_intact_in_autolink():
    r = sample_report()
    r.items[0].link = 'https://example.com/cve-2024_1234#section'
    r.sources = ['https://example.com/cve-2024_1234#section']
    md = render_markdown(r)
    # autolink content must NOT be backslash-escaped (CommonMark keeps it literal)
    assert '(<https://example.com/cve-2024_1234#section>)' in md
    assert '<https://example.com/cve-2024_1234\\#section>' not in md


def test_render_non_http_source_escaped_as_text():
    r = sample_report()
    r.sources = ['javascript:alert(1)']
    md = render_markdown(r)
    assert 'javascript:alert(1)' not in md.replace('\\', '') or '\\' in md


# ---------- PR-A: section périmètre ----------

def test_render_markdown_watchlist_section_only_when_non_empty():
    md = render_markdown(sample_report())
    assert 'Périmètre surveillé' not in md  # vide → invisible (golden byte-identical)
    r = sample_report()
    r.watch_tags = ['Kubernetes', 'FortiOS']
    md2 = render_markdown(r)
    assert '## 🎯 Périmètre surveillé' in md2
    assert '- Kubernetes' in md2 and '- FortiOS' in md2


# --- champs que l'alerte affiche tels quels : le commentaire du modèle n'y a pas sa place ---


@pytest.mark.parametrize('raw, expected', [
    ('CVE-2026-123890 (identifiant non vérifié — aucune entrée NVD/CVE.org localisée à ce stade)', 'CVE-2026-123890'),
    ('cve-2026-76466', 'CVE-2026-76466'),
    ('GHSA-jfh8-c2jp-5v3q — avis GitHub', 'GHSA-jfh8-c2jp-5v3q'),
    ('GLINET-GOODCLOUD-ASTROWARP-CMDINJ-2026-11 (hypothèse — non confirmée, non évaluée)', 'GLINET-GOODCLOUD-ASTROWARP-CMDINJ-2026-11'),
    ('UNVERIFIED-2026-11-23-01 — contournement allégué de permissions', 'UNVERIFIED-2026-11-23-01'),
    ('CERTFR-2026-AVI-1021', 'CERTFR-2026-AVI-1021'),
])
def test_identifier_is_kept_bare(raw, expected):
    from cybernews_agent.report_schema import Vulnerability

    assert Vulnerability(identifier=raw, severity='high').identifier == expected


@pytest.mark.parametrize('raw, expected', [
    ('critical (estimation analyste — N/A, aucun CVE/CVSS publié à ce jour)', 'critical'),
    ('unknown — non évaluable (en attente de validation)', 'unknown'),
    ('reported-critical (unconfirmed)', 'critical'),
    ('High', 'high'), ('élevée', 'unknown'), ('', 'unknown'),
])
def test_severity_is_one_of_the_five_levels(raw, expected):
    from cybernews_agent.report_schema import Vulnerability

    assert Vulnerability(identifier='X', severity=raw).severity == expected


def test_attack_steps_lose_their_own_numbering_and_sources_their_annotations():
    r = sample_report()
    r = FeedReport.model_validate({**r.model_dump(mode='json'),
                                   'attacker_perspective': {'attack_chain': ['1. Reconnaissance', '2) Exploitation', 'Pivot 3.0']},
                                   'sources': ['https://a.example/x (article collecté le 2026-11-22, source unique)', 'CERT-FR']})
    assert r.attacker_perspective.attack_chain == ['Reconnaissance', 'Exploitation', 'Pivot 3.0']
    assert r.sources == ['https://a.example/x', 'CERT-FR']
    assert '1. 1.' not in render_markdown(r)


def test_reviewers_read_what_the_analyst_wrote_and_nothing_the_system_fills():
    from cybernews_agent.export.report import review_view

    r = sample_report()
    r.vulnerabilities[0].kev_listed, r.vulnerabilities[0].layer, r.vulnerabilities[0].watch_tags = True, 'Réseau & front', ['nginx']
    r = FeedReport.model_validate({**r.model_dump(mode='json'), 'run_tokens': 12,
                                   'digest': [{'title': 'bruit', 'link': 'https://d.example', 'published': '', 'summary': '', 'score': 9.5}]})
    view = review_view(r)
    assert r.vulnerabilities[0].identifier in view and 'attack_chain' in view and '\\(' not in view      # JSON, pas le gabarit échappé
    for system_field in ('kev_listed', 'layer', 'watch_tags', 'digest', 'run_tokens', 'reviews', 'changes', 'bruit'):
        assert system_field not in view

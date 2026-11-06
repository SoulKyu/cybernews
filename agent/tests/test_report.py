from datetime import UTC, datetime

from cybernews_agent.report import FeedReport, ReviewVerdict, render_markdown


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

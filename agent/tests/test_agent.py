from datetime import UTC, datetime

import httpx
import respx
from pydantic_ai.models.test import TestModel

from cybernews_agent.agent import analyze_feed, build_analyst, fetch_article_text, format_items
from cybernews_agent.config import FeedConfig, Settings
from cybernews_agent.feeds import FeedItem
from cybernews_agent.report import FeedReport

ITEM = FeedItem(
    title='CVE-2026-9999',
    link='https://example.com/a',
    guid='g1',
    published='2026-11-05',
    summary='RCE',
)


def report_args() -> dict:
    return {
        'feed_name': 'ignored-by-code',
        'generated_at': datetime(2026, 11, 5, 12, tzinfo=UTC).isoformat(),
        'period': '2026-11-05',
        'items': [{'title': 'CVE-2026-9999', 'link': 'https://example.com/a', 'published': '2026-11-05', 'summary': 'RCE'}],
        'vulnerabilities': [
            {
                'identifier': 'CVE-2026-9999',
                'severity': 'critical',
                'cvss': 9.8,
                'affected': ['product'],
                'exploited_in_wild': True,
                'description': 'RCE',
            }
        ],
        'attacker_perspective': {
            'attack_chain': ['recon', 'exploit'],
            'mitre_attack_ttps': ['T1190'],
            'prerequisites': ['network'],
            'iocs': [],
        },
        'mitigations': ['patch'],
        'detection': [],
        'sources': ['https://example.com/a'],
    }


def test_analyst_returns_typed_report():
    settings = Settings(mistral_api_key='k')
    agent = build_analyst(TestModel(custom_output_args=report_args()))
    result = agent.run_sync(
        'analyse',
        deps=__import__('cybernews_agent.agent', fromlist=['AnalystDeps']).AnalystDeps(
            items=[ITEM], settings=settings, client=httpx.AsyncClient()
        ),
    )
    assert isinstance(result.output, FeedReport)
    assert result.output.vulnerabilities[0].identifier == 'CVE-2026-9999'


@respx.mock
async def test_analyze_feed_pins_identity_fields():
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        report = await analyze_feed(
            FeedConfig(name='t', url='https://example.com/rss'),
            [ITEM],
            TestModel(custom_output_args=report_args()),
            settings,
            client,
        )
    assert isinstance(report, FeedReport)
    assert report.feed_name == 't'  # pinned by code, not by the model
    assert report.period  # today


def test_format_items():
    out = format_items([ITEM])
    assert 'CVE-2026-9999' in out and 'https://example.com/a' in out
    assert format_items([]) == '(no items)'


@respx.mock
async def test_fetch_article_text_truncates_and_strips_html():
    respx.get('https://example.com/a').mock(
        return_value=httpx.Response(200, text='<html><body><p>' + 'A' * 9000 + '</p></body></html>')
    )
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        out = await fetch_article_text('https://example.com/a', settings, client)
    assert len(out) <= 8000
    assert '<p>' not in out


async def test_fetch_article_text_refuses_non_http():
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        out = await fetch_article_text('file:///etc/passwd', settings, client)
    assert out.startswith('refused')


@respx.mock
async def test_fetch_article_text_http_error():
    respx.get('https://example.com/500').mock(return_value=httpx.Response(500))
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        out = await fetch_article_text('https://example.com/500', settings, client)
    assert out.startswith('fetch error')

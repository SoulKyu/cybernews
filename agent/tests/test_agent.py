from datetime import UTC, datetime

import httpx
import respx
from test_security import PUBLIC, fake_dns
from pydantic_ai.models.test import TestModel

from cybernews_agent.agent import (
    allowed_hosts_for,
    analyse_feed,
    build_analyst,
    fetch_article_text,
    format_items,
    host_allowed,
)
from cybernews_agent.config import FeedConfig, Settings
from cybernews_agent.feeds import FeedItem
from cybernews_agent.report_schema import FeedReport

ITEM = FeedItem(
    title='CVE-2026-9999',
    link='https://example.com/a',
    guid='g1',
    published='2026-11-05',
    summary='RCE',
    published_ts=1.0,
)

ALLOWED = allowed_hosts_for([ITEM])  # {'example.com'}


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
    from cybernews_agent.agent import AnalystDeps

    settings = Settings(mistral_api_key='k')
    agent = build_analyst(TestModel(custom_output_args=report_args()))
    result = agent.run_sync(
        'analyse', deps=AnalystDeps(items=[ITEM], settings=settings, client=httpx.AsyncClient())
    )
    assert isinstance(result.output, FeedReport)
    assert result.output.vulnerabilities[0].identifier == 'CVE-2026-9999'


@respx.mock
async def test_analyse_feed_pins_identity_fields_and_returns_tokens():
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        report, tokens = await analyse_feed(
            FeedConfig(name='t', url='https://example.com/rss'),
            [ITEM],
            TestModel(custom_output_args=report_args()),
            settings,
            client,
        )
    assert isinstance(report, FeedReport)
    assert report.feed_name == 't'  # pinned by code, not by the model
    assert report.period  # today
    assert isinstance(tokens, int)


def test_format_items():
    out = format_items([ITEM])
    assert 'CVE-2026-9999' in out and 'https://example.com/a' in out
    assert format_items([]) == '(no items)'


async def test_host_allowed_allowlist_and_private_ips():
    assert await host_allowed('https://example.com/a', ALLOWED)
    assert not await host_allowed('https://evil.com/a', ALLOWED)
    assert not await host_allowed('http://169.254.169.254/latest/meta-data', frozenset({'169.254.169.254'}))
    assert not await host_allowed('http://127.0.0.1/x', frozenset({'127.0.0.1'}))
    assert not await host_allowed('http://10.0.0.5/x', frozenset({'10.0.0.5'}))
    assert not await host_allowed('file:///etc/passwd', ALLOWED)
    assert not await host_allowed('ftp://example.com/x', ALLOWED)


async def test_host_allowed_rejects_numeric_ip_forms_and_loopback_dns():
    # decimal IP for 127.0.0.1 — even if a hostile feed puts it in its own link (allowlist is untrusted)
    assert not await host_allowed('http://2130706433/x', frozenset({'2130706433'}))
    assert not await host_allowed('http://0x7f000001/x', frozenset({'0x7f000001'}))
    # hostname allowlisted but resolving to loopback
    assert not await host_allowed('http://localhost/x', frozenset({'localhost'}))
    # userinfo trick: hostname is the real target
    assert not await host_allowed('http://example.com@169.254.169.254/x', ALLOWED | {'169.254.169.254'})
    assert not await host_allowed('http://example.com@169.254.169.254/x', ALLOWED)


@respx.mock
async def test_fetch_article_text_truncates_and_strips_html(monkeypatch):
    fake_dns(monkeypatch, PUBLIC)
    respx.get(f'https://{PUBLIC}/a').mock(
        return_value=httpx.Response(200, text='<html><body><p>' + 'A' * 9000 + '</p></body></html>')
    )
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        status, out = await fetch_article_text('https://example.com/a', settings, client, ALLOWED)
    assert len(out) <= 8000
    assert '<p>' not in out


async def test_fetch_article_text_refuses_non_allowlisted():
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        assert (await fetch_article_text('http://169.254.169.254/x', settings, client, ALLOWED))[0] == 'refused'
        assert (await fetch_article_text('https://other-host.example/x', settings, client, ALLOWED))[0] == 'refused'
        assert (await fetch_article_text('file:///etc/passwd', settings, client, ALLOWED))[0] == 'refused'


@respx.mock
async def test_fetch_article_text_redirect_not_followed(monkeypatch):
    fake_dns(monkeypatch, PUBLIC)
    respx.get(f'https://{PUBLIC}/a').mock(return_value=httpx.Response(302, headers={'location': 'http://169.254.169.254/'}))
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        status, out = await fetch_article_text('https://example.com/a', settings, client, ALLOWED)
    assert status == 'refused' and out == 'redirects are not followed'


@respx.mock
async def test_fetch_article_text_http_error(monkeypatch):
    fake_dns(monkeypatch, PUBLIC)
    respx.get(f'https://{PUBLIC}/500').mock(return_value=httpx.Response(500))
    settings = Settings(mistral_api_key='k')
    async with httpx.AsyncClient() as client:
        status, out = await fetch_article_text('https://example.com/500', settings, client, ALLOWED)
    assert status == 'error' and out

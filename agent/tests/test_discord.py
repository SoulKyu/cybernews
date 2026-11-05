import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import respx

from cybernews_agent.discord import notify_error, notify_reports
from cybernews_agent.report import FeedReport

WEBHOOK = 'https://discord.com/api/webhooks/1/abc'


def make_report(feed: str = 't') -> FeedReport:
    return FeedReport(
        feed_name=feed,
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[{'title': 'x', 'link': 'https://x', 'published': '', 'summary': ''}],
        vulnerabilities=[
            {'identifier': 'CVE-2026-1', 'severity': 'critical', 'cvss': 9.8, 'affected': [], 'exploited_in_wild': True, 'description': ''}
        ],
        attacker_perspective={'attack_chain': [], 'mitre_attack_ttps': [], 'prerequisites': [], 'iocs': []},
        mitigations=[],
        detection=[],
        sources=[],
    )


@respx.mock
async def test_notify_reports_sends_embed_and_file(tmp_path: Path):
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    md = tmp_path / '2026-11-05.md'
    md.write_text('# rapport test')
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [(make_report(), md)], client=client)
    assert route.called
    body = route.calls.last.request.content
    assert b'2026-11-05.md' in body
    assert b'# rapport test' in body
    assert b'nouveaux rapports' in body


@respx.mock
async def test_notify_reports_429_then_ok():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(429, json={'retry_after': 0}), httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [(make_report(), Path('/nonexistent.md'))], client=client)
    assert route.call_count == 2


@respx.mock
async def test_notify_error_never_raises():
    respx.post(WEBHOOK).mock(side_effect=httpx.ConnectError('x'))
    async with httpx.AsyncClient() as client:
        await notify_error(WEBHOOK, 'boom', client=client)  # must not raise


@respx.mock
async def test_notify_reports_4xx_not_retried():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [(make_report(), Path('/nonexistent.md'))], client=client)
    assert route.call_count == 1


@respx.mock
async def test_notify_reports_5xx_retried():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(500), httpx.Response(502), httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [(make_report(), Path('/nonexistent.md'))], client=client)
    assert route.call_count == 3


@respx.mock
async def test_notify_disables_mentions():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        await notify_error(WEBHOOK, 'boom <@everyone>', client=client)
    body = json.loads(route.calls.last.request.content)
    assert body['allowed_mentions'] == {'parse': []}

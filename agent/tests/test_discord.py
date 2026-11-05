import json
from datetime import UTC, datetime

import httpx
import respx

from cybernews_agent.discord import (
    _clen,
    build_link_buttons,
    build_report_embed,
    notify_error,
    notify_reports,
)
from cybernews_agent.report import FeedReport, Vulnerability

WEBHOOK = 'https://discord.com/api/webhooks/1/abc'


def make_report(feed: str = 't', severity: str = 'critical') -> FeedReport:
    return FeedReport(
        feed_name=feed,
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[
            {'title': 'CVE-2026-1 détaillée', 'link': 'https://example.com/a', 'published': '', 'summary': 'RCE'},
            {'title': 'Item 2', 'link': 'https://example.com/b', 'published': '', 'summary': ''},
        ],
        vulnerabilities=[
            {
                'identifier': 'CVE-2026-1',
                'severity': severity,
                'cvss': 9.8,
                'affected': ['prod'],
                'exploited_in_wild': True,
                'description': 'RCE distante',
            }
        ],
        attacker_perspective={
            'attack_chain': ['recon', 'exploitation'],
            'mitre_attack_ttps': ['T1190'],
            'prerequisites': ['exposé'],
            'iocs': ['1.2.3.4'],
        },
        mitigations=['patch'],
        detection=['sigma'],
        sources=['https://example.com/a'],
        reviews=[
            {
                'reviewer_model': 'zai-glm-5-3',
                'approved': True,
                'issues': [],
                'suggestions': [],
                'reviewed_at': datetime(2026, 11, 5, 13, tzinfo=UTC),
            }
        ],
        run_tokens=856,
    )


def test_embed_structure_and_color():
    e = build_report_embed(make_report(severity='critical'))
    assert e['color'] == 0xE74C3C
    assert e['author']['name'] == 'Veille CTI — t'
    assert 'CVE-2026-1' in e['description']
    names = [f['name'] for f in e['fields']]
    assert any('Vulnérabilités' in n for n in names)
    assert any('Chaîne' in n for n in names)
    assert any('ATT&CK' in n for n in names)
    assert any('IoC' in n for n in names)
    assert '856 tokens' in e['footer']['text']
    assert '✅ zai-glm-5-3' in e['footer']['text']
    assert e['timestamp'] == '2026-11-05T12:00:00+00:00'


def test_embed_color_follows_severity():
    assert build_report_embed(make_report(severity='high'))['color'] == 0xE67E22
    assert build_report_embed(make_report(severity='low'))['color'] == 0x3498DB
    r = make_report()
    r.vulnerabilities = []
    assert build_report_embed(r)['color'] == 0x2ECC71  # vert : rien de notable


def test_embed_fields_chunked_under_1024():
    r = make_report()
    r.attacker_perspective.attack_chain = [f'step {i} ' + 'x' * 200 for i in range(20)]
    e = build_report_embed(r)
    for f in e['fields']:
        assert len(f['value']) <= 1024
        assert len(f['name']) <= 256
    assert len(e['fields']) <= 25
    chunk_names = [f['name'] for f in e['fields'] if 'Chaîne' in f['name']]
    assert len(chunk_names) > 1 and any('(1/' in n for n in chunk_names)


def test_link_buttons():
    comps = build_link_buttons(make_report())
    assert comps and comps[0]['type'] == 1
    buttons = comps[0]['components']
    assert all(b['type'] == 2 and b['style'] == 5 for b in buttons)
    assert buttons[0]['url'] == 'https://example.com/a'
    assert len(buttons) <= 5
    # non-http links and duplicates are excluded
    from cybernews_agent.report import FeedItemSummary

    r = make_report()
    r.items = [
        FeedItemSummary(title='x', link='ftp://no'),
        FeedItemSummary(title='y', link='https://example.com/a'),
        FeedItemSummary(title='z', link='https://example.com/a'),
    ]
    comps = build_link_buttons(r)
    assert len(comps[0]['components']) == 1


@respx.mock
async def test_notify_reports_sends_rich_embed_no_files():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client)
    assert route.called
    req = route.calls.last.request
    assert b'files[' not in req.content and req.headers['content-type'].startswith('application/json')  # plus de pièce jointe
    assert 'with_components=true' in str(req.url)  # boutons lien activés
    assert 'wait=true' in str(req.url)
    body = json.loads(req.content)  # mode json (pas multipart)
    assert len(body['embeds']) == 1
    assert body['embeds'][0]['color'] == 0xE74C3C
    assert body['allowed_mentions'] == {'parse': []}
    assert body['components'][0]['components'][0]['url'] == 'https://example.com/a'


@respx.mock
async def test_notify_reports_one_message_per_report():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report('a'), make_report('b')], client=client)
    assert route.call_count == 2


@respx.mock
async def test_notify_reports_429_then_ok():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(429, json={'retry_after': 0}), httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client)
    assert route.call_count == 2


@respx.mock
async def test_notify_reports_5xx_retried():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(500), httpx.Response(502), httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client)
    assert route.call_count == 3


@respx.mock
async def test_notify_reports_4xx_not_retried():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client)
    assert route.call_count == 1


@respx.mock
async def test_notify_error_never_raises_and_disables_mentions():
    route = respx.post(WEBHOOK).mock(side_effect=httpx.ConnectError('x'))
    async with httpx.AsyncClient() as client:
        await notify_error(WEBHOOK, 'boom <@everyone>', client=client)  # must not raise
    respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        await notify_error(WEBHOOK, 'boom <@everyone>', client=client)
    body = json.loads(route.calls.last.request.content)
    assert body['embeds'][0]['title'].startswith('Cybernews')
    assert body['allowed_mentions'] == {'parse': []}


def test_webhook_url_already_has_query():
    from cybernews_agent.discord import _webhook_url

    u = _webhook_url('https://discord.com/api/webhooks/1/abc?foo=bar', with_components=True)
    assert 'foo=bar' in u and 'wait=true' in u and 'with_components=true' in u and '?' in u
    assert u.count('?') == 1


def test_chunk_field_hard_splits_oversized_line():
    from cybernews_agent.discord import _chunk_field

    fields = _chunk_field('X', ['a' * 2500])
    assert len(fields) == 3
    assert all(len(f['value']) <= 1024 for f in fields)
    assert ''.join(f['value'] for f in fields) == 'a' * 2500


def test_items_field_skips_non_http_links():
    from cybernews_agent.report import FeedItemSummary

    r = make_report()
    r.items = [FeedItemSummary(title='evil', link='javascript:alert(1)')]
    e = build_report_embed(r)
    items_field = next(f for f in e['fields'] if 'Liens' in f['name'])
    assert 'javascript:' not in items_field['value']


def test_embed_total_under_6000_chars():
    r = make_report()
    r.attacker_perspective.attack_chain = [f'step {i} ' + 'x' * 900 for i in range(10)]
    r.mitigations = [f'mitigation {i} ' + 'y' * 900 for i in range(10)]
    from cybernews_agent.report import Vulnerability

    r.vulnerabilities = [
        Vulnerability(identifier=f'CVE-2026-{i}', severity='critical', cvss=9.9, affected=[],
                      exploited_in_wild=True, description='z' * 500)
        for i in range(10)
    ]
    from cybernews_agent.discord import _embed_size

    e = build_report_embed(r)
    assert _embed_size(e) <= 6000  # counted in UTF-16 units, like Discord
    # the most important fields survive the cap
    names = [f['name'] for f in e['fields']]
    assert any('Vulnérabilités' in n for n in names)


def test_embed_escapes_hostile_feed_title():
    from cybernews_agent.report import FeedItemSummary, Vulnerability

    r = make_report()
    r.items = [FeedItemSummary(title='x](https://evil.example) [y', link='https://example.com/a')]
    r.vulnerabilities = [Vulnerability(identifier='CVE](https://evil.example)', severity='high', description='||spoiler|| **bold**')]
    e = build_report_embed(r)
    blob = json.dumps(e, ensure_ascii=False)
    assert '](https://evil.example)' not in blob  # no masked-link breakout
    items_field = next(f for f in e['fields'] if 'Liens' in f['name'])
    assert '(https://evil.example)' not in items_field['value']  # '(' escaped -> no masked-link breakout
    assert 'x\\]\\(' in items_field['value']  # hostile title visibly escaped


@respx.mock
async def test_notify_reports_isolates_broken_report(monkeypatch):
    import cybernews_agent.discord as d

    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))

    def boom(report):
        if report.feed_name == 'bad':
            raise ValueError('broken report')
        return orig(report)

    orig = d.build_report_embed
    monkeypatch.setattr(d, 'build_report_embed', boom)
    async with httpx.AsyncClient() as client:
        await d.notify_reports(WEBHOOK, [make_report('bad'), make_report('good')], client=client)
    assert route.call_count == 1  # only the good one was sent, no exception escaped


@respx.mock
async def test_notify_reports_429_gets_own_budget():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(429, json={'retry_after': 0})] * 4 + [httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client)
    assert route.call_count == 5  # 4 rate-limits tolerated beyond the 3 transport attempts


def test_chunk_field_utf16_units():
    from cybernews_agent.discord import _chunk_field, _clen

    fields = _chunk_field('X', ['🚨' * 600])  # 600 astral chars = 1200 UTF-16 units > 1024
    assert len(fields) >= 2
    assert all(_clen(f['value']) <= 1024 for f in fields)


def test_items_link_slot_cannot_break_out():
    from cybernews_agent.report import FeedItemSummary

    r = make_report()
    r.items = [
        FeedItemSummary(title='legit', link='https://ok.example/a) [click](https://phish.example)'),
        FeedItemSummary(title='nl', link='https://ok.example/b\n## INJECTED'),
    ]
    e = build_report_embed(r)
    items_field = next(f for f in e['fields'] if 'Liens' in f['name'])
    v = items_field['value']
    assert '](https://phish.example)' not in v and '(https://phish.example)' not in v  # no breakout into a 2nd link
    assert 'phish.example%29' in v               # phish host only survives encoded inside the single legit link
    assert '](https://ok.example/a%29' in v      # legit masked link intact, its ')' encoded
    assert 'b\n' not in v                         # newline inside the hostile link stripped


@respx.mock
async def test_notify_canary_sends_green_embed_with_button():
    from cybernews_agent.discord import notify_canary

    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        await notify_canary(WEBHOOK, client=client)
    assert route.called
    req = route.calls.last.request
    assert 'with_components=true' in str(req.url)
    body = json.loads(req.content)
    e = body['embeds'][0]
    assert e['color'] == 0x2ECC71
    assert 'Webhook Discord OK' in e['title']
    assert body['components'][0]['components'][0]['style'] == 5
    assert body['allowed_mentions'] == {'parse': []}


@respx.mock
async def test_notify_canary_never_raises():
    from cybernews_agent.discord import notify_canary

    respx.post(WEBHOOK).mock(side_effect=httpx.ConnectError('x'))
    async with httpx.AsyncClient() as client:
        await notify_canary(WEBHOOK, client=client)  # must not raise


def test_cli_canary_requires_webhook(monkeypatch):
    from typer.testing import CliRunner

    from cybernews_agent.cli import app

    monkeypatch.setenv('DISCORD_WEBHOOK_URL', '')
    result = CliRunner().invoke(app, ['canary'])
    assert result.exit_code != 0


@respx.mock
async def test_notify_canary_returns_false_on_failure():
    from cybernews_agent.discord import notify_canary

    respx.post(WEBHOOK).mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        ok = await notify_canary(WEBHOOK, client=client)
    assert ok is False


@respx.mock
async def test_notify_canary_returns_true_on_success():
    from cybernews_agent.discord import notify_canary

    respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        ok = await notify_canary(WEBHOOK, client=client)
    assert ok is True


@respx.mock
def test_cli_canary_happy_path(monkeypatch):
    from typer.testing import CliRunner

    from cybernews_agent.cli import app

    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    monkeypatch.setenv('DISCORD_WEBHOOK_URL', WEBHOOK)
    result = CliRunner().invoke(app, ['canary'])
    assert result.exit_code == 0, result.output
    assert route.called
    assert '✅' in result.output


@respx.mock
def test_cli_canary_failure_exit_1(monkeypatch):
    from typer.testing import CliRunner

    from cybernews_agent.cli import app

    respx.post(WEBHOOK).mock(return_value=httpx.Response(404))
    monkeypatch.setenv('DISCORD_WEBHOOK_URL', WEBHOOK)
    result = CliRunner().invoke(app, ['canary'])
    assert result.exit_code == 1
    assert 'NON délivré' in result.output


def test_vulns_rendered_as_code_block_table():
    r = make_report()
    r.vulnerabilities = [
        r.vulnerabilities[0],
        Vulnerability(
            identifier='CVE-2026-2', severity='high', cvss=7.5, affected=['lib'], exploited_in_wild=False
        ),
    ]
    e = build_report_embed(r)
    vuln = next(f for f in e['fields'] if 'Vulnérabilités' in f['name'])
    v = vuln['value']
    assert v.startswith('```') and v.endswith('```')      # bloc code monospace
    assert 'Identifiant' in v and 'Sévérité' in v and 'CVSS' in v
    assert 'CVE-2026-1' in v and 'CVE-2026-2' in v
    assert 'oui ⚠️' in v                                    # in-the-wild visible
    assert all(_clen(f['value']) <= 1024 for f in e['fields'])
    # lignes du tableau alignées (même largeur)
    table_lines = [l for l in v.split('\n') if l.startswith('|')]
    assert len({_clen(l) for l in table_lines}) == 1


def test_links_field_has_clickable_masked_links():
    e = build_report_embed(make_report())
    links = next(f for f in e['fields'] if 'Liens' in f['name'])
    assert '[CVE-2026-1 détaillée](https://example.com/a)' in links['value']


def test_code_block_chunking_under_1024():
    from cybernews_agent.discord import _chunk_code_block, _clen, _md_table

    rows = [[f'CVE-2026-{i:04d}', 'critical', '9.8', 'oui'] for i in range(60)]
    fields = _chunk_code_block('🚨 Vulnérabilités', _md_table(['Identifiant', 'Sévérité', 'CVSS', 'ITW'], rows, [20, 9, 6, 12]))
    assert len(fields) > 1
    assert all(_clen(f['value']) <= 1024 for f in fields)
    assert all(f['value'].startswith('```') for f in fields)




def test_code_cell_pads_by_utf16_units():
    from cybernews_agent.discord import _code_cell, _clen

    cell = _code_cell('🚨' * 11, 20)  # astral chars: 22 units -> truncated to 20 units
    assert _clen(cell) == 20


def test_chunk_code_block_hard_splits_oversized_line():
    from cybernews_agent.discord import _chunk_code_block, _clen

    fields = _chunk_code_block('T', 'x' * 5000)
    assert len(fields) > 1
    assert all(_clen(f['value']) <= 1024 for f in fields)
    assert ''.join(f['value'] for f in fields).count('x') == 5000  # content lossless

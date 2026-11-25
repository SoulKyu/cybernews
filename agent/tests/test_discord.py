import json
from datetime import UTC, datetime

import httpx
import pytest
import respx

from cybernews_agent.delivery.discord import (
    build_link_buttons,
    build_report_embed,
    notify_error,
    notify_reports,
)
from cybernews_agent.delivery.discord_text import clen
from cybernews_agent.report_schema import FeedReport, Vulnerability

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
    from cybernews_agent.report_schema import FeedItemSummary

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
        await notify_reports(WEBHOOK, [make_report()], client=client, fmt='embed')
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
        await notify_reports(WEBHOOK, [make_report('a'), make_report('b')], client=client, fmt='embed')
    assert route.call_count == 2


@respx.mock
async def test_notify_reports_429_then_ok():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(429, json={'retry_after': 0}), httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client, fmt='embed')
    assert route.call_count == 2


@respx.mock
async def test_notify_reports_5xx_retried():
    route = respx.post(WEBHOOK).mock(
        side_effect=[httpx.Response(500), httpx.Response(502), httpx.Response(204)]
    )
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client, fmt='embed')
    assert route.call_count == 3


@respx.mock
async def test_notify_reports_4xx_not_retried():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        await notify_reports(WEBHOOK, [make_report()], client=client, fmt='embed')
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
    from cybernews_agent.delivery.discord import _webhook_url

    u = _webhook_url('https://discord.com/api/webhooks/1/abc?foo=bar', with_components=True)
    assert 'foo=bar' in u and 'wait=true' in u and 'with_components=true' in u and '?' in u
    assert u.count('?') == 1


def test_chunk_field_hard_splits_oversized_line():
    from cybernews_agent.delivery.discord import _chunk_field

    fields = _chunk_field('X', ['a' * 2500])
    assert len(fields) == 3
    assert all(len(f['value']) <= 1024 for f in fields)
    assert ''.join(f['value'] for f in fields) == 'a' * 2500


def test_items_field_skips_non_http_links():
    from cybernews_agent.report_schema import FeedItemSummary

    r = make_report()
    r.items = [FeedItemSummary(title='evil', link='javascript:alert(1)')]
    e = build_report_embed(r)
    items_field = next(f for f in e['fields'] if 'Liens' in f['name'])
    assert 'javascript:' not in items_field['value']


def test_embed_total_under_6000_chars():
    r = make_report()
    r.attacker_perspective.attack_chain = [f'step {i} ' + 'x' * 900 for i in range(10)]
    r.mitigations = [f'mitigation {i} ' + 'y' * 900 for i in range(10)]
    from cybernews_agent.report_schema import Vulnerability

    r.vulnerabilities = [
        Vulnerability(identifier=f'CVE-2026-{i}', severity='critical', cvss=9.9, affected=[],
                      exploited_in_wild=True, description='z' * 500)
        for i in range(10)
    ]
    from cybernews_agent.delivery.discord import _embed_size

    e = build_report_embed(r)
    assert _embed_size(e) <= 6000  # counted in UTF-16 units, like Discord
    # the most important fields survive the cap
    names = [f['name'] for f in e['fields']]
    assert any('Vulnérabilités' in n for n in names)


def test_embed_escapes_hostile_feed_title():
    from cybernews_agent.report_schema import FeedItemSummary, Vulnerability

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
    import cybernews_agent.delivery.discord as d

    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))

    def boom(report):
        if report.feed_name == 'bad':
            raise ValueError('broken report')
        return orig(report)

    orig = d.build_report_embed
    monkeypatch.setattr(d, 'build_report_embed', boom)
    async with httpx.AsyncClient() as client:
        await d.notify_reports(WEBHOOK, [make_report('bad'), make_report('good')], client=client, fmt='embed')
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
    from cybernews_agent.delivery.discord import _chunk_field, clen

    fields = _chunk_field('X', ['🚨' * 600])  # 600 astral chars = 1200 UTF-16 units > 1024
    assert len(fields) >= 2
    assert all(clen(f['value']) <= 1024 for f in fields)


def test_items_link_slot_cannot_break_out():
    from cybernews_agent.report_schema import FeedItemSummary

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
    from cybernews_agent.delivery.discord import notify_canary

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
    from cybernews_agent.delivery.discord import notify_canary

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
    from cybernews_agent.delivery.discord import notify_canary

    respx.post(WEBHOOK).mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        ok = await notify_canary(WEBHOOK, client=client)
    assert bool(ok) is False


@respx.mock
async def test_notify_canary_returns_true_on_success():
    from cybernews_agent.delivery.discord import notify_canary

    respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        ok = await notify_canary(WEBHOOK, client=client)
    assert bool(ok) is True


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
    assert all(clen(f['value']) <= 1024 for f in e['fields'])
    # lignes du tableau alignées (même largeur)
    table_lines = [l for l in v.split('\n') if l.startswith('|')]
    assert len({clen(l) for l in table_lines}) == 1


def test_links_field_has_clickable_masked_links():
    e = build_report_embed(make_report())
    links = next(f for f in e['fields'] if 'Liens' in f['name'])
    assert '- CVE-2026-1 détaillée · [example.com](https://example.com/a)' in links['value']  # libellé = domaine


def test_code_block_chunking_under_1024():
    from cybernews_agent.delivery.discord import _chunk_code_block, clen, _md_table

    rows = [[f'CVE-2026-{i:04d}', 'critical', '9.8', 'oui'] for i in range(60)]
    fields = _chunk_code_block('🚨 Vulnérabilités', _md_table(['Identifiant', 'Sévérité', 'CVSS', 'ITW'], rows, [20, 9, 6, 12]))
    assert len(fields) > 1
    assert all(clen(f['value']) <= 1024 for f in fields)
    assert all(f['value'].startswith('```') for f in fields)




def test_code_cell_pads_by_utf16_units():
    from cybernews_agent.delivery.discord import _code_cell, clen

    cell = _code_cell('🚨' * 11, 20)  # astral chars: 22 units -> truncated to 20 units
    assert clen(cell) == 20


def test_chunk_code_block_hard_splits_oversized_line():
    from cybernews_agent.delivery.discord import _chunk_code_block, clen

    fields = _chunk_code_block('T', 'x' * 5000)
    assert len(fields) > 1
    assert all(clen(f['value']) <= 1024 for f in fields)
    assert ''.join(f['value'] for f in fields).count('x') == 5000  # content lossless


# ---------- format DS-C (texte plat) ----------

def make_vuln_report() -> FeedReport:
    r = make_report()
    from cybernews_agent.export.report import Vulnerability as V

    r.vulnerabilities = [
        V(identifier='CVE-2026-21509', severity='critical', cvss=9.8, epss=0.94, kev_listed=True,
          exploited_in_wild=True, affected=['FortiOS 7.4.x'], description='RCE préauth SSL-VPN, exploitée (KEV).'),
        V(identifier='CVE-2026-21510', severity='high', cvss=8.1, epss=0.12, affected=['Exchange 2019'],
          description='Élévation de privilèges post-auth.'),
        V(identifier='CVE-2026-21511', severity='medium', cvss=6.5, affected=['git-plugin <= 5.2.0'],
          description='XSS stocké.'),
    ]
    r.mitigations = ['Patch 7.4.5 < 24h']
    r.attacker_perspective.mitre_attack_ttps = ['T1190', 'T1505.003']
    r.sources = ['https://www.fortiguard.com/']
    return r


def test_text_format_structure():
    from cybernews_agent.delivery.discord import build_text_messages

    msgs = build_text_messages(make_vuln_report())
    assert len(msgs) == 1
    m = msgs[0]
    assert '🛡️ **Veille CTI — t**' in m
    # tableau monospace compact en tête (ASCII only dans le bloc code)
    assert '```' in m and 'CVE' in m and 'CRIT' in m and '9.8' in m and '94%' in m
    # bloc détaillé uniquement pour la CVE chaude (critical/KEV) ; lien masqué court, jamais l'URL en clair
    # colonne PATCH présente
    assert 'PATCH' in m
    assert 'Patch 7.4.5' not in m.split('```')[1]  # M5 : la prose de mitigation ne pollue pas la colonne PATCH
    # une ligne à puces PAR CVE : produit — phrase, exploitation seulement si avérée
    assert '• **CVE-2026-21509** · FortiOS 7.4.x — RCE préauth SSL-VPN, exploitée \\(KEV\\). · 🔥 exploitée' in m
    assert '• **CVE-2026-21510** · Exchange 2019 — Élévation de privilèges post-auth.' in m
    assert m.endswith('🔗 Source : [fortiguard.com](https://www.fortiguard.com/)')
    assert 'https://www.fortiguard.com/' not in m.replace('[fortiguard.com](https://www.fortiguard.com/)', '')  # URL jamais en clair


def test_text_format_chunking_under_2000():
    from cybernews_agent.delivery.discord import clen, build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [
        V(identifier=f'CVE-2026-{9000+i}', severity='critical', cvss=9.5, affected=['prod'],
          description='x' * 600)
        for i in range(25)
    ]
    msgs = build_text_messages(r)
    assert len(msgs) > 1  # 25 CVE + 3 blocs chauds = découpe en plusieurs messages
    assert all(clen(m) <= 2000 for m in msgs)
    assert sum(m.count('CVE-2026-') for m in msgs) == 25 + 15  # tableau exhaustif + 15 puces (cap M6)


def test_text_format_no_vulns_lists_items():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_report()
    r.vulnerabilities = []
    msgs = build_text_messages(r)
    assert any('CVE-2026-1 détaillée' in m for m in msgs)


def test_text_format_escapes_untrusted():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier='CVE-2026-1', severity='critical', description='x](https://evil.example) **bold** https://evil.example/very/long/path?q=a%20b')]
    m = build_text_messages(r)[0]
    assert '](https://evil.example)' not in m
    assert '%20' not in m  # jamais d'URL percent-encodée en clair dans le texte
    assert 'evil.example' in m  # domaine visible, pas l'URL longue


def test_config_format_validator():
    import pytest

    from cybernews_agent.config import Settings

    assert Settings(mistral_api_key='k', discord_format='embed').discord_format == 'embed'
    with pytest.raises(Exception):
        Settings(mistral_api_key='k', discord_format='yaml')


@respx.mock
async def test_notify_reports_text_mode_sends_content_no_embeds():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        results = await notify_reports(WEBHOOK, [make_vuln_report()], client=client, fmt='text')
    assert [bool(r) for r in results] == [True]
    body = json.loads(route.calls.last.request.content)
    assert 'content' in body and 'embeds' not in body
    assert body['allowed_mentions'] == {'parse': []}
    assert 'CVE-2026-21509' in body['content']
    assert 'with_components' not in str(route.calls.last.request.url)


@respx.mock
async def test_notify_reports_embed_mode_still_works():
    route = respx.post(WEBHOOK).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        results = await notify_reports(WEBHOOK, [make_vuln_report()], client=client, fmt='embed')
    assert [bool(r) for r in results] == [True]
    body = json.loads(route.calls.last.request.content)
    assert body['embeds'] and 'content' not in body


@respx.mock
async def test_notify_reports_text_partial_failure_marks_report_failed():
    route = respx.post(WEBHOOK).mock(side_effect=[httpx.Response(204), httpx.Response(400)])
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier=f'CVE-2026-{9000+i}', severity='critical', description='x' * 600) for i in range(25)]
    async with httpx.AsyncClient() as client:
        results = await notify_reports(WEBHOOK, [r], client=client, fmt='text')
    assert [bool(r) for r in results] == [False]  # un message en échec → le rapport est KO → pas mark_seen


def test_text_format_delta_tag_only_when_in_changes():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.report_schema import Change
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.changes = [Change(kind='escalated', title='CVE-2026-21509', cve='cve-2026-21509')]  # clé en minuscules
    m = build_text_messages(r)[0]
    assert '• ⬆️ **CVE-2026-21509**' in m  # tag delta sur la ligne de la CVE
    assert '• **CVE-2026-21510**' in m  # pas dans les changes : pas de tag


def test_text_format_no_empty_autolink():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier='CVE-2026-1', severity='high', description='d')]
    r.sources = []
    m = build_text_messages(r)[0]
    assert '<>' not in m


def test_truncate_never_splits_surrogate_pair():
    from cybernews_agent.delivery.discord_text import clen, truncate

    s = 'a' * 1000 + '🚨' * 600  # astral: 2 unités chacune
    t = truncate(s, 2000)
    assert clen(t) <= 2000
    assert not ('\ud800' <= t[-1] <= '\udbff')  # pas de surrogate haut orphelin


def test_text_format_header_only_truncated():
    from cybernews_agent.delivery.discord import clen, build_text_messages

    r = make_report()
    r.feed_name = 'f' * 3000  # header seul > 2000
    r.vulnerabilities = []
    r.items = []
    msgs = build_text_messages(r)
    assert all(clen(m) <= 2000 for m in msgs)


def test_text_format_dedupes_vulns():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    v = V(identifier='CVE-2026-21509', severity='critical', kev_listed=True, exploited_in_wild=True, description='RCE')
    r.vulnerabilities = [v, v, v]  # le LLM a répété 3x la même CVE
    m = build_text_messages(r)[0]
    assert m.count('CVE-2026-21509') == 2  # 1x tableau + 1x ligne à puces


def test_text_format_one_bullet_per_cve():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier=f'CVE-2026-{8000+i}', severity='critical', description='x') for i in range(6)]
    m = build_text_messages(r)[0]
    assert m.count('• **CVE-2026-800') == 6  # une ligne par CVE
    assert all(f'CVE-2026-{8000+i}' in m for i in range(6))


def test_text_format_no_url_leak_in_titles_or_digest():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.report_schema import FeedItemSummary

    r = make_report()
    r.vulnerabilities = []
    r.items = [FeedItemSummary(title='GHSA-x https://vendor.example/long%20path%20with%20stuff', link='https://vendor.example/a')]
    r.digest = [FeedItemSummary(title='digest https://evil.example/a%20b%20c', link='https://evil.example/x')]
    m = build_text_messages(r)[0]
    assert '%20' not in m
    assert 'vendor.example/long%20path' not in m
    assert 'vendor.example' in m  # domaine ok


def test_text_format_table_chunked_per_rows():
    from cybernews_agent.delivery.discord import clen, build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier=f'CVE-2026-{8000+i}', severity='medium', description='x') for i in range(60)]
    msgs = build_text_messages(r)
    for m in msgs:
        assert clen(m) <= 2000
        assert m.count('```') % 2 == 0  # fences toujours équilibrées
    assert sum(m.count('CVE-2026-') for m in msgs) == 60 + 15  # tableau exhaustif + 15 puces (cap M6)
    assert any('… et 45 autres CVE' in m for m in msgs)


def test_text_format_no_url_leak_in_affected_and_ttps():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.report_schema import AttackerPerspective
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier='CVE-2026-1', severity='critical',
                           affected=['prod https://vendor.example/a%20b%20c'],
                           description='d')]
    r.attacker_perspective = AttackerPerspective(attack_chain=[], mitre_attack_ttps=['T1190 https://x.example/%20'], prerequisites=[], iocs=[])
    m = build_text_messages(r)[0]
    assert '%20' not in m


def test_text_format_long_header_plus_table_keeps_fences_balanced():
    from cybernews_agent.delivery.discord import clen, build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.feed_name = 'F' * 700  # header énorme
    r.vulnerabilities = [V(identifier=f'CVE-2026-{8000+i}', severity='medium', description='x') for i in range(30)]
    msgs = build_text_messages(r)
    for m in msgs:
        assert clen(m) <= 2000
        assert m.count('```') % 2 == 0, 'fence non équilibré'
    assert sum(m.count('CVE-2026-') for m in msgs) == 30 + 15  # tableau exhaustif + 15 puces (cap M6)
    assert 'Veille CTI' in msgs[0] and '| CVE' in msgs[0]  # L6 : l'en-tête part avec un tableau, pas seul


def test_text_format_long_ghsa_not_truncated():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier='GHSA-aaaa-bbbb-cccc-dddd-eeee', severity='medium', description='x')]
    m = build_text_messages(r)[0]
    assert 'GHSA-aaaa-bbbb-cccc-dddd-eeee' in m  # ID complet dans le tableau


def test_text_format_patch_column_uses_real_patch_or_version_like_mitigation():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_vuln_report()
    r.vulnerabilities[0].patch = '7.4.5 <24h'
    r.mitigations = ['KB5041585']
    table = build_text_messages(r)[0].split('```')[1]
    assert '| 7.4.5 |' in table and '<24h' not in table  # patch explicite : la version seule
    # S4 : rapport multi-CVE → une mitigation de niveau rapport n'est attribuée à aucun CVE
    assert 'KB5041585' not in table

    r.vulnerabilities = r.vulnerabilities[1:2]
    r.vulnerabilities[0].patch = None
    table = build_text_messages(r)[0].split('```')[1]
    assert 'KB5041585' in table    # mono-CVE : la mitigation version/KB le concerne forcément


def test_text_format_many_cves_stays_few_messages():
    """M6 : 60 CVE ne doivent pas exploser en 10 messages (429 → non-mark_seen → tokens re-brûlés)."""
    from cybernews_agent.delivery.discord import clen, build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier=f'CVE-2026-{8000+i}', severity='medium', description='x') for i in range(60)]
    msgs = build_text_messages(r)
    assert len(msgs) <= 4
    assert all(clen(m) <= 2000 for m in msgs)
    table = ''.join(m for m in msgs)
    assert all(f'CVE-2026-{8000+i}' in table for i in range(60))  # aucune CVE perdue (tableau exhaustif)


def test_text_format_no_orphan_dash_without_product():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_vuln_report()
    r.vulnerabilities = [V(identifier='CVE-2026-1', severity='high', description='d')]
    m = build_text_messages(r)[0]
    assert '• CVE-2026-1 —  ' not in m and '• CVE-2026-1 — ·' not in m


# ---------- PR-A: whitelist 🎯 ----------

def test_text_format_watchlist_header_and_cve_prefix():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_vuln_report()
    r.vulnerabilities[0].watch_tags = ['FortiOS', 'SSL-VPN']
    r.watch_tags = ['FortiOS', 'SSL-VPN']
    m = build_text_messages(r)[0]
    assert '· 🎯 1 sur votre périmètre' in m   # 1 CVE taguée, pas 2 technos (L8)
    assert '• 🎯 **CVE-2026-21509**' in m      # préfixe 🎯 sur la ligne de la CVE matchée
    assert '• **CVE-2026-21510**' in m          # CVE non matchée : pas de 🎯
    # watch_tags vide → header inchangé, aucun 🎯 sur les lignes
    r2 = make_vuln_report()
    m2 = build_text_messages(r2)[0]
    assert 'sur votre périmètre' not in m2 and '🎯' not in m2


async def test_post_with_retry_captures_message_id():
    from cybernews_agent.delivery.discord import _post_with_retry

    with respx.mock:
        respx.post(url__startswith=WEBHOOK).mock(return_value=httpx.Response(200, json={'id': '123'}))
        async with httpx.AsyncClient() as client:
            res = await _post_with_retry(WEBHOOK, client=client, payload={'content': 'x'})
    assert res.ok is True and res.message_id == '123'
    assert bool(res) is True  # compat booléenne : le pipeline fait all(results) / and ok


async def test_post_with_retry_204_has_no_message_id():
    from cybernews_agent.delivery.discord import _post_with_retry

    with respx.mock:
        respx.post(url__startswith=WEBHOOK).mock(return_value=httpx.Response(204))
        async with httpx.AsyncClient() as client:
            res = await _post_with_retry(WEBHOOK, client=client, payload={'content': 'x'})
    assert res.ok is True and res.message_id is None


async def test_post_with_retry_failure_is_falsy():
    from cybernews_agent.delivery.discord import _post_with_retry

    with respx.mock:
        respx.post(url__startswith=WEBHOOK).mock(return_value=httpx.Response(400))
        async with httpx.AsyncClient() as client:
            res = await _post_with_retry(WEBHOOK, client=client, payload={'content': 'x'})
    assert res.ok is False and res.message_id is None and bool(res) is False


async def test_notify_reports_returns_truthy_results_and_keeps_all_semantics():
    with respx.mock:
        respx.post(url__startswith=WEBHOOK).mock(return_value=httpx.Response(200, json={'id': '9'}))
        async with httpx.AsyncClient() as client:
            results = await notify_reports(WEBHOOK, [make_report('a'), make_report('b')], client=client, fmt='embed')
    assert len(results) == 2
    assert all(results)  # __bool__ → pipeline inchangé
    assert [r.message_id for r in results] == ['9', '9']



# --- review Opus : H1 (message_ids en format texte), M2 (égalité DeliveryResult) ---


@respx.mock
async def test_notify_reports_text_captures_all_message_ids(monkeypatch):
    """H1 : en format texte (le défaut), chaque chunk livré garde son id Discord (Q&A thread P1)."""
    import cybernews_agent.delivery.discord as d
    from cybernews_agent.export.report import Vulnerability as V

    monkeypatch.setattr(d.asyncio, 'sleep', _no_sleep)
    ids = iter(['111', '222', '333', '444', '555', '666'])
    respx.post(WEBHOOK).mock(side_effect=lambda req: httpx.Response(200, json={'id': next(ids)}))
    r = make_vuln_report()
    r.vulnerabilities = [V(identifier=f'CVE-2026-{8000+i}', severity='medium', description='x') for i in range(60)]
    n_msgs = len(d.build_text_messages(r))
    async with httpx.AsyncClient() as client:
        results = await d.notify_reports(WEBHOOK, [r], client=client, fmt='text')
    assert len(results) == 1 and bool(results[0]) is True
    assert results[0].message_ids == tuple(['111', '222', '333', '444', '555', '666'][:n_msgs])
    assert results[0].message_id == '111'


async def _no_sleep(_s):
    return None


def test_delivery_result_equality_and_hash():
    """M2 : l'égalité/hash viennent de la dataclass (l'ancien __eq__ cassait a == b et le contrat hash/eq)."""
    from cybernews_agent.delivery.discord import DeliveryResult

    a, b = DeliveryResult(True, ('1',)), DeliveryResult(True, ('1',))
    assert a == b and hash(a) == hash(b) and a in [b]
    assert DeliveryResult(True, ('1',)) != DeliveryResult(True, ('2',))
    assert all([a, b]) and not DeliveryResult(False)  # sémantique booléenne du pipeline inchangée


def test_text_format_patch_fallback_keeps_only_the_version_token():
    """N5 : la mitigation mono-CVE ne doit apporter que le token version/KB, pas la prose qui suit."""
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_vuln_report()
    r.vulnerabilities = r.vulnerabilities[1:2]
    r.vulnerabilities[0].patch = None
    r.mitigations = ['7.4.5 ou supérieur, puis redémarrer']
    row = build_text_messages(r)[0].split('```')[1].split('\n')[-2]
    assert row.rstrip(' |').endswith('7.4.5') and 'ou' not in row


@pytest.mark.parametrize('mitigation,expected', [('9.6p1, puis redémarrer', '9.6p1'), ('7.4.5-1 minimum', '7.4.5-1'),
                                                  ('KB5041585 (cumulative)', 'KB5041585')])
def test_text_format_patch_fallback_keeps_glued_version_suffixes(mitigation, expected):
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_vuln_report()
    r.vulnerabilities = r.vulnerabilities[1:2]
    r.vulnerabilities[0].patch = None
    r.mitigations = [mitigation]
    row = build_text_messages(r)[0].split('```')[1].split('\n')[-2]
    assert row.rstrip(' |').endswith(expected)


# ---------- DS-C lisible (maquette validée le 2026-11-06) ----------


def make_pwn_watch_report() -> FeedReport:
    from cybernews_agent.report_schema import Change
    from cybernews_agent.export.report import Vulnerability as V

    r = make_report()
    r.feed_name, r.period = 'pwn-watch', '2026-11-06'
    lxd, babelfish = ['LXD (module Go)'], ['Babelfish for PostgreSQL']
    r.vulnerabilities = [
        V(identifier='CVE-2026-48752', severity='critical', cvss=9.9, epss=0.01, affected=lxd,
          summary="Une image malveillante peut s'échapper vers l'hôte via un lien symbolique."),
        V(identifier='CVE-2026-48750', severity='critical', cvss=9.9, epss=0.01, affected=lxd,
          summary="Évasion vers l'hôte via une image au contenu piégé."),
        V(identifier='CVE-2026-119923', severity='high', affected=babelfish,
          summary='Corruption mémoire lors du traitement de certaines requêtes.', patch='Mettre à jour'),
        V(identifier='CVE-2026-119924', severity='high', affected=babelfish,
          summary='Même famille de faille que CVE-2026-119923.'),
    ]
    r.changes = [Change(kind='new', title=v.identifier, cve=v.identifier) for v in r.vulnerabilities]
    r.mitigations = ['Mettre à jour LXD et Babelfish']
    r.sources = ['https://pwn.watch/i/lxd-malicious-image-host-escape']
    r.digest = []
    return r


def test_text_format_matches_the_approved_mockup():
    from cybernews_agent.delivery.discord import build_text_messages

    expected = '\n'.join([
        '🛡️ **Veille CTI — pwn-watch** · 2026-11-06 · 4 CVE',
        '📊 Δ : 4 nouvelles',
        '',
        '```',
        '| CVE             | SEV  | CVSS | EPSS | KEV | PATCH |',
        '|-----------------|------|------|------|-----|-------|',
        '| CVE-2026-48752  | CRIT | 9.9  | 1%   | non | —     |',
        '| CVE-2026-48750  | CRIT | 9.9  | 1%   | non | —     |',
        '| CVE-2026-119923 | HIGH | —    | —    | non | —     |',  # prose dans patch → « — »
        '| CVE-2026-119924 | HIGH | —    | —    | non | —     |',
        '```',
        '',
        "• 🆕 **CVE-2026-48752** · LXD \\(module Go\\) — Une image malveillante peut s'échapper vers l'hôte via un lien symbolique.",
        "• 🆕 **CVE-2026-48750** · LXD \\(module Go\\) — Évasion vers l'hôte via une image au contenu piégé.",
        '• 🆕 **CVE-2026-119923** · Babelfish for PostgreSQL — Corruption mémoire lors du traitement de certaines requêtes.',
        '• 🆕 **CVE-2026-119924** · Babelfish for PostgreSQL — Même famille de faille que CVE-2026-119923.',
        '🔗 Source : [pwn.watch](https://pwn.watch/i/lxd-malicious-image-host-escape)',
    ])
    assert build_text_messages(make_pwn_watch_report()) == [expected]


def test_text_format_cuts_sentences_on_words_never_mid_word():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_pwn_watch_report()
    r.vulnerabilities = [V(
        identifier='CVE-2026-1', severity='high', affected=['github.com/canonical/lxd Go module avec un nom très long'],
        description="Évasion d'hôte LXD : un symlink de premier niveau dans une image malveillante permet d'écrire "
                    "hors du conteneur et de compromettre l'hôte. Deuxième phrase ignorée.",
    )]
    bullet = next(line for line in build_text_messages(r)[0].split('\n') if line.startswith('•'))
    product, sentence = bullet.split(' · ', 1)[1].split(' — ', 1)
    assert product.endswith('…') and not product[:-1].endswith(' ')
    assert sentence.endswith('…') and 'Deuxième phrase' not in sentence
    assert sentence[:-1].split()[-1] in "Évasion d'hôte LXD : un symlink de premier niveau dans une image malveillante permet d'écrire hors du conteneur et de compromettre l'hôte.".split()


def test_text_format_flags_exploitation_only_when_real():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_pwn_watch_report()
    r.vulnerabilities[0].exploited_in_wild = True
    r.vulnerabilities[1].kev_listed = True
    m = build_text_messages(r)[0]
    lines = [line for line in m.split('\n') if line.startswith('•')]
    assert lines[0].endswith('· 🔥 exploitée') and lines[1].endswith('· KEV')
    assert 'exploitation' not in m.lower() and 'observ' not in m.lower()


def test_text_format_delta_in_french_with_plurals():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.report_schema import Change

    r = make_pwn_watch_report()
    r.changes = [Change(kind='escalated', title='a', cve='CVE-2026-48752'),
                 Change(kind='updated', title='b', cve='CVE-2026-48750'),
                 Change(kind='updated', title='c', cve='CVE-2026-119923'),
                 Change(kind='new', title='d', cve='CVE-2026-119924')]
    assert '📊 Δ : 1 aggravée · 2 mises à jour · 1 nouvelle' in build_text_messages(r)[0]


def test_text_format_lists_each_distinct_source_once():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_pwn_watch_report()
    r.sources = ['https://a.example/1', 'https://www.b.example/2', 'https://a.example/1', 'javascript:alert(1)']
    m = build_text_messages(r)[0]
    assert m.endswith('🔗 Sources : [a.example](https://a.example/1) · [b.example](https://www.b.example/2)')
    assert m.count('[a.example]') == 1


async def test_text_messages_are_posted_without_link_previews():
    import respx

    from cybernews_agent.delivery.discord import notify_reports

    with respx.mock:
        route = respx.post(url__startswith='https://discord.com/api/webhooks/1/abc').mock(
            return_value=httpx.Response(200, json={'id': '1'}))
        async with httpx.AsyncClient() as client:
            await notify_reports('https://discord.com/api/webhooks/1/abc', [make_pwn_watch_report()],
                                 client=client, fmt='text')
            await notify_reports('https://discord.com/api/webhooks/1/abc', [make_pwn_watch_report()],
                                 client=client, fmt='embed')
    text_payload, embed_payload = (json.loads(c.request.content) for c in route.calls)
    assert text_payload['flags'] == 4  # SUPPRESS_EMBEDS : pas d'aperçu géant du site source
    assert 'flags' not in embed_payload  # le mode embed EST un embed : ne jamais le supprimer


def test_analyst_schema_documents_every_rendered_field():
    """Le modèle ne voit que le schéma : sans consigne, il écrit de la prose dans patch et « voir ci-dessus » dans affected."""
    from cybernews_agent.report_schema import Vulnerability

    props = Vulnerability.model_json_schema()['properties']
    for name in ('affected', 'patch', 'summary', 'description'):
        assert props[name].get('description'), name


# ---------- review #9 ----------


def test_text_format_heterogeneous_rows_keep_fences_balanced():
    """La largeur d'une ligne dépend de toutes les lignes : l'estimer sur la 1re débordait au-delà de ~32 CVE."""
    from cybernews_agent.delivery.discord import clen, build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_pwn_watch_report()
    r.vulnerabilities = [V(identifier='CVE-2026-1', severity='high')] + [
        V(identifier=f'GHSA-aaaa-bbbb-{i:04d}', severity='critical', cvss=9.8, epss=0.5, patch='KB5041585')
        for i in range(40)
    ]
    msgs = build_text_messages(r)
    assert all(clen(m) <= 2000 and m.count('```') % 2 == 0 for m in msgs)
    assert '| CVE' in msgs[0]  # l'en-tête ne part jamais seul
    assert sum(m.count('GHSA-aaaa-bbbb-') for m in msgs) == 40 + 14  # tableau exhaustif + puces (cap 15)


@pytest.mark.parametrize('text,expected', [
    ('Contournement possible via e.g. un proxy. Suite.', 'Contournement possible via e.g. un proxy.'),
    ('Corrigé en v1.2. Next une attaque plus longue encore.', 'Corrigé en v1.2. Next une attaque plus longue encore.'),
    ('Exécution de code à distance sans authentification. Deuxième phrase.', 'Exécution de code à distance sans authentification.'),
])
def test_bullet_sentence_does_not_stop_on_abbreviations(text, expected):
    from cybernews_agent.delivery.discord_text import sentence
    from cybernews_agent.export.report import Vulnerability as V

    assert sentence(V(identifier='CVE-1', severity='high', description=text)) == expected


def test_text_format_degenerate_fields():
    from cybernews_agent.delivery.discord import clen, build_text_messages
    from cybernews_agent.export.report import Vulnerability as V

    r = make_pwn_watch_report()
    r.vulnerabilities = [V(identifier='X' * 300, severity='high', affected=[''], summary='   ', description='Repli.')]
    r.sources = ['https://ok.example/a', 'https://long.example/' + 'a' * 3000]
    msgs = build_text_messages(r)
    bullet = next(line for line in msgs[0].split('\n') if line.startswith('•'))
    assert ' · ' not in bullet and bullet.endswith('— Repli.')  # pas de séparateur orphelin, repli sur la description
    assert clen(bullet) < 200  # identifiant borné
    assert 'long.example' not in ''.join(msgs) and '[ok.example]' in msgs[-1]  # URL géante écartée, pas coupée


def test_reviewers_see_summary_and_patch():
    """Les reviewers et la boucle de correction travaillent sur render_markdown : sans ces champs, ils disparaissaient."""
    from cybernews_agent.export.report import render_markdown

    md = render_markdown(make_pwn_watch_report())
    assert "Résumé : Une image malveillante peut s'échapper" in md and 'Correctif : Mettre à jour' in md


def test_delta_with_only_resolved_changes():
    from cybernews_agent.delivery.discord import build_text_messages
    from cybernews_agent.report_schema import Change

    r = make_pwn_watch_report()
    r.changes = [Change(kind='resolved', title='x', cve='CVE-2026-1')]
    assert '📊 Δ : 1 résolue\n' in build_text_messages(r)[0]


def test_cvss_cell_is_bounded():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_pwn_watch_report()
    r.vulnerabilities[0].cvss = 9.9132345678901234
    assert '| 9.9  |' in build_text_messages(r)[0]


def test_sources_beyond_three_are_counted():
    from cybernews_agent.delivery.discord import build_text_messages

    r = make_pwn_watch_report()
    r.sources = [f'https://s{i}.example/' for i in range(5)]
    assert build_text_messages(r)[0].endswith('[s2.example](https://s2.example/) · +2')


def test_header_reflects_alert_kind():
    from cybernews_agent.delivery.discord import build_text_messages

    base = make_report()
    assert build_text_messages(base)[0].startswith('🛡️ **Veille CTI — t**')  # legacy inchangé à l'octet près
    for kind, marker in [('alert', '🚨 **ALERTE CTI — t**'), ('escalade', '⬆️ **ESCALADE CTI — t**'),
                         ('digest', '📰 **Digest CTI — t**')]:
        r = base.model_copy(update={'alert_kind': kind})
        assert build_text_messages(r)[0].startswith(marker)
    alert = base.model_copy(update={'alert_kind': 'alert'})
    assert 'hors périmètre' in build_text_messages(alert)[0]  # aucune CVE taguée → mention explicite
    assert 'hors périmètre' not in build_text_messages(base)[0]


def test_digest_renders_every_subject_across_messages():
    from cybernews_agent.delivery.discord import CONTENT_MAX, clen, build_text_messages
    from cybernews_agent.report_schema import FeedItemSummary

    base = make_report().model_copy(update={'alert_kind': 'digest'})
    rest = [FeedItemSummary(title=f'Sujet hors périmètre numéro {i}', link=f'https://x.test/{i}') for i in range(80)]
    no_cve = FeedItemSummary(title='Campagne de phishing sans CVE', link='https://x.test/phish')
    report = base.model_copy(update={'digest': rest, 'items': [no_cve]})
    msgs = build_text_messages(report)
    text = '\n'.join(msgs)
    assert all(f'numéro {i}' in text for i in range(80))        # rien n'est écarté
    assert 'Campagne de phishing sans CVE' in text              # élément sans CVE conservé malgré les CVE du rapport
    assert 'Autres sujets (80)' in text
    assert all(clen(m) <= CONTENT_MAX for m in msgs) and len(msgs) > 1
    legacy = build_text_messages(base.model_copy(update={'alert_kind': '', 'digest': rest}))
    assert any(m.startswith('🧾 Digest : ') or '🧾 Digest : ' in m for m in legacy)   # legacy inchangé


def test_priority_shown_on_cve_line_and_sorted_first():
    from cybernews_agent.delivery.discord import build_text_messages

    base = make_report()
    low = base.vulnerabilities[0].model_copy(update={'identifier': 'CVE-2026-0001'})
    high = base.vulnerabilities[0].model_copy(update={
        'identifier': 'CVE-2026-0002', 'priority': 'P1', 'fix_within': '24 h', 'layer': 'Réseau & front'})
    text = '\n'.join(build_text_messages(base.model_copy(update={'vulnerabilities': [low, high]})))
    assert '**P1** sous 24 h · Réseau & front' in text
    assert text.index('CVE-2026-0002') < text.index('CVE-2026-0001')        # P1 avant le reste
    plain = '\n'.join(build_text_messages(base))
    assert 'sous' not in plain or '**P' not in plain                         # sans carte : ligne inchangée

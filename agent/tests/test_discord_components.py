"""Format Discord « components » (Components V2), maquettes validées le 2026-11-08 :
alertes = une fiche par CVE (maquette 2), digest = tableau de bord silencieux (maquette 3)."""

import json
import re
from datetime import UTC, datetime

import httpx
import pytest
import respx

from cybernews_agent.delivery.discord_components import (
    MAX_COMPONENTS,
    TEXT_BUDGET,
    build_component_messages,
)
from cybernews_agent.report_schema import Change, FeedItemSummary
from cybernews_agent.export.report import Vulnerability as V
from test_discord import make_pwn_watch_report, make_report

TS = int(datetime(2026, 11, 5, 12, tzinfo=UTC).timestamp())
V2, SILENT = 1 << 15, 1 << 12
NVD = 'https://nvd.nist.gov/vuln/detail/'


def count(components: list[dict]) -> int:
    n = 0
    for c in components:
        n += 1 + count(c.get('components', []))
        if 'accessory' in c:
            n += 1
    return n


def texts(components: list[dict]) -> list[str]:
    out = []
    for c in components:
        if c['type'] == 10:
            out.append(c['content'])
        out += texts(c.get('components', []))
    return out


def text_size(payload: dict) -> int:
    return sum(len(t.encode('utf-16-le')) // 2 for t in texts(payload['components']))


def assert_within_limits(payloads: list[dict]) -> None:
    for p in payloads:
        assert p['flags'] & V2 and 'content' not in p and 'embeds' not in p
        assert count(p['components']) <= MAX_COMPONENTS
        assert text_size(p) <= TEXT_BUDGET


def card(accent: int, title: str, meta: str) -> dict:
    return {'type': 17, 'accent_color': accent, 'components': [
        {'type': 10, 'content': title}, {'type': 10, 'content': meta}]}


# ---------- alertes : une fiche par CVE (maquette 2) ----------


def test_alert_matches_the_approved_mockup():
    red, orange = 0xE5484D, 0xF76B15
    lxd, bf = 'LXD \\(module Go\\)', 'Babelfish for PostgreSQL'
    expected = [{'flags': V2, 'components': [
        {'type': 10, 'content': f'## 🛡️ Veille CTI — pwn-watch · 4 CVE\n-# <t:{TS}:f> · 📊 4 nouvelles · aucune exploitée'},
        card(red, f"### 🔴 🆕 CVE-2026-48752\n**{lxd}** — Une image malveillante peut s'échapper vers l'hôte via un lien symbolique.",
             f'-# Critique · CVSS 9.9 · EPSS 1% · correctif : non communiqué · [NVD]({NVD}CVE-2026-48752)'),
        card(red, f"### 🔴 🆕 CVE-2026-48750\n**{lxd}** — Évasion vers l'hôte via une image au contenu piégé.",
             f'-# Critique · CVSS 9.9 · EPSS 1% · correctif : non communiqué · [NVD]({NVD}CVE-2026-48750)'),
        card(orange, f'### 🟠 🆕 CVE-2026-119923\n**{bf}** — Corruption mémoire lors du traitement de certaines requêtes.',
             f'-# Élevée · CVSS — · EPSS — · correctif : non communiqué · [NVD]({NVD}CVE-2026-119923)'),
        card(orange, f'### 🟠 🆕 CVE-2026-119924\n**{bf}** — Même famille de faille que CVE-2026-119923.',
             f'-# Élevée · CVSS — · EPSS — · correctif : non communiqué · [NVD]({NVD}CVE-2026-119924)'),
        {'type': 1, 'components': [{'type': 2, 'style': 5, 'label': 'Source · pwn.watch',
                                    'url': 'https://pwn.watch/i/lxd-malicious-image-host-escape'}]},
    ]}]
    assert build_component_messages(make_pwn_watch_report()) == expected


def test_alert_flags_exploitation_perimeter_and_priority():
    r = make_pwn_watch_report()
    r.alert_kind = 'alert'
    r.vulnerabilities[2].exploited_in_wild = True
    r.vulnerabilities[3].kev_listed = True
    r.vulnerabilities[3].watch_tags = ['Babelfish']
    r.vulnerabilities[3].patch = '4.5.1 ou supérieur'
    r.vulnerabilities[3].priority, r.vulnerabilities[3].fix_within, r.vulnerabilities[3].layer = 'P1', '24 h', 'données'
    (payload,) = build_component_messages(r)
    header, first, second = payload['components'][:3]
    assert header['content'].startswith('## 🚨 ALERTE CTI — pwn-watch · 4 CVE')
    assert '🔥 1 exploitée · KEV 1' in header['content'] and '🎯 1 dans votre périmètre' in header['content']
    # P1 d'abord, puis l'exploitée ; une faille exploitée ou au KEV passe au rouge
    assert first['components'][0]['content'].startswith('### 🟠 🆕 🎯 CVE-2026-119924')
    assert first['accent_color'] == 0xE5484D
    meta = first['components'][1]['content']
    assert '· KEV ·' in meta and 'correctif : `4.5.1`' in meta and '**P1** sous 24 h · données' in meta
    assert second['components'][0]['content'].startswith('### 🟠 🆕 CVE-2026-119923')
    assert '🔥 exploitée' in second['components'][1]['content'] and second['accent_color'] == 0xE5484D


def test_alert_out_of_perimeter_is_said():
    r = make_pwn_watch_report()
    r.alert_kind = 'escalate'
    assert ' · hors périmètre' in build_component_messages(r)[0]['components'][0]['content']


def test_many_cves_stay_within_discord_limits_and_nothing_is_lost():
    r = make_pwn_watch_report()
    r.vulnerabilities = [
        V(identifier=f'CVE-2026-{9000 + i}', severity='high', cvss=8.1, affected=['Produit au nom assez long ' * 3],
          summary='Phrase de résumé assez longue pour remplir la fiche jusqu\'au bout des cent vingt caractères.')
        for i in range(60)
    ]
    payloads = build_component_messages(r)
    assert_within_limits(payloads)
    every = '\n'.join(t for p in payloads for t in texts(p['components']))
    assert all(f'CVE-2026-{9000 + i}' in every for i in range(60))
    cards = [c for p in payloads for c in p['components'] if c['type'] == 17]
    assert len(cards) == 15  # au-delà, une ligne par CVE (le message reste court, pas de rafale de 429)
    assert '### Autres CVE (45)' in every
    assert sum('## 🛡️ Veille CTI' in t for t in every.split('\n')) == 1  # en-tête une seule fois
    assert payloads[-1]['components'][-1]['type'] == 1  # sources en fin du dernier message


def test_untrusted_fields_are_escaped():
    r = make_pwn_watch_report()
    r.feed_name = '**flux**'
    r.vulnerabilities[0].affected = ['[clic](https://evil.example) **gras**']
    r.vulnerabilities[0].summary = '@everyone `code` <t:0:R>'
    r.sources = ['javascript:alert(1)', 'https://ok.example/a']
    payload = build_component_messages(r)[0]
    every = '\n'.join(texts(payload['components']))
    assert '\\*\\*flux\\*\\*' in every and '\\[clic\\]\\(evil.example\\)' in every and 'https://evil' not in every
    assert '\\`code\\`' in every
    assert [b['url'] for b in payload['components'][-1]['components']] == ['https://ok.example/a']


def test_report_without_cve_lists_its_items():
    r = make_report()
    r.vulnerabilities = []
    payload = build_component_messages(r)[0]
    every = '\n'.join(texts(payload['components']))
    assert '0 CVE' in every and '- CVE-2026-1 détaillée · [example.com](https://example.com/a)' in every


# ---------- digest : tableau de bord silencieux (maquette 3) ----------


def make_digest():
    r = make_pwn_watch_report()
    r.alert_kind, r.feed_name = 'digest', 'quotidien'
    r.vulnerabilities.append(V(identifier='CVE-2026-50110', severity='medium', affected=['Kubernetes'],
                               summary="Contournement d'admission via annotation forgée.", patch='1.33.4',
                               watch_tags=['Kubernetes']))
    r.changes = [Change(kind='updated', title='x', cve='CVE-2026-48750')]
    r.items = [FeedItemSummary(title='Campagne de phishing ciblant les DSI', link='https://news.example/p')]
    r.digest = [FeedItemSummary(title=f'Sujet secondaire {i}', link=f'https://news.example/{i}') for i in range(3)]
    return r


def test_digest_dashboard_layout():
    payloads = build_component_messages(make_digest())
    assert len(payloads) == 1
    (payload,) = payloads
    assert payload['flags'] == V2 | SILENT  # le digest ne réveille personne
    (box,) = payload['components']
    assert box['type'] == 17 and box['accent_color'] == 0x3E63DD
    t = texts([box])
    assert t[0] == f'# 📰 Digest CTI du <t:{TS}:D>'
    assert t[1] == '🔴 **2** critiques  ·  🟠 **2** élevées  ·  🟡 **1** moyenne  ·  🔥 **0** exploitée  ·  🎯 **1** périmètre  ·  🔄 **1** mise à jour'
    body = '\n'.join(t)
    order = [body.index(h) for h in ('### 🎯 Dans votre périmètre', '### 🔴 Critiques', '### 🟠 Élevées', '### 🧾 Autres sujets (4)')]
    assert order == sorted(order) and '### 🟡' not in body  # la seule moyenne est dans le périmètre : listée une fois
    assert f"- **Kubernetes** · [CVE-2026-50110]({NVD}CVE-2026-50110) — Contournement d'admission via annotation forgée. · `1.33.4`" in body
    assert f'- 🔄 **LXD \\(module Go\\)** · [CVE-2026-48750]({NVD}CVE-2026-48750)' in body
    assert '- Campagne de phishing ciblant les DSI · [news.example](https://news.example/p)' in body
    assert t[-1] == '-# 5 CVE · 4 autres sujets · 🧵 une question ? ouvre un fil sous ce message et mentionne le bot'


def test_long_digest_is_split_without_loss():
    r = make_digest()
    r.digest = [FeedItemSummary(title=f'Sujet secondaire numéro {i} ' + 'x' * 60, link=f'https://news.example/{i}')
                for i in range(150)]
    payloads = build_component_messages(r)
    assert len(payloads) > 1
    assert_within_limits(payloads)
    assert all(p['flags'] == V2 | SILENT for p in payloads)
    every = '\n'.join(t for p in payloads for t in texts(p['components']))
    assert all(f'numéro {i} ' in every for i in range(150))
    assert texts(payloads[1]['components'])[0] == f'-# 📰 Digest CTI du <t:{TS}:D> · suite (2/{len(payloads)})'


# ---------- livraison ----------


async def test_notify_reports_posts_component_messages():
    from cybernews_agent.delivery.discord import notify_reports

    with respx.mock:
        route = respx.post(url__startswith='https://discord.com/api/webhooks/1/abc').mock(
            return_value=httpx.Response(200, json={'id': '42'}))
        async with httpx.AsyncClient() as client:
            results = await notify_reports('https://discord.com/api/webhooks/1/abc',
                                           [make_pwn_watch_report(), make_digest()], client=client, fmt='components')
    assert [r.message_ids for r in results] == [('42',), ('42',)]  # ancrage du Q&A en fil
    sent = [json.loads(c.request.content) for c in route.calls]
    assert all(dict(c.request.url.params)['with_components'] == 'true' for c in route.calls)
    assert all(p['allowed_mentions'] == {'parse': []} and p['flags'] & V2 for p in sent)
    assert sent[0]['flags'] == V2 and sent[1]['flags'] == V2 | SILENT


def test_components_is_the_default_format():
    from cybernews_agent.config import Settings

    assert Settings(mistral_api_key='k').discord_format == 'components'
    assert Settings(mistral_api_key='k', discord_format='text').discord_format == 'text'


# ---------- review #16 ----------


def test_absurd_patch_token_cannot_overflow_a_card():
    r = make_pwn_watch_report()
    r.vulnerabilities[0].patch = '1.2.3' + 'a' * 4000
    payloads = build_component_messages(r)
    assert_within_limits(payloads)
    assert 'aaaa' * 20 not in '\n'.join(t for p in payloads for t in texts(p['components']))


def test_sources_get_their_own_message_when_the_last_one_is_full():
    r = make_pwn_watch_report()
    r.vulnerabilities = [V(identifier=f'CVE-2026-{7000 + i}', severity='high') for i in range(13)]
    r.sources = [f'https://s{i}.example/a' for i in range(3)]
    payloads = build_component_messages(r)
    assert_within_limits(payloads)
    assert payloads[-1]['components'][-1]['type'] == 1
    assert len(payloads[-1]['components'][-1]['components']) == 3


def test_long_compact_section_continues_with_its_heading():
    r = make_pwn_watch_report()
    r.vulnerabilities = [
        V(identifier=f'CVE-2026-{8000 + i}', severity='medium', affected=['Produit'],
          summary='Phrase de résumé suffisamment longue pour remplir plusieurs blocs de texte au fil des lignes.')
        for i in range(120)
    ]
    payloads = build_component_messages(r)
    assert_within_limits(payloads)
    every = '\n'.join(t for p in payloads for t in texts(p['components']))
    assert '### Autres CVE (105) (suite)' in every
    assert all(f'CVE-2026-{8000 + i}' in every for i in range(120))


def test_oversized_single_fields_are_bounded():
    r = make_pwn_watch_report()
    r.feed_name = 'x' * 10_000
    r.vulnerabilities[0].priority, r.vulnerabilities[0].layer, r.vulnerabilities[0].fix_within = ('#' * 5000,) * 3
    assert_within_limits(build_component_messages(r))
    r.alert_kind = 'digest'
    assert_within_limits(build_component_messages(r))


def test_source_buttons_respect_utf16_limits_and_distinct_hosts():
    r = make_pwn_watch_report()
    long_host = 'a' * 45
    r.sources = ['https://emoji.example/' + '😀' * 400,           # 822 unités UTF-16 : écartée
                 f'https://{long_host}.one.example/', f'https://{long_host}.two.example/',
                 'https://' + '😀' * 30 + '.example/']
    payload = build_component_messages(r)[-1]
    buttons = payload['components'][-1]['components']
    assert all(len(b['url'].encode('utf-16-le')) // 2 <= 512 for b in buttons)
    assert all(1 <= len(b['label'].encode('utf-16-le')) // 2 <= 80 for b in buttons)
    assert len(buttons) == 3  # deux hôtes au même préfixe restent deux sources


def test_digest_keeps_items_whose_cve_is_not_listed():
    r = make_digest()
    r.items.append(FeedItemSummary(title='CVE-2026-9999 exploitée en masse', link='https://news.example/x'))
    r.items.append(FeedItemSummary(title='Retour sur CVE-2026-48752', link='https://news.example/y'))
    every = '\n'.join(t for p in build_component_messages(r) for t in texts(p['components']))
    assert 'CVE-2026-9999 exploitée en masse' in every   # CVE absente des fiches : l'article ne disparaît pas
    assert 'Retour sur CVE-2026-48752' not in every      # CVE déjà détaillée plus haut : pas de doublon


def test_random_reports_always_fit():
    import random

    rng = random.Random(16)
    junk = ['#', '-# ', '> ', '😀', '**', '`', '\u202e', 'a' * 300, 'CVE-2026-1 ', '\n- ']
    for _ in range(150):
        r = make_pwn_watch_report()
        r.alert_kind = rng.choice(['', 'alert', 'escalate', 'digest'])
        r.feed_name = ''.join(rng.choices(junk, k=rng.randint(1, 40)))
        r.vulnerabilities = [
            V(identifier=f'CVE-2026-{i}' + ''.join(rng.choices(junk, k=rng.randint(0, 3))),
              severity=rng.choice(['critical', 'high', 'medium', 'low', 'unknown']),  # vocabulaire fermé
              cvss=rng.choice([None, 9.8]), epss=rng.choice([None, 0.5]), kev_listed=rng.random() < .2,
              affected=[''.join(rng.choices(junk, k=rng.randint(0, 20)))],
              summary=''.join(rng.choices(junk, k=rng.randint(0, 30))),
              patch=''.join(rng.choices(['1.2.3', 'a' * 500, 'KB1'], k=1)),
              priority=rng.choice(['', 'P1', 'P2', 'P3', 'P4']),  # vocabulaire fermé (Literal), le junk y est rejeté
              fix_within='24 h', layer=''.join(rng.choices(junk, k=3)))
            for i in range(rng.randint(0, 120))
        ]
        r.digest = [FeedItemSummary(title=''.join(rng.choices(junk, k=rng.randint(1, 15))), link='https://n.example/')
                    for _ in range(rng.randint(0, 120))]
        r.sources = [rng.choice(['https://s.example/', 'https://' + '😀' * 60 + '.x/', 'ftp://x', 'https://e.example/' + '😀' * 300])
                     for _ in range(rng.randint(0, 10))]
        payloads = build_component_messages(r)
        assert payloads
        assert_within_limits(payloads)
        every = '\n'.join(t for p in payloads for t in texts(p['components']))
        assert all(re.search(rf'CVE-2026-{i}(?!\d)', every) for i in range(len(r.vulnerabilities)))  # rien de perdu


# ---------- digest en fil : un fil par jour sous le premier message ----------

HOOK, THREADS = 'https://discord.com/api/webhooks/1/abc', 'https://discord.com/api/v10/channels/77/messages/1001/threads'


def _long_digest():
    r = make_digest()
    r.digest = [FeedItemSummary(title=f'Sujet numéro {i} ' + 'x' * 60, link=f'https://news.example/{i}') for i in range(150)]
    return r


async def _deliver(report, thread_status=201, **kw):
    from cybernews_agent.delivery.discord import notify_reports

    ids = iter(range(1001, 1100))
    with respx.mock:
        hook = respx.post(url__startswith=HOOK).mock(side_effect=lambda r: httpx.Response(200, json={'id': str(next(ids)), 'channel_id': '77'}))
        thread = respx.post(THREADS).mock(return_value=httpx.Response(thread_status, json={'id': '1001'}))
        async with httpx.AsyncClient() as client:
            results = await notify_reports(HOOK, [report], client=client, fmt='components', **kw)
    return results, hook.calls, thread.calls


async def test_a_digest_of_several_messages_continues_in_a_thread_under_the_first():
    results, posts, threads = await _deliver(_long_digest(), thread_token='bot-token')
    assert len(posts) > 2 and results[0].ok and results[0].message_ids[0] == '1001'
    assert 'thread_id' not in posts[0].request.url.params                          # le tableau de bord reste dans le salon
    assert all(c.request.url.params['thread_id'] == '1001' for c in posts[1:])     # la suite dans le fil (même id que le message)
    request = threads[0].request
    assert request.headers['Authorization'] == 'Bot bot-token'
    assert json.loads(request.content) == {'name': 'Digest du 5 novembre 2026', 'auto_archive_duration': 1440}


async def test_without_the_permission_the_digest_stays_in_the_channel():
    results, posts, threads = await _deliver(_long_digest(), thread_status=403, thread_token='bot-token')
    assert results[0].ok and len(threads) == 1
    assert all('thread_id' not in c.request.url.params for c in posts)


async def test_no_thread_for_a_single_message_an_alert_or_without_token():
    for report, kw in ((make_digest(), {'thread_token': 'bot-token'}), (make_pwn_watch_report(), {'thread_token': 'bot-token'}), (_long_digest(), {})):
        _results, posts, threads = await _deliver(report, **kw)
        assert len(threads) == 0 and all('thread_id' not in c.request.url.params for c in posts)


@pytest.mark.parametrize('patch, shown', [
    ('7.4.5', 'correctif : `7.4.5`'),
    ('KVM : 1.10.3+ (RM10/RM1/RM1V2/RM1PE/RM4PE), 1.8.7+ (RMQ1)', 'correctif : `1.10.3`'),   # la version est dans le texte
    ('Mettre à jour', 'correctif : non communiqué'),                                          # un conseil, pas une version
    ('', 'correctif : non communiqué'),
])
def test_a_patch_the_report_names_is_never_shown_as_not_communicated(patch, shown):
    from cybernews_agent.delivery.discord_components import _card
    from cybernews_agent.report_schema import Vulnerability

    assert shown in '\n'.join(texts([_card(Vulnerability(identifier='CVE-2026-1', severity='high', patch=patch), '', '')]))


def test_the_header_says_cve_only_when_they_are_cves():
    from cybernews_agent.delivery.discord_text import count_label
    from cybernews_agent.report_schema import Vulnerability

    cve, other = Vulnerability(identifier='CVE-2026-1', severity='high'), Vulnerability(identifier='GLINET-GOODCLOUD-2026-11', severity='high')
    assert count_label([cve, cve]) == '2 CVE' and count_label([]) == '0 CVE'
    assert count_label([cve, other]) == '2 vulnérabilités' and count_label([other]) == '1 vulnérabilité'

import httpx
import respx
from conftest import fake_models, make_settings, write_feeds

from cybernews_agent.pipeline import run_once
from cybernews_agent.store import Store

A_URL, B_URL = 'https://example.com/a-feed', 'https://example.com/b-feed'


def rss(*items: tuple[str, str, str]) -> bytes:
    body = ''.join(
        f'<item><title>{t}</title><link>{link}</link><guid>{link}</guid>'
        f'<pubDate>Wed, 05 Nov 2026 10:00:00 GMT</pubDate><description>{d}</description></item>'
        for t, link, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>{body}</channel></rss>'.encode()


CRIT = ('CVE-2026-1111 actively exploited in the wild in FooGate', 'https://x.test/crit', 'RCE exploited in the wild')
MINOR = ('CVE-2026-2222 minor flaw in Bar', 'https://x.test/minor', 'low impact bug')


def split_settings(tmp_path, feeds):
    s = make_settings(tmp_path, write_feeds(tmp_path, feeds))
    return s.model_copy(update={'delivery_mode': 'split'})


def queue_rows(settings):
    st = Store(settings.db_path)
    try:
        return st.queue_all()
    finally:
        st.close()


@respx.mock
async def test_split_critical_alerts_once_and_minor_is_queued(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT, MINOR)))
    settings = split_settings(tmp_path, {'a': A_URL})
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == 'alert'
    rows = queue_rows(settings)
    assert [r['item']['title'] for r in rows] == [MINOR[0]]          # le mineur attend le digest
    assert await run_once(settings, models=fake_models()) == []       # rien de nouveau → silence


@respx.mock
async def test_split_same_cve_in_two_feeds_alerts_once(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT)))
    respx.get(B_URL).mock(return_value=httpx.Response(200, content=rss(
        ('FooGate zero-day CVE-2026-1111 under attack', 'https://y.test/crit', 'exploited in the wild'))))
    settings = split_settings(tmp_path, {'a': A_URL, 'b': B_URL})
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1                                          # une seule alerte pour le sujet


@respx.mock
async def test_split_escalation_after_digest_is_a_single_escalade(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('CVE-2026-3333 flaw in Baz', 'https://x.test/baz1', 'some bug'))))
    settings = split_settings(tmp_path, {'a': A_URL})
    assert await run_once(settings, models=fake_models()) == []       # non critique : file
    st = Store(settings.db_path)
    subject_id = st.queue_all()[0]['subject_id']
    st.subject_mark_digested([subject_id])                            # simule le passage du digest
    st.close()
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('CVE-2026-3333 now actively exploited in the wild', 'https://x.test/baz2', 'exploited in the wild'))))
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == 'escalate'
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('Again CVE-2026-3333 exploited in the wild', 'https://x.test/baz3', 'exploited in the wild'))))
    assert await run_once(settings, models=fake_models()) == []       # déjà alerté : jamais deux fois


@respx.mock
async def test_split_failed_delivery_does_not_mark_alerted(tmp_path, monkeypatch):
    from cybernews_agent import pipeline
    from cybernews_agent.delivery.discord import DeliveryResult

    async def failing(*_a, **_k):
        return [DeliveryResult(False)]

    monkeypatch.setattr(pipeline, 'notify_reports', failing)
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT)))
    settings = split_settings(tmp_path, {'a': A_URL}).model_copy(
        update={'discord_webhook_url': 'https://discord.test/api/webhooks/1/x'})
    await run_once(settings, models=fake_models())
    st = Store(settings.db_path)
    sid = st.subject_resolve(['CVE-2026-1111'], 'title:x', 'T', (0, 0, 0))
    st.close()
    assert sid.alerted_at is None                                     # sera ré-alerté au cycle suivant


@respx.mock
async def test_legacy_mode_unchanged_no_queue(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT, MINOR)))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': A_URL}))  # delivery_mode = legacy
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == ''
    assert queue_rows(settings) == []


@respx.mock
async def test_split_zero_day_citing_an_already_alerted_cve_still_alerts(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT)))
    settings = split_settings(tmp_path, {'a': A_URL})
    assert len(await run_once(settings, models=fake_models())) == 1
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('New zero-day CVE-2026-9999 actively exploited, bypasses CVE-2026-1111 fix', 'https://x.test/zd',
         'exploited in the wild'))))
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind in ('alert', 'escalate', 'escalade')   # la nouvelle CVE n'est pas avalée
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('Recap mentions CVE-2026-1111 exploited in the wild again', 'https://x.test/recap', 'exploited in the wild'))))
    assert await run_once(settings, models=fake_models()) == []                       # que de l'ancien : silence


@respx.mock
async def test_split_recap_with_many_cves_does_not_merge_subjects(tmp_path):
    cves = ' '.join(f'CVE-2026-{7000 + i}' for i in range(8))
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        (f'Patch Tuesday recap {cves}', 'https://x.test/recap', 'bugs'),
        ('CVE-2026-7000 minor flaw in Qux', 'https://x.test/qux', 'bug'))))
    settings = split_settings(tmp_path, {'a': A_URL})
    await run_once(settings, models=fake_models())
    assert len({r['subject_id'] for r in queue_rows(settings)}) == 2                  # le récap ne soude pas CVE-7000


@respx.mock
async def test_split_alert_overflow_goes_to_digest_queue(tmp_path):
    items = [(f'CVE-2026-{6000 + i} actively exploited in the wild in Gate{i}', f'https://x.test/g{i}', 'exploited')
             for i in range(5)]
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(*items)))
    settings = split_settings(tmp_path, {'a': A_URL}).model_copy(update={'max_items_per_feed': 2})
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1
    assert len(queue_rows(settings)) == 3                                             # 2 alertés, 3 reportés au digest


# --- une alerte que l'analyse ne confirme pas part au digest ---

RUMOUR = ('AI model discovers 0-day vulnerabilities in a popular mobile OS', 'https://x.test/rumour',
          'The model has found and exploited zero-day flaws during testing, according to its system card')


def analyst_finding(vulns: list[dict]) -> dict:
    from pydantic_ai.models.test import TestModel
    from conftest import report_args

    return {**fake_models(), 'analyst': TestModel(custom_output_args={**report_args(), 'vulnerabilities': vulns})}


@respx.mock
async def test_an_alert_with_no_cve_no_confirmed_exploitation_and_no_perimeter_goes_to_the_digest(tmp_path):
    """Le mot « exploited » dans un résumé suffisait : une rumeur sur un test en laboratoire est partie en alerte à 4 h."""
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(RUMOUR)))
    settings = split_settings(tmp_path, {'a': A_URL})
    unknown = [{'identifier': 'unknown', 'severity': 'unknown', 'affected': ['OS mobile populaire'], 'exploited_in_wild': False}]
    assert await run_once(settings, models=analyst_finding(unknown)) == []           # pas d'alerte
    assert [r['item']['title'] for r in queue_rows(settings)] == [RUMOUR[0]]         # mais rien n'est perdu : digest de 8 h
    assert not list((settings.reports_dir / 'a').glob('*')) if (settings.reports_dir / 'a').exists() else True
    st = Store(settings.db_path)
    journal = st.decisions_search(feed='a')
    st.close()
    assert [(d['action'], d['code']) for d in journal] == [('reporté', 'alerte_non_confirmée')]
    assert await run_once(settings, models=analyst_finding(unknown)) == []           # déjà vu : pas de seconde analyse
    assert len(queue_rows(settings)) == 1


@respx.mock
async def test_a_flaw_without_cve_that_the_analysis_reports_as_exploited_still_alerts(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('Hackers exploit vendor cloud flaw to infect routers', 'https://x.test/routers', 'actively exploited in the wild'))))
    settings = split_settings(tmp_path, {'a': A_URL})
    found = [{'identifier': 'VENDOR-CLOUD-2026-11', 'severity': 'critical', 'affected': ['Routeurs X'], 'exploited_in_wild': True}]
    reports = await run_once(settings, models=analyst_finding(found))
    assert len(reports) == 1 and reports[0][0].alert_kind == 'alert' and queue_rows(settings) == []

import httpx
import respx
from test_pipeline import fake_models, make_settings, write_feeds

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
    assert len(reports) == 1 and reports[0][0].alert_kind == 'escalade'
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
        ('Again CVE-2026-3333 exploited in the wild', 'https://x.test/baz3', 'exploited in the wild'))))
    assert await run_once(settings, models=fake_models()) == []       # déjà alerté : jamais deux fois


@respx.mock
async def test_split_failed_delivery_does_not_mark_alerted(tmp_path, monkeypatch):
    from cybernews_agent import pipeline
    from cybernews_agent.discord import DeliveryResult

    async def failing(*_a, **_k):
        return [DeliveryResult(False)]

    monkeypatch.setattr(pipeline, 'notify_reports', failing)
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT)))
    settings = split_settings(tmp_path, {'a': A_URL}).model_copy(
        update={'discord_webhook_url': 'https://discord.test/api/webhooks/1/x'})
    await run_once(settings, models=fake_models())
    st = Store(settings.db_path)
    sid = st.subject_resolve(['CVE-2026-1111'], 'title:x', 'T', 'k0e0p0')
    st.close()
    assert sid.alerted_at is None                                     # sera ré-alerté au cycle suivant


@respx.mock
async def test_legacy_mode_unchanged_no_queue(tmp_path):
    respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(CRIT, MINOR)))
    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': A_URL}))  # delivery_mode = legacy
    reports = await run_once(settings, models=fake_models())
    assert len(reports) == 1 and reports[0][0].alert_kind == ''
    assert queue_rows(settings) == []

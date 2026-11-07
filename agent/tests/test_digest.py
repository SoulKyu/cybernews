import httpx
import respx
from test_pipeline import fake_models
from test_split_delivery import A_URL, B_URL, MINOR, rss, split_settings

from cybernews_agent.digest import run_digest
from cybernews_agent.pipeline import run_once
from cybernews_agent.store import Store

MINOR_B = ('Bar flaw CVE-2026-2222 reported', 'https://y.test/minor', 'low impact bug')  # même CVE, autre flux


async def seed_queue(tmp_path, items, items_b=None):
    feeds = {'a': A_URL} | ({'b': B_URL} if items_b else {})
    settings = split_settings(tmp_path, feeds)
    with respx.mock:
        respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(*items)))
        if items_b:
            respx.get(B_URL).mock(return_value=httpx.Response(200, content=rss(*items_b)))
        await run_once(settings, models=fake_models())
    return settings


async def test_digest_empty_queue_sends_nothing(tmp_path):
    settings = split_settings(tmp_path, {'a': A_URL})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is None
    st.close()


async def test_digest_publishes_once_and_clears_queue(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR])
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
        assert st.queue_all() == []
        assert st.subject_resolve(['CVE-2026-2222'], 'title:x', 'T', 'k0e0p0').digested_at is not None
        assert await run_digest(settings, st, client, fake_models()) is None   # deuxième passage : rien
    st.close()


async def test_digest_groups_same_subject_across_feeds(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR], [MINOR_B])
    st = Store(settings.db_path)
    assert len(st.queue_all()) == 2 and len({r['subject_id'] for r in st.queue_all()}) == 1
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
    reports = list((settings.reports_dir / 'quotidien').glob('*.json'))
    assert len(reports) == 1
    assert '"alert_kind": "digest"' in reports[0].read_text()
    st.close()


async def test_digest_caps_detailed_items(tmp_path):
    items = [(f'CVE-2026-{5000 + i} minor flaw {i}', f'https://x.test/{i}', 'bug') for i in range(40)]
    settings = (await seed_queue(tmp_path, items)).model_copy(update={'digest_max_items': 5})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
    data = next((settings.reports_dir / 'quotidien').glob('*.json')).read_text()
    assert data.count('"link": "https://x.test/') >= 35  # le reste figure en lignes de digest
    st.close()


async def test_digest_failed_delivery_keeps_queue(tmp_path, monkeypatch):
    from cybernews_agent import digest
    from cybernews_agent.discord import DeliveryResult

    async def failing(*_a, **_k):
        return [DeliveryResult(False)]

    monkeypatch.setattr(digest, 'notify_reports', failing)
    settings = (await seed_queue(tmp_path, [MINOR])).model_copy(
        update={'discord_webhook_url': 'https://discord.test/api/webhooks/1/x'})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is False
    assert len(st.queue_all()) == 1   # retenté au cycle suivant
    st.close()

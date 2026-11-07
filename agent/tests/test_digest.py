from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import respx
from test_pipeline import fake_models
from test_split_delivery import A_URL, B_URL, MINOR, rss, split_settings

from cybernews_agent.digest import digest_due, maybe_run_digest, run_digest
from cybernews_agent.pipeline import run_once
from cybernews_agent.store import Store

def digest_jsons(settings):
    return [p for p in (settings.reports_dir / 'quotidien').glob('*.json') if not p.name.endswith('.stix.json')]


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
    reports = digest_jsons(settings)
    assert len(reports) == 1
    assert '"alert_kind": "digest"' in reports[0].read_text()
    st.close()


async def test_digest_caps_detailed_items(tmp_path):
    items = [(f'CVE-2026-{5000 + i} minor flaw {i}', f'https://x.test/{i}', 'bug') for i in range(40)]
    settings = (await seed_queue(tmp_path, items)).model_copy(update={'digest_max_items': 5})
    st = Store(settings.db_path)
    async with httpx.AsyncClient() as client:
        assert await run_digest(settings, st, client, fake_models()) is True
    data = digest_jsons(settings)[0].read_text()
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


PARIS = ZoneInfo('Europe/Paris')


def test_digest_due_rules():
    assert not digest_due(datetime(2026, 11, 7, 7, 59, tzinfo=PARIS), 8, None)        # trop tôt
    assert digest_due(datetime(2026, 11, 7, 8, 0, tzinfo=PARIS), 8, None)             # à l'heure
    assert digest_due(datetime(2026, 11, 7, 10, 30, tzinfo=PARIS), 8, '2026-11-06')   # pod arrêté à 08:00 : rattrapage
    assert not digest_due(datetime(2026, 11, 7, 23, 0, tzinfo=PARIS), 8, '2026-11-07')  # déjà fait aujourd'hui


async def test_maybe_run_digest_noop_in_legacy_mode(tmp_path):
    from test_pipeline import make_settings, write_feeds

    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': A_URL}))  # legacy
    assert await maybe_run_digest(settings, now=datetime(2026, 11, 7, 9, tzinfo=PARIS), models=fake_models()) is None


async def test_maybe_run_digest_runs_once_per_day(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR])
    now = datetime(2026, 11, 7, 9, 0, tzinfo=PARIS)
    assert await maybe_run_digest(settings, now=now, models=fake_models()) is True
    st = Store(settings.db_path)
    assert st.get_meta('last_digest_date') == '2026-11-07'
    st.close()
    assert await maybe_run_digest(settings, now=now, models=fake_models()) is None   # même jour : pas de second digest


async def test_maybe_run_digest_before_hour_does_nothing(tmp_path):
    settings = await seed_queue(tmp_path, [MINOR])
    assert await maybe_run_digest(settings, now=datetime(2026, 11, 7, 7, 0, tzinfo=PARIS), models=fake_models()) is None
    st = Store(settings.db_path)
    assert len(st.queue_all()) == 1
    st.close()


async def test_maybe_run_digest_empty_queue_still_marks_day(tmp_path):
    settings = split_settings(tmp_path, {'a': A_URL})
    now = datetime(2026, 11, 7, 9, tzinfo=PARIS)
    assert await maybe_run_digest(settings, now=now, models=fake_models()) is None
    st = Store(settings.db_path)
    assert st.get_meta('last_digest_date') == '2026-11-07'   # pas de réessai inutile jusqu'à demain
    st.close()

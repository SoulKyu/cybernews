import time

from cybernews_agent.config import FeedConfig
from cybernews_agent.feeds import FeedItem
from cybernews_agent.triage import dedup_key, normalize_title, rank, score_item

FEED = FeedConfig(name='t', url='https://x/rss', weight=1.0)


def item(title, link='https://x/a', ts=None):
    return FeedItem(title=title, link=link, guid=link, published='', summary='', published_ts=ts or time.time())


def test_score_kev_dominates():
    s = score_item(item('CVE-2026-1 RCE'), FEED, {'CVE-2026-1'}, {}, ['CVE-2026-1'])
    assert s.score >= 120
    s2 = score_item(item('nice weather article'), FEED, set(), {}, [])
    assert s2.score < 20


def test_score_keywords_and_weight():
    s = score_item(item('actively exploited 0-day ransomware'), FeedConfig(name='w', url='u', weight=2.0), set(), {}, [])
    assert s.score >= 60  # 4 keywords x10 x weight 2


def test_rank_orders_by_score():
    items = [
        score_item(item('boring'), FEED, set(), {}, []),
        score_item(item('CVE-2026-1 exploited'), FEED, {'CVE-2026-1'}, {}, ['CVE-2026-1']),
        score_item(item('mild cve mention'), FEED, set(), {}, ['CVE-2026-2']),
    ]
    ranked = rank(items)
    assert ranked[0].item.title.startswith('CVE-2026-1')


def test_dedup_key_cve_vs_title():
    a = item('CVE-2026-1 details', 'https://x/a')
    b = item('CVE-2026-1 details', 'https://y/other-link')  # même CVE, lien différent
    assert dedup_key(a, ['CVE-2026-1']) == dedup_key(b, ['CVE-2026-1'])
    c = item('Some News Title!', 'https://x/c')
    d = item('some news title', 'https://x/d')
    assert dedup_key(c, []) == dedup_key(d, [])
    assert normalize_title('Some News Title!') == 'some news title'

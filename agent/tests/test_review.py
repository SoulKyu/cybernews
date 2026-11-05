from datetime import UTC, datetime

import httpx
from pydantic_ai.models.test import TestModel

from cybernews_agent.agent import AnalystDeps
from cybernews_agent.config import Settings
from cybernews_agent.report import FeedReport
from cybernews_agent.review import build_reviewer, review_and_fix


def draft() -> FeedReport:
    return FeedReport(
        feed_name='t',
        generated_at=datetime(2026, 11, 5, 12, tzinfo=UTC),
        period='2026-11-05',
        items=[{'title': 'x', 'link': 'https://x', 'published': '', 'summary': ''}],
        vulnerabilities=[],
        attacker_perspective={'attack_chain': ['a'], 'mitre_attack_ttps': ['T1190'], 'prerequisites': [], 'iocs': []},
        mitigations=[],
        detection=[],
        sources=['https://x'],
    )


def report_args() -> dict:
    d = draft().model_dump(mode='json')
    return d


def verdict_args(approved: bool, model: str = 'm') -> dict:
    return {
        'reviewer_model': model,
        'approved': approved,
        'issues': [] if approved else ['fix cvss'],
        'suggestions': [],
        'reviewed_at': datetime(2026, 11, 5, 13, tzinfo=UTC).isoformat(),
    }


def make_settings(**kw) -> Settings:
    return Settings(mistral_api_key='k', **kw)


def make_deps(settings: Settings) -> AnalystDeps:
    return AnalystDeps(items=[], settings=settings, client=httpx.AsyncClient())


def test_reviewer_agent_typed():
    r = build_reviewer(TestModel(custom_output_args=verdict_args(True)))
    out = r.run_sync('review').output
    assert out.approved


async def test_review_and_fix_approves_in_order():
    settings = make_settings()
    reviewers = {
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True, 'zai-glm-5-3')),
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(True, 'deepseek-v4-1-flash-1017')),
    }
    report, reviews, _tokens = await review_and_fix(
        draft(),
        settings,
        analyst_model=TestModel(custom_output_args=report_args()),
        reviewer_models=reviewers,
        analyst_deps=make_deps(settings),
    )
    assert [v.reviewer_model for v in reviews] == ['zai-glm-5-3', 'deepseek-v4-1-flash-1017']
    assert all(v.approved for v in reviews)
    assert report.reviews == reviews
    assert report.feed_name == 't'


async def test_review_and_fix_correction_loop_terminates():
    settings = make_settings(review_max_iterations=2)
    reviewers = {
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(False)),
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(False)),
    }
    report, reviews, _tokens = await review_and_fix(
        draft(),
        settings,
        analyst_model=TestModel(custom_output_args=report_args()),
        reviewer_models=reviewers,
        analyst_deps=make_deps(settings),
    )
    # 2 iterations x 2 reviewers, bounded — never infinite
    assert len(reviews) == 2 * 2
    assert not any(v.approved for v in reviews)
    assert len(report.reviews) == 4


async def test_review_and_fix_mixed_verdicts():
    settings = make_settings(review_max_iterations=3)
    reviewers = {
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(False)),  # never approves
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(True)),
    }
    report, reviews, _tokens = await review_and_fix(
        draft(),
        settings,
        analyst_model=TestModel(custom_output_args=report_args()),
        reviewer_models=reviewers,
        analyst_deps=make_deps(settings),
    )
    # glm rejects every iteration -> loop runs to the max, deepseek approves each time
    assert len(reviews) == 2 * 3
    assert [v.approved for v in reviews] == [False, True] * 3


async def test_review_and_fix_missing_reviewer_model_raises():
    import pytest

    settings = make_settings()
    with pytest.raises(ValueError, match='no model instance'):
        await review_and_fix(
            draft(),
            settings,
            analyst_model=TestModel(custom_output_args=report_args()),
            reviewer_models={'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True))},  # deepseek missing
            analyst_deps=make_deps(settings),
        )

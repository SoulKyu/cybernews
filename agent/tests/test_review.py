from datetime import UTC, datetime

import httpx
from pydantic_ai.models.test import TestModel

from cybernews_agent.agent import AnalystDeps
from cybernews_agent.config import Settings
from cybernews_agent.report_schema import FeedReport
from cybernews_agent.export.review import build_reviewer, review_and_fix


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
    with pytest.raises(ValueError, match="pas d'instance dans reviewer_models"):
        await review_and_fix(
            draft(),
            settings,
            analyst_model=TestModel(custom_output_args=report_args()),
            reviewer_models={'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True))},  # deepseek missing
            analyst_deps=make_deps(settings),
        )


# --- relecture sur pièces : la source et les faits sous les yeux, seul un point bloquant relance une révision ---


def _capturing(verdicts: list[dict], seen: list[str]):
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    def fn(messages, info):
        seen.append('\n'.join(str(getattr(p, 'content', '')) for m in messages for p in m.parts) + '\n' + (info.instructions or ''))
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, verdicts.pop(0) if len(verdicts) > 1 else verdicts[0])])

    return FunctionModel(fn)


async def test_reviewers_get_the_source_and_the_facts_not_the_rendered_template():
    settings, seen = make_settings(reviewer_models='r1'), []
    await review_and_fix(draft(), settings, analyst_model=TestModel(custom_output_args=report_args()),
                         reviewer_models={'r1': _capturing([verdict_args(True)], seen)}, analyst_deps=make_deps(settings),
                         context='<source>ARTICLE LU PAR L\'ANALYSTE</source>\n<facts>CVE-2026-1 est au KEV</facts>')
    assert 'ARTICLE LU PAR L\'ANALYSTE' in seen[0] and 'CVE-2026-1 est au KEV' in seen[0]
    assert '"attack_chain"' in seen[0] and '# Rapport de veille' not in seen[0]
    assert 'cannot browse' in seen[0]                                   # le relecteur sait ce que l'analyste ne peut pas fournir


async def test_remarks_without_a_blocking_issue_do_not_trigger_a_revision():
    settings, seen = make_settings(reviewer_models='r1', review_max_iterations=3), []
    remark = {**verdict_args(False), 'issues': [], 'suggestions': ['préciser le mapping ATT&CK']}
    report, reviews, _ = await review_and_fix(draft(), settings, analyst_model=TestModel(custom_output_args=report_args()),
                                              reviewer_models={'r1': _capturing([remark], seen)}, analyst_deps=make_deps(settings))
    assert len(reviews) == 1 and reviews[0].approved and len(seen) == 1


async def test_a_revision_is_asked_to_fix_only_the_blocking_issues_and_to_leave_no_trace_of_the_review():
    settings, seen, asked = make_settings(reviewer_models='r1', review_max_iterations=2), [], []
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    def analyst(messages, info):
        asked.append('\n'.join(str(getattr(p, 'content', '')) for m in messages for p in m.parts))
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, report_args())])

    blocking = {**verdict_args(False), 'issues': ['exploited_in_wild=true alors que la source parle d\'un test en laboratoire']}
    _, reviews, _ = await review_and_fix(draft(), settings, analyst_model=FunctionModel(analyst),
                                         reviewer_models={'r1': _capturing([blocking, verdict_args(True)], seen)},
                                         analyst_deps=make_deps(settings), context='<source>S</source>')
    assert [v.approved for v in reviews] == [False, True] and len(asked) == 1
    assert 'test en laboratoire' in asked[0] and '<source>S</source>' in asked[0] and '"attack_chain"' in asked[0]
    assert 'never mention the review' in asked[0].lower()


async def test_a_reviewer_that_does_not_answer_in_time_does_not_hold_the_alert():
    """Mesuré : un relecteur au raisonnement maximal a mis 9 minutes par relecture un jour de charge, 28 minutes pour l'alerte."""
    import asyncio

    import pytest
    from pydantic_ai.models.function import FunctionModel

    async def hangs(messages, info):
        await asyncio.sleep(5)

    settings = make_settings(reviewer_models='slow,r1', review_timeout_s=0.05)
    report, reviews, _ = await review_and_fix(draft(), settings, analyst_model=TestModel(custom_output_args=report_args()),
                                              reviewer_models={'slow': FunctionModel(hangs), 'r1': TestModel(custom_output_args=verdict_args(True, 'r1'))},
                                              analyst_deps=make_deps(settings))
    assert [v.reviewer_model for v in reviews] == ['r1'] and reviews[0].approved
    asked = []

    async def hangs_once_asked(messages, info):
        asked.append(1)
        await asyncio.sleep(5)

    rejecting = {**verdict_args(False, 'r1')}
    settings = make_settings(reviewer_models='slow,r1', review_timeout_s=0.05, review_max_iterations=3)
    await review_and_fix(draft(), settings, analyst_model=TestModel(custom_output_args=report_args()),
                         reviewer_models={'slow': FunctionModel(hangs_once_asked), 'r1': TestModel(custom_output_args=rejecting)},
                         analyst_deps=make_deps(settings))
    assert len(asked) == 1                                               # attendu une fois par rapport, pas à chaque passe
    with pytest.raises(TimeoutError):                                    # aucun avis : on ne publie pas sans relecture
        await review_and_fix(draft(), make_settings(reviewer_models='slow', review_timeout_s=0.05), analyst_model=TestModel(custom_output_args=report_args()),
                             reviewer_models={'slow': FunctionModel(hangs)}, analyst_deps=make_deps(settings))

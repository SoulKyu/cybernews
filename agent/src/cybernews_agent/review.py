from datetime import datetime

from pydantic_ai import Agent
from pydantic_ai.models import Model

from .agent import AnalystDeps, build_analyst
from .config import Settings
from .report import FeedReport, ReviewVerdict, render_markdown

REVIEWER_PROMPT = """You are a senior security reviewer auditing a CTI report before publication.
Check: factual accuracy vs the sources, severity/CVSS sanity, completeness of the attacker-perspective
section (attack chain, ATT&CK TTPs, prerequisites, IoCs — it must stay high-level, never weaponized),
quality of mitigations/detection, and clarity.
Return a ReviewVerdict: approved=true only if the report is publishable as-is; otherwise approved=false
with concrete issues (and suggestions). Be strict but fair.
"""


def build_reviewer(model: Model) -> Agent[None, ReviewVerdict]:
    return Agent(model, output_type=ReviewVerdict, instructions=REVIEWER_PROMPT)


async def review_and_fix(
    draft: FeedReport,
    settings: Settings,
    *,
    analyst_model: Model,
    reviewer_models: dict[str, Model],
    analyst_deps: AnalystDeps,
) -> tuple[FeedReport, list[ReviewVerdict], int]:
    """Run reviewers in order (settings.reviewer_models); on rejection, the analyst revises the draft.

    Bounded by settings.review_max_iterations: the loop never revises after the last pass, so the
    published report always has verdicts covering its latest draft. Returns (report, verdicts, tokens).
    """
    if settings.review_max_iterations < 1:
        raise ValueError('review_max_iterations must be >= 1, otherwise reports are published unreviewed')
    analyst = build_analyst(analyst_model)
    current = draft
    verdicts: list[ReviewVerdict] = []
    tokens = 0
    history = None
    for iteration in range(settings.review_max_iterations):
        rejected: list[ReviewVerdict] = []
        for name in settings.reviewer_models:
            if name not in reviewer_models:
                raise ValueError(f'reviewer model {name!r} has no model instance in reviewer_models')
            reviewer = build_reviewer(reviewer_models[name])
            result = await reviewer.run(f'Review this report draft:\n\n{render_markdown(current)}')
            verdict = result.output
            verdict.reviewer_model = name  # pinned by code
            verdict.reviewed_at = datetime.now().astimezone()
            verdicts.append(verdict)
            tokens += result.usage.total_tokens
            if not verdict.approved:
                rejected.append(verdict)
        if not rejected or iteration == settings.review_max_iterations - 1:
            break  # approved, or no pass left to revise into
        issues = '\n'.join(f'- [{v.reviewer_model}] {i}' for v in rejected for i in v.issues)
        prompt = (
            'Reviewers rejected the draft. Fix every issue below and return a corrected FeedReport '
            f'(keep feed_name/period). Issues:\n{issues}\n\nCurrent draft:\n\n{render_markdown(current)}'
        )
        result = await analyst.run(prompt, deps=analyst_deps, message_history=history)
        tokens += result.usage.total_tokens
        current = result.output
        current.feed_name = draft.feed_name
        current.generated_at = draft.generated_at
        current.period = draft.period
        history = result.all_messages()
    current.reviews = verdicts
    return current, verdicts, tokens

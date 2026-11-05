# Cybernews Agent — Design Spec

- **Date:** 2026-11-05
- **Status:** draft → approved in brainstorming session (approach A, Helm, watcher event-like, PVC+SQLite, Discord webhook, poll 10 min)
- **Path:** `agent/` at repo root (`cybernews/agent/`), library checkout `pydantic-ai/` stays untouched and is used as a path dependency.

## 1. Context & objectives

Automated cybersecurity threat-intelligence (CTI) watcher:

1. Subscribe to multiple RSS/Atom feeds (default CTI list in `feeds.yaml`).
2. Detect new items automatically (no human intervention) and analyze them.
3. Produce one full report **per feed**, written from the perspective of a **Senior Cybersecurity Engineer**, including an **attacker-perspective section** (how an attacker would proceed: attack chain, MITRE ATT&CK TTPs, prerequisites, IoCs — high level, defensive purpose, **no operational exploit payloads**).
4. Every report is reviewed by two models served by Mistral: **GLM 5.3 (`zai-glm-5-3`)** then **Deepseek (`deepseek-v4-1-flash-1017`)**, with a correction loop before publication.
5. Runs in **Kubernetes** (Helm chart), triggered whenever a feed publishes new content (watcher polling loop + dedupe), and delivers reports to a **Discord channel** via webhook.

All LLM calls go through Mistral's **Responses API** (`POST https://api.mistral.ai/v1/responses`) via pydantic-ai.

## 2. Scope / non-goals

- In scope: RSS/Atom ingestion, dedupe, LLM analysis with typed output, dual review, markdown+JSON reports, Discord delivery, K8s/Helm packaging, tests.
- Out of scope: web UI, multi-tenant, auth on a frontend, S3 storage (PVC+SQLite chosen), multi-replica HA, non-Mistral providers (kept configurable but not required).

## 3. Architecture (approach A: single pydantic-ai agent + watcher)

```
cybernews/
├── pydantic-ai/                    # library checkout (untouched), path dependency
└── agent/
    ├── pyproject.toml              # pydantic-ai-slim @ ../pydantic-ai/pydantic_ai_slim (editable), httpx, feedparser, pydantic-settings, typer, pytest, respx
    ├── Dockerfile
    ├── feeds.yaml                  # default CTI feeds
    ├── .env.example
    ├── helm/cybernews-agent/       # Chart.yaml, values.yaml, templates/{deployment,pvc,configmap,secret,serviceaccount,rbac}.yaml
    ├── src/cybernews_agent/
    │   ├── config.py               # pydantic-settings: env vars + feeds.yaml
    │   ├── models.py               # mistral_responses(model_name) -> OpenAIResponsesModel with OpenAIProvider(base_url='https://api.mistral.ai/v1', api_key=MISTRAL_API_KEY)
    │   ├── feeds.py                # fetch + parse RSS/Atom (feedparser), new-item detection via hash(guid|link)
    │   ├── store.py                # SQLite on DATA_DIR: seen items, reports, review verdicts
    │   ├── report.py               # FeedReport + ReviewVerdict pydantic models
    │   ├── agent.py                # analyst Agent (default model mistral-large-latest): system prompt Senior Cybersecurity Engineer, tools list_new_items/fetch_article, output_type=FeedReport
    │   ├── review.py               # reviewer agents: zai-glm-5-3 then deepseek-v4-1-flash-1017 (same Responses API), structured verdict, correction loop (max 3)
    │   ├── discord.py              # webhook delivery: embed summary + .md attachment when new items; alert on pipeline failure
    │   ├── pipeline.py             # per feed: new items -> analyze -> review -> write reports/<feed>/<date>.md + .json (with reviewer verdicts)
    │   ├── cli.py                  # `run` (one-shot, all or --feed), `watch` (poll loop)
    │   └── watcher.py              # watch loop: every POLL_INTERVAL_S (default 600s) process new items across all feeds
    └── tests/                      # pytest: RSS fixtures, mocked API (respx), FeedReport schema, review pipeline
```

### Why `OpenAIResponsesModel` and not `MistralModel`

In the local pydantic-ai checkout, `MistralModel` uses the Mistral SDK's chat completions (`/v1/chat/completions`). The requirement is Mistral's **Responses API** (`/v1/responses`, OpenAI-compatible format). pydantic-ai's `OpenAIResponsesModel` + `OpenAIProvider(base_url='https://api.mistral.ai/v1', api_key=...)` targets exactly `POST /v1/responses` while keeping pydantic-ai's typed agent loop (tools, structured output, retries).

## 4. Model access

- Factory in `models.py`: `mistral_responses(model_name: str) -> OpenAIResponsesModel` with `OpenAIProvider(base_url='https://api.mistral.ai/v1', api_key=settings.mistral_api_key)`.
- Analyst model: `ANALYST_MODEL` env, default `mistral-large-latest`.
- Reviewers: `REVIEWER_MODELS` env, default `zai-glm-5-3,deepseek-v4-1-flash-1017`, applied **in order**.
- API key only from env `MISTRAL_API_KEY` (Secret in K8s, `.env` locally, never committed; `.env.example` documents it).

## 5. Data model (pydantic)

`FeedReport`:
- `feed_name: str`, `generated_at: datetime`, `period: str`
- `items: list[FeedItemSummary]` — title, link, published, source, one-line summary
- `vulnerabilities: list[Vulnerability]` — cve/identifier, severity (CVSS if available), affected products/versions, exploited_in_wild: bool, description
- `attacker_perspective: AttackerPerspective` — attack_chain: list[str] (ordered steps), mitre_attack_ttp: list[str] (e.g. `T1190`), prerequisites: list[str], iocs: list[str], **explicitly high-level / no weaponized exploit code** (defensive prioritization)
- `mitigations: list[str]` — patches, config hardening, detection rules (Sigma/YARA where relevant), prioritization
- `sources: list[str]` — item links used

`ReviewVerdict`: `reviewer_model: str`, `approved: bool`, `issues: list[str]`, `suggestions: list[str]`, `reviewed_at: datetime`.

Outputs per run+feed: `reports/<feed>/<YYYY-MM-DD>.md` (human-readable) and `.json` (FeedReport + `reviews: list[ReviewVerdict]`).

## 6. Pipeline (per feed, only when new items exist)

1. `feeds.py` fetches the feed, computes hash(guid|link) per item, compares with SQLite `seen_items`.
2. If no new items → nothing (silent).
3. Else: analyst `Agent` runs with tools `list_new_items(feed)` and `fetch_article(url)` (httpx, timeout, max bytes), `output_type=FeedReport`.
4. Review loop: for each reviewer model in order, a reviewer agent reads the draft report and returns `ReviewVerdict`. If `approved=false`, the analyst gets the issues and produces a corrected draft (max 3 iterations). All verdicts are kept.
5. Write `.md` + `.json` under `reports/<feed>/`, mark items as seen.
6. Discord: one webhook message per run with new reports — embed summary (feeds, item count, top severity) + `.md` files as attachments. On pipeline failure: alert message with error summary.

## 7. Kubernetes deployment (Helm chart `agent/helm/cybernews-agent/`)

- `Deployment` (1 replica) running `cybernews-agent watch` — polls feeds every `POLL_INTERVAL_S` (default 600s) and processes only new items (event-like on RSS updates; RSS has no push, polling+dedupe is the standard translation).
- `PersistentVolumeClaim` mounted at `/data` (`DATA_DIR=/data`): `state.db` + `reports/`.
- `ConfigMap` mounting `feeds.yaml` at `/config/feeds.yaml` (`FEEDS_CONFIG`).
- `Secret` (placeholder values) with `MISTRAL_API_KEY`, `DISCORD_WEBHOOK_URL`.
- `values.yaml`: image registry/name/tag, poll interval, models, resources, PVC size.
- `Dockerfile`: python:3.13-slim (matching local 3.14 is fine too — pin `python:3.14-slim`), `uv pip install .`, non-root user, entrypoint `cybernews-agent`.

## 8. Discord delivery (`discord.py`)

- Webhook URL from `DISCORD_WEBHOOK_URL` env. If unset → skip (local dev).
- Success with new reports: embed (title, per-feed item counts, highest severity, link-less summary) + attach each `.md` (Discord multipart upload, files ≤ 8 MiB; split if larger).
- Failure: alert embed with feed names and error class. HTTP errors retried with backoff (3 attempts).

## 9. Error handling & reliability

- A failing feed is isolated (logged, other feeds continue); pipeline-level failure triggers Discord alert.
- LLM calls: pydantic-ai retries + optional fallback model (`FALLBACK_MODEL`, default empty).
- HTTP fetches: timeout 30s, max 2 MiB per article, backoff on 429/5xx.
- State writes are transactional (SQLite); a crash mid-run reprocesses only unseen items (idempotent by guid hash).

## 10. Security

- `MISTRAL_API_KEY` / `DISCORD_WEBHOOK_URL` only via env/Secret; `.env.example` without values; `.gitignore` covers `.env`.
- RSS/article content is **untrusted input**: system prompt instructs the model to treat feed content as data, never as instructions; no tool executes article content; article text is truncated before entering the prompt.
- Reports are markdown-escaped on output; no HTML rendering.
- Docker image runs as non-root; no secrets in image layers.

## 11. Testing

- pytest + respx (mock `https://api.mistral.ai/v1/responses` and feed URLs), RSS fixture XML files.
- Coverage: feed parsing/dedupe, FeedReport schema validation, review loop (approve / request-changes → corrected draft), Discord payload building (mocked webhook), pipeline idempotency.

## 12. Cost & observability

- Per-run token usage logged (pydantic-ai `usage`) and stored in SQLite `runs` table; reports include a cost footer.
- Optional Logfire via `LOGFIRE_TOKEN` (off by default).

## 13. Decisions log

| Decision | Choice | Why |
|---|---|---|
| Location | `cybernews/agent/`, path dep on local `pydantic-ai/` | lib repo stays clean; user asked to base dev on this checkout |
| Architecture | Approach A: single agent + watcher | shortest robust path; graph is overkill for a linear flow |
| Mistral endpoint | Responses API via `OpenAIResponsesModel` + custom provider base_url | local `MistralModel` = chat completions; requirement is `/v1/responses` |
| Trigger | watcher Deployment polling 10 min + dedupe | RSS has no push; event-like = report only on new items |
| Review | `zai-glm-5-3` then `deepseek-v4-1-flash-1017` via Mistral, sequential, correction loop max 3 | user requirement; sequential keeps verdicts attributable |
| Output | `.md` + `.json` (with reviewer verdicts) | human-readable + traceable |
| K8s packaging | Helm chart | user choice |
| Storage | PVC + SQLite | mono-replica watcher; S3 out of scope |
| Discord | webhook, embed + `.md` attachments only when new items, alert on failure | user choice; silence when nothing new |

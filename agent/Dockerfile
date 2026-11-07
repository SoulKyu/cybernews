# Build context = this directory (agent/): docker build agent/
# The image uses pydantic-ai-slim from PyPI (pinned) — the local ../pydantic-ai checkout
# is a dev-only path dependency (tool.uv.sources), ignored here via --no-sources.
FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    REPORTS_DIR=/data/reports \
    FEEDS_CONFIG=/config/feeds.yaml \
    PATH="/app/.venv/bin:$PATH"

RUN pip install --no-cache-dir uv

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
# --no-sources: ignore the local path source, resolve pydantic-ai-slim[openai] from PyPI
RUN uv sync --no-dev --no-sources

COPY feeds.yaml /config/feeds.yaml
COPY architecture.yaml /config/architecture.yaml

RUN useradd -m -u 1000 cybernews \
    && mkdir -p /data /config /tmp \
    && chown -R 1000:1000 /data /tmp
USER 1000
WORKDIR /data

ENTRYPOINT ["cybernews-agent"]
CMD ["watch"]

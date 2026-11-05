FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    REPORTS_DIR=/data/reports \
    FEEDS_CONFIG=/config/feeds.yaml

RUN pip install --no-cache-dir uv

WORKDIR /app
# library checkout first (path dependency), then the agent package
COPY pydantic-ai/pydantic_ai_slim ./pydantic-ai/pydantic_ai_slim
COPY agent/pyproject.toml agent/uv.lock* ./agent/
COPY agent/src ./agent/src
RUN cd agent && uv sync --no-dev --locked 2>/dev/null || (cd agent && uv sync --no-dev) \
    && uv pip install --python /app/agent/.venv/bin/python ./agent

COPY agent/feeds.yaml /config/feeds.yaml

RUN useradd -m -u 1000 cybernews
USER 1000
WORKDIR /data

ENTRYPOINT ["/app/agent/.venv/bin/cybernews-agent"]
CMD ["watch"]

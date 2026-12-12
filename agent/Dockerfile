# Build context = this directory (agent/): docker build agent/
# Dépendances : requirements.txt, verrouillé avec hashes (pydantic-ai-slim depuis PyPI ; le checkout local
# ../pydantic-ai n'est qu'une dépendance de dev). Régénérer : voir l'en-tête de requirements.txt.
# Images de base épinglées par digest, tenues à jour par Dependabot.
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

FROM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY --from=uv /uv /usr/local/bin/uv
COPY requirements.txt /tmp/requirements.txt
# --require-hashes : un paquet altéré sur PyPI fait échouer le build ; --no-deps : rien hors du lock
RUN uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python --require-hashes --no-deps -r /tmp/requirements.txt

FROM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b
# correctifs de sécurité Debian publiés après la dernière reconstruction de l'image officielle (ex. zlib1g) ;
# le gate Trivy de la CI vérifie le résultat, le smoke test qu'elle démarre
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade --no-install-recommends \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
# pip (et ses dépendances vendorisées vulnérables) ne sert pas à l'exécution : retiré de l'image finale
RUN rm -rf /usr/local/lib/python3.14/site-packages/pip* /usr/local/lib/python3.14/ensurepip \
           /usr/local/bin/pip* \
    && ! python -c 'import pip' 2>/dev/null \
    && useradd --create-home --uid 1000 cybernews \
    && mkdir -p /data /config \
    && chown 1000:1000 /data

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:$PATH" \
    DATA_DIR=/data \
    REPORTS_DIR=/data/reports \
    FEEDS_CONFIG=/config/feeds.yaml

COPY --from=build /app/.venv /app/.venv
COPY src /app/src
COPY feeds.yaml /config/feeds.yaml
COPY architecture.yaml /config/architecture.yaml
# même commande qu'avant (kubectl exec … cybernews-agent whitelist list), sans installer le paquet
# (son build ferait tourner un backend non verrouillé)
RUN printf '#!/bin/sh\nexec python -m cybernews_agent.cli "$@"\n' > /usr/local/bin/cybernews-agent \
    && chmod 0755 /usr/local/bin/cybernews-agent

USER 1000
WORKDIR /data
ENTRYPOINT ["cybernews-agent"]
CMD ["watch"]

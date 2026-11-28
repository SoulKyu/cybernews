# Build context = this directory (library-agent/): docker build library-agent/
# Dépendances : requirements.txt, verrouillé avec hashes (pydantic-ai-slim depuis PyPI).
# Régénérer après toute modification de pyproject.toml :
#    uv pip compile pyproject.toml --generate-hashes --universal --python-version 3.14 -o requirements.txt
# Images de base épinglées par digest, tenues à jour par Dependabot (mêmes digests que cybernews-agent).
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY --from=uv /uv /usr/local/bin/uv
COPY requirements.txt /tmp/requirements.txt
# --require-hashes : un paquet altéré sur PyPI fait échouer le build ; --no-deps : rien hors du lock
RUN uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python --require-hashes --no-deps -r /tmp/requirements.txt

FROM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b
# correctifs de sécurité Debian publiés après la dernière reconstruction de l'image officielle ;
# le gate Trivy de la CI vérifie le résultat, le smoke test qu'elle démarre
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade --no-install-recommends \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
# pip ne sert pas à l'exécution : retiré de l'image finale
RUN rm -rf /usr/local/lib/python3.14/site-packages/pip* /usr/local/lib/python3.14/ensurepip \
           /usr/local/bin/pip* \
    && ! python -c 'import pip' 2>/dev/null \
    && useradd --create-home --uid 1000 library \
    && mkdir -p /data \
    && chown 1000:1000 /data

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:$PATH" \
    DATA_DIR=/data

COPY --from=build /app/.venv /app/.venv
COPY src /app/src
RUN printf '#!/bin/sh\nexec python -m library_agent.cli "$@"\n' > /usr/local/bin/library-agent \
    && chmod 0755 /usr/local/bin/library-agent

USER 1000
WORKDIR /data
ENTRYPOINT ["library-agent"]
CMD ["serve"]

"""Métriques Prometheus + heartbeat pour les sondes /healthz /livez (le serveur HTTP vit dans server.py)."""

import time

from prometheus_client import Counter, Gauge

MESSAGES = Counter('libraryagent_messages_total', 'Messages reçus par le chat', ['status'])  # ok|rate_limited|error
LOGINS = Counter('libraryagent_logins_total', 'Tentatives de connexion', ['status'])  # ok|bad_credentials|rate_limited|denied|upstream_error
LLM_TOKENS = Counter('libraryagent_llm_tokens_total', 'Tokens LLM consommés', ['model'])
LLM_ERRORS = Counter('libraryagent_llm_errors_total', 'Appels LLM en échec', ['status'])
AUDIT_ACTIONS = Counter('libraryagent_audit_actions_total', 'Actions mutantes auditées', ['action'])
HEARTBEAT = Gauge('libraryagent_heartbeat_timestamp', 'Dernière boucle de service OK (unix)')

_last_heartbeat: float = 0.0


def heartbeat() -> None:
    global _last_heartbeat
    _last_heartbeat = time.time()
    HEARTBEAT.set(_last_heartbeat)


def heartbeat_age() -> float:
    # jamais battu = considéré comme périmé (sinon /healthz répondrait 200 sur une boucle morte avant le 1er battement)
    return 1e9 if _last_heartbeat == 0.0 else time.time() - _last_heartbeat

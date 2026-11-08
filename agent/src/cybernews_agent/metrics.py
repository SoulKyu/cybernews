"""FR-D: observabilité — métriques Prometheus + endpoint /healthz (heartbeat du watcher)."""

import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest

log = logging.getLogger('cybernews.metrics')

CYCLES = Counter('cybernews_cycles_total', 'Cycles du watcher', ['status'])
FEED_LAST_SUCCESS = Gauge('cybernews_feed_last_success_timestamp', 'Dernier fetch OK du flux (unix)', ['feed'])
FEED_FAILURES = Gauge('cybernews_feed_consecutive_failures', 'Échecs consécutifs du flux', ['feed'])
ITEMS_NEW = Counter('cybernews_items_new_total', 'Nouveaux items RSS détectés', ['feed'])
LLM_TOKENS = Counter('cybernews_llm_tokens_total', 'Tokens LLM consommés', ['model'])
DISCORD_FAILURES = Counter('cybernews_discord_delivery_failures_total', 'Échecs de livraison Discord')
WHITELIST_HITS = Counter('cybernews_whitelist_hits_total', 'Vulnérabilités matchant la whitelist', ['tech'])
WHITELIST_STRICT_EMPTY = Counter('cybernews_whitelist_strict_empty_total', 'Flux sans rapport faute de match whitelist (mode strict)', ['feed'])
HEARTBEAT = Gauge('cybernews_watcher_heartbeat_timestamp', 'Dernier cycle terminé (unix)')
# Bot Discord (PR-B) — la liveness reste portée par HEARTBEAT seul : une panne gateway ne la touche pas
BOT_CONNECTED = Gauge('cybernews_bot_connected', 'Bot Discord connecté à la gateway (1/0)')
BOT_COMMANDS = Counter('cybernews_bot_commands_total', 'Commandes slash traitées', ['command', 'status'])
QA_QUESTIONS = Counter('cybernews_qa_questions_total', 'Questions Q&A en thread', ['status'])
QA_TOKENS = Counter('cybernews_qa_tokens_total', 'Tokens LLM consommés par le Q&A en thread')
ALERTS = Counter('cybernews_alerts_total', 'Alertes immédiates postées (livraison scindée)', ['kind'])
DIGEST_LAST_SUCCESS = Gauge('cybernews_digest_last_success_timestamp', 'Dernier digest livré (unix)')
DIGEST_ITEMS = Gauge('cybernews_digest_items', 'Éléments du dernier digest')
WHY_QUESTIONS = Counter('cybernews_why_questions_total', 'Questions /why', ['status'])
GATEWAY_DISCONNECTS = Counter('cybernews_gateway_disconnects_total', 'Déconnexions/crashs de la gateway Discord')

_servers: dict[int, ThreadingHTTPServer] = {}
_servers_lock = threading.Lock()
_poll_interval_s = 600.0  # défini par le watcher — /healthz devient 503 si le heartbeat vieillit
_last_heartbeat: float = 0.0  # 0 = jamais tourné → /healthz 503 tant que le 1er cycle n'a pas démarré


def set_poll_interval(seconds: float) -> None:
    global _poll_interval_s
    _poll_interval_s = seconds


def heartbeat() -> None:
    global _last_heartbeat
    _last_heartbeat = time.time()
    HEARTBEAT.set(_last_heartbeat)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == '/livez':
            code, body, ctype = 200, b'ok\n', 'text/plain'  # liveness process : toujours vivant
        elif self.path == '/healthz':
            # dead-man switch : 503 si le watcher n'a pas tourné depuis ~3x la cadence de poll
            age = time.time() - _last_heartbeat
            if age > 3 * _poll_interval_s:
                code, body, ctype = 503, f'stale heartbeat ({age:.0f}s)\n'.encode(), 'text/plain'
            else:
                code, body, ctype = 200, b'ok\n', 'text/plain'
        elif self.path == '/metrics':
            code, body, ctype = 200, generate_latest(), CONTENT_TYPE_LATEST
        else:
            code, body, ctype = 404, b'not found\n', 'text/plain'
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # silence
        pass


def start_metrics_server(port: int) -> None:
    """Démarre le serveur HTTP /metrics + /healthz + /livez en thread daemon. Idempotent par port,
    et un port occupé ne tue pas le watcher (on loggue et on continue sans métriques)."""
    with _servers_lock:
        if port in _servers:
            return
        try:
            server = ThreadingHTTPServer(('0.0.0.0', port), _Handler)
        except OSError as e:
            log.error('metrics server port %d indisponible: %s — on continue sans /metrics', port, e)
            return
        _servers[port] = server
        threading.Thread(target=server.serve_forever, daemon=True, name=f'metrics-http-{port}').start()
        log.info('metrics/healthz server on :%d', port)

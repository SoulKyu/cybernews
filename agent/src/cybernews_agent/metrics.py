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
HEARTBEAT = Gauge('cybernews_watcher_heartbeat_timestamp', 'Dernier cycle terminé (unix)')

_servers: dict[int, ThreadingHTTPServer] = {}


def heartbeat() -> None:
    HEARTBEAT.set(time.time())


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == '/healthz':
            body = b'ok\n'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
        elif self.path == '/metrics':
            body = generate_latest()
            self.send_response(200)
            self.send_header('Content-Type', CONTENT_TYPE_LATEST)
        else:
            body = b'not found\n'
            self.send_response(404)
            self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # silence
        pass


def start_metrics_server(port: int) -> None:
    """Démarre le serveur HTTP /metrics + /healthz en thread daemon. Idempotent par port."""
    if port in _servers:
        return
    server = ThreadingHTTPServer(('0.0.0.0', port), _Handler)
    _servers[port] = server
    threading.Thread(target=server.serve_forever, daemon=True, name=f'metrics-http-{port}').start()
    log.info('metrics/healthz server on :%d', port)

"""Serveur HTTP (stdlib) : webhook Messenger (GET verify + POST signé) + /metrics + /healthz + /livez.

Le serveur HTTP tourne dans un thread, démarré DANS la boucle asyncio (après app.loop) : aucun
événement n'est accepté avant que la boucle soit prête. Un POST valide rend 200 immédiatement
(Messenger exige < 20 s) puis traite l'événement en arrière-plan via run_coroutine_threadsafe.
"""

import asyncio
import json
import logging
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs

import httpx
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic_ai import Agent

from . import metrics as M
from .agent import AgentDeps, build_agent
from .arr import ArrClients
from .config import Settings
from .messenger import MsgEvent, RateLimiter, SendError, handle_verify, parse_events, reply_target, send_message, verify_signature
from .models import mistral_responses
from .store import Store

log = logging.getLogger('library_agent.server')

MAX_BODY_BYTES = 1_000_000


class App:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.store = Store(settings.db_path)
        self.client = httpx.AsyncClient(timeout=settings.fetch_timeout_s)
        self.clients = ArrClients.from_settings(settings, self.client)
        self.rate = RateLimiter(settings.user_cooldown_s, settings.global_per_minute)
        self.sem = asyncio.Semaphore(settings.max_concurrent)
        self.thread_locks: dict[str, asyncio.Lock] = {}
        self.loop: asyncio.AbstractEventLoop | None = None

    def lock_for(self, thread_id: str) -> asyncio.Lock:
        lock = self.thread_locks.get(thread_id)
        if lock is None:
            lock = self.thread_locks[thread_id] = asyncio.Lock()
            if len(self.thread_locks) > 1000:  # borne mémoire
                self.thread_locks = {k: v for k, v in self.thread_locks.items() if not v.locked()}
        return lock

    async def close(self) -> None:
        await self.client.aclose()
        self.store.close()

    # ---------- budget tokens/jour persisté (un crash ne remet pas le compteur à zéro) ----------

    def tokens_today(self) -> int:
        today = time.strftime('%Y-%m-%d')
        raw = self.store.get_meta(f'llm_tokens:{today}')
        return int(raw) if raw and raw.isdigit() else 0

    def add_tokens(self, n: int) -> None:
        today = time.strftime('%Y-%m-%d')
        self.store.set_meta(f'llm_tokens:{today}', str(self.tokens_today() + n))
        M.LLM_TOKENS.labels(model=self.settings.agent_model).inc(n)

    def audit(self, sender_id: str, action: str, detail: str) -> None:
        self.store.audit(sender_id, action, detail)
        M.AUDIT_ACTIONS.labels(action=action).inc()


def make_handler(app: App, webhook_path: str, schedule):
    """schedule(ev) planifie le traitement d'un événement sur la boucle asyncio (testable)."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # silence les logs d'accès
            log.debug(fmt, *args)

        def _send(self, status: int, body: bytes, ctype: str = 'text/plain; charset=utf-8') -> None:
            self.send_response(status)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path, _, query = self.path.partition('?')
            if path == webhook_path:
                params = {k: v[0] for k, v in parse_qs(query).items()}
                challenge = handle_verify(params, app.settings.messenger_verify_token)
                if challenge is not None:
                    self._send(200, challenge.encode())
                else:
                    M.WEBHOOK_BAD_SIG.inc()
                    self._send(403, b'verify failed')
            elif path == '/livez':
                self._send(200, b'ok')
            elif path == '/healthz':
                if M.heartbeat_age() < 120:
                    self._send(200, b'ok')
                else:
                    self._send(503, b'stale')
            elif path == '/metrics':
                self._send(200, generate_latest(), CONTENT_TYPE_LATEST)
            else:
                self._send(404, b'not found')

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split('?', 1)[0]
            if path != webhook_path:
                self._send(404, b'not found')
                return
            try:
                length = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                self._send(400, b'bad content-length')
                return
            if length < 0:
                self._send(400, b'negative content-length')
                return
            if length > MAX_BODY_BYTES:
                self._send(413, b'too large')
                return
            body = self.rfile.read(length)
            if not verify_signature(app.settings.messenger_app_secret, self.headers.get('X-Hub-Signature-256'), body):
                M.WEBHOOK_BAD_SIG.inc()
                log.warning('webhook: signature invalide (refusé) depuis %s', self.client_address[0])
                self._send(403, b'bad signature')
                return
            try:
                payload = json.loads(body)
                events = parse_events(payload)
            except Exception:
                M.MESSAGES.labels(status='malformed').inc()
                log.warning('webhook: payload signé mais illisible depuis %s', self.client_address[0])
                self._send(200, b'EVENT_RECEIVED')  # ACK quand même : Messenger sinon retente en boucle
                return
            if app.loop is None:  # ne devrait plus arriver (serveur démarré après la boucle), garde-fou
                M.MESSAGES.labels(status='not_ready').inc()
                self._send(503, b'not ready')
                return
            self._send(200, b'EVENT_RECEIVED')  # ACK immédiat : Messenger exige une réponse rapide
            for ev in events:
                schedule(ev)

    return _Handler


async def process_event(app: App, ev: MsgEvent) -> None:
    """Traite un message : dédup, allowlist, rate-limit, appel LLM avec historique, réponse Send API."""
    s = app.settings
    if not app.store.mark_mid(ev.mid):
        M.MESSAGES.labels(status='duplicate').inc()
        return
    if s.messenger_allowed_sender_ids and ev.sender_id not in s.messenger_allowed_sender_ids:
        M.MESSAGES.labels(status='denied').inc()
        app.audit(ev.sender_id, 'denied', ev.text[:300])
        log.info('sender %s non autorisé (allowlist)', ev.sender_id[:6])
        return
    if not app.rate.allow(ev.sender_id, time.time()):
        M.MESSAGES.labels(status='rate_limited').inc()
        return
    app.audit(ev.sender_id, 'message', ev.text[:300])
    async with app.sem, app.lock_for(ev.thread_id):  # un thread = un tour à la fois (historique cohérent)
        try:
            reply = await run_agent(app, ev)
        except Exception as e:
            log.warning('échec traitement message %s: %s', ev.mid, type(e).__name__)  # jamais str(e) (peut porter une URL/secret)
            M.MESSAGES.labels(status='error').inc()
            M.LLM_ERRORS.labels(status='exception').inc()
            reply = 'Erreur temporaire côté agent — réessaie dans un instant.'
        try:
            await send_message(app.client, s.messenger_graph_base_url, s.messenger_page_access_token,
                               reply_target(ev, s.messenger_page_id), reply, max_chars=s.max_reply_chars)
            M.MESSAGES.labels(status='ok').inc()
        except SendError as e:
            M.SEND_FAILURES.inc()
            M.MESSAGES.labels(status='send_failed').inc()
            log.warning('échec envoi réponse vers %s: %s', ev.thread_id[:6], e)  # SendError ne contient pas l'URL/token
        except Exception as e:
            M.SEND_FAILURES.inc()
            M.MESSAGES.labels(status='send_failed').inc()
            log.warning('échec envoi réponse vers %s: %s', ev.thread_id[:6], type(e).__name__)


async def run_agent(app: App, ev: MsgEvent) -> str:
    s = app.settings
    if s.max_tokens_per_day and app.tokens_today() >= s.max_tokens_per_day:
        return 'Budget de tokens atteint pour aujourd\'hui — réessaie demain.'
    if not s.mistral_api_key:
        return 'Agent non configuré (MISTRAL_API_KEY absent).'
    model = mistral_responses(s.agent_model, s)
    agent: Agent[AgentDeps, str] = build_agent(model)
    history = app.store.load_history(ev.thread_id)[-(s.context_turns * 2):] or None
    deps = AgentDeps(clients=app.clients, settings=s,
                     audit=lambda action, detail: app.audit(ev.sender_id, action, detail))
    async with asyncio.timeout(s.agent_timeout_s):
        result = await agent.run(ev.text, deps=deps, message_history=history)
    app.add_tokens(result.usage.total_tokens)
    app.store.save_history(ev.thread_id, result.all_messages())
    return result.output


async def _heartbeat_loop() -> None:
    while True:
        M.heartbeat()
        await asyncio.sleep(30)


async def _purge_loop(app: App) -> None:
    while True:
        await asyncio.sleep(3600)  # purge horaire, pas à chaque heartbeat
        app.store.purge(app.settings.history_retention_days, app.settings.audit_retention_days)


def serve(settings: Settings) -> None:
    """Point d'entrée : boucle asyncio (LLM) + serveur HTTP dans un thread, même port.

    Le serveur HTTP ne démarre qu'une fois la boucle asyncio en place : un webhook reçu avant
    recevra 503 (Messenger retente) au lieu d'un 200 suivi d'une perte silencieuse.
    SIGTERM (kubelet, stratégie Recreate) : on cesse d'accepter, on draine les événements en vol
    (déjà ACK 200 côté Messenger) avec un délai de grâce, puis on ferme proprement.
    """
    app = App(settings)
    in_flight: set[asyncio.Task] = set()

    def schedule(ev: MsgEvent) -> None:
        """Planifie sur la boucle asyncio en suivant la tâche (drain au SIGTERM)."""
        coro = process_event(app, ev)
        task = app.loop.create_task(coro) if app.loop is not None else None
        if task is not None:
            in_flight.add(task)
            task.add_done_callback(in_flight.discard)

    async def main() -> None:
        loop = asyncio.get_running_loop()
        app.loop = loop
        handler = make_handler(app, settings.webhook_path, schedule)
        server = ThreadingHTTPServer(('0.0.0.0', settings.http_port), handler)
        threading.Thread(target=server.serve_forever, name='http', daemon=True).start()
        log.info('webhook %s + /metrics + /healthz sur le port %d', settings.webhook_path, settings.http_port)
        M.heartbeat()  # 1er battement immédiat : /healthz ne ment pas avant la 1re boucle
        hb = asyncio.create_task(_heartbeat_loop())
        purge = asyncio.create_task(_purge_loop(app))
        stop = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, stop.set)
            except (NotImplementedError, RuntimeError):
                pass
        try:
            await stop.wait()
        finally:
            hb.cancel()
            purge.cancel()
            server.shutdown()  # cesse d'accepter de nouvelles requêtes
            if in_flight:
                log.info('shutdown: drain de %d événement(s) en vol (grâce 10 s)', len(in_flight))
                await asyncio.wait(set(in_flight), timeout=10)
            await app.close()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

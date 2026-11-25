"""Serveur HTTP (stdlib) : page de chat + API JSON (api/*) sous BASE_PATH, et /metrics + /healthz + /livez à la racine.

Le thread HTTP ne touche jamais à SQLite (la connexion appartient au thread de la boucle asyncio) :
il valide la requête (origine, type, taille), soumet une coroutine api_* à la boucle et attend son Reply.
Toute la logique (session, limites, audit, LLM) s'exécute donc sur la boucle, sans verrou.
"""

import asyncio
import hashlib
import json
import logging
import secrets
import signal
import threading
import time
from collections.abc import Callable, Coroutine
from concurrent.futures import CancelledError
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic_ai import Agent
from pydantic_ai.messages import TextPart, UserPromptPart

from . import followup
from . import metrics as M
from .agent import AgentDeps, ConversationState, build_agent, plain_words
from .arr import ArrClients
from .config import Settings
from .jellyfin import JellyfinError, verify_token
from .limits import RateLimiter
from .models import mistral_responses
from .store import Store

log = logging.getLogger('library_agent.server')

MAX_BODY_BYTES = 16_384
MAX_TEXT_CHARS = 4000
REPORT_PREFIX = 'Signalement : '  # message écrit par l'écran de signalement (static/app.js)
HISTORY_VIEW_MESSAGES = 40
STATIC_DIR = Path(__file__).parent / 'static'
STATIC_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.woff2': 'font/woff2',
}
SECURITY_HEADERS = {
    'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                               "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
}


def load_static() -> dict[str, tuple[bytes, str]]:
    """Fichiers servis, lus une fois au démarrage. La recherche se fait par clé exacte :
    aucun chemin n'est construit à partir de la requête."""
    return {f'/static/{p.name}': (p.read_bytes(), STATIC_TYPES[p.suffix])
            for p in sorted(STATIC_DIR.iterdir()) if p.suffix in STATIC_TYPES}


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Reply:
    status: int
    body: dict[str, Any]
    set_token: str | None = None  # nouveau jeton de session -> Set-Cookie
    clear_cookie: bool = False


class App:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.store = Store(settings.db_path)
        self.client = httpx.AsyncClient(timeout=settings.fetch_timeout_s)
        self.clients = ArrClients.from_settings(settings, self.client)
        self.rate = RateLimiter(settings.user_cooldown_s, settings.global_per_minute)
        # plafond global seul (cooldown 0) sur les échanges de jeton : pas de session avant, donc pas de clé par utilisateur
        self.sso_rate = RateLimiter(0, settings.global_per_minute)
        self.static = load_static()
        self.sem = asyncio.Semaphore(settings.max_concurrent)
        self.thread_locks: dict[str, asyncio.Lock] = {}
        # État de conversation par utilisateur (numéro de tour, actions en attente de confirmation, dernière recherche
        # manuelle). En mémoire : un redémarrage du pod annule les propositions en attente, ce qui est le bon défaut.
        self.states: dict[str, ConversationState] = {}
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


# ---------- logique de l'API (coroutines exécutées sur la boucle asyncio) ----------


def session_user(app: App, token: str | None) -> tuple[str, str] | None:
    """(user_id, user_name) d'une session valide. La liste d'accès est revérifiée à chaque requête :
    retirer un nom de ALLOWED_USERS coupe l'accès sans attendre l'expiration."""
    if not token:
        return None
    session = app.store.get_session(hash_token(token))
    if session is None:
        return None
    allowed = app.settings.allowed_users
    if allowed and session[1].lower() not in allowed:
        return None
    return session


async def api_sso(app: App, old_token: str | None, jellyfin_token: str) -> Reply:
    """Échange le jeton de Jellyfin web (lu par la page dans le stockage du navigateur) contre une session de l'agent.
    Le jeton Jellyfin n'est ni stocké ni loggué."""
    if old_token:  # une session par navigateur : celle du compte précédent ne survit pas à un changement d'utilisateur
        app.store.delete_session(hash_token(old_token))
    stale = bool(old_token)
    if not app.sso_rate.allow('sso', time.time()):
        M.LOGINS.labels(status='rate_limited').inc()
        return Reply(429, {'error': 'Doucement, attends quelques secondes avant de réessayer.'}, clear_cookie=stale)
    try:
        user = await verify_token(app.client, app.settings.jellyfin_url, jellyfin_token)
    except JellyfinError as e:
        log.warning('sso: Jellyfin indisponible (%s)', e)
        M.LOGINS.labels(status='upstream_error').inc()
        return Reply(503, {'error': 'Connexion impossible pour le moment. Réessaie dans un instant.'}, clear_cookie=stale)
    if user is None:
        M.LOGINS.labels(status='bad_credentials').inc()
        return Reply(401, {'error': 'Connecte-toi d’abord à LA TV.'}, clear_cookie=stale)
    allowed = app.settings.allowed_users
    if allowed and user.name.lower() not in allowed:
        M.LOGINS.labels(status='denied').inc()
        app.audit(user.name, 'denied', 'connexion hors liste')
        return Reply(403, {'error': 'Ton compte n’a pas accès à l’assistant. Demande à l’administrateur.'},
                     clear_cookie=stale)
    token = secrets.token_urlsafe(32)
    app.store.create_session(hash_token(token), user.id, user.name,
                             time.time() + app.settings.session_ttl_days * 86400)
    M.LOGINS.labels(status='ok').inc()
    app.audit(user.name, 'login', 'sso')
    return Reply(200, {'name': user.name, 'admin': user.admin}, set_token=token)


async def api_logout(app: App, token: str | None) -> Reply:
    if token:
        app.store.delete_session(hash_token(token))
    return Reply(200, {}, clear_cookie=True)


def history_view(messages: list) -> list[dict[str, str]]:
    """Historique pydantic-ai -> liste affichable : questions de l'utilisateur et textes de l'agent
    (les appels d'outils et leurs résultats ne sont pas montrés)."""
    out: list[dict[str, str]] = []
    for message in messages:
        for part in message.parts:
            if isinstance(part, UserPromptPart) and isinstance(part.content, str):
                out.append({'role': 'user', 'text': part.content})
            elif isinstance(part, TextPart) and part.content.strip():
                out.append({'role': 'agent', 'text': part.content})
    return out[-HISTORY_VIEW_MESSAGES:]


async def api_history(app: App, token: str | None) -> Reply:
    user = session_user(app, token)
    if user is None:
        return Reply(401, {'error': 'Session expirée.'}, clear_cookie=bool(token))
    return Reply(200, {'messages': history_view(app.store.load_history(f'jf:{user[0]}'))})


async def api_status(app: App, token: str | None) -> Reply:
    """Ce que l'agent fait en ce moment pour cet utilisateur (phrase de l'outil en cours), ou rien."""
    user = session_user(app, token)
    if user is None:
        return Reply(401, {'error': 'Session expirée.'}, clear_cookie=bool(token))
    state = app.states.get(f'jf:{user[0]}')
    return Reply(200, {'step': state.step if state is not None else None})


async def api_followups(app: App, token: str | None) -> Reply:
    """Où en sont les demandes de l'utilisateur. Ce qui est arrivé est annoncé une fois, puis oublié."""
    user = session_user(app, token)
    if user is None:
        return Reply(401, {'error': 'Session expirée.'}, clear_cookie=bool(token))
    rows = app.store.open_followups(f'jf:{user[0]}')
    states = await asyncio.gather(*(followup.progress(app.clients, row['ref'], row['created_at']) for row in rows),
                                  return_exceptions=True)
    items = []
    for row, state in zip(rows, states, strict=True):
        if isinstance(state, BaseException):  # application injoignable : on n'affirme rien sur cette demande
            log.warning('suivi: état illisible (%s)', type(state).__name__)
            continue
        if state[0] == followup.DONE:
            app.store.close_followup(row['id'])
        items.append({'label': row['label'], 'state': state[0], 'detail': state[1]})
    return Reply(200, {'items': items})


async def api_admin(app: App, jellyfin_token: str) -> Reply:
    """Vue de suivi, réservée aux administrateurs de Jellyfin. Le droit est redemandé à Jellyfin à chaque fois,
    avec le jeton de la session Jellyfin du navigateur : il n'est jamais mémorisé ici."""
    if not app.sso_rate.allow('admin', time.time()):  # même plafond global que /api/sso : vérification amont coûteuse
        return Reply(429, {'error': 'Doucement, attends quelques secondes avant de réessayer.'})
    try:
        user = await verify_token(app.client, app.settings.jellyfin_url, jellyfin_token)
    except JellyfinError:
        return Reply(503, {'error': 'Connexion impossible pour le moment. Réessaie dans un instant.'})
    if user is None or not user.admin:
        return Reply(403, {'error': 'Réservé à l’administrateur de LA TV.'})
    app.audit(user.name, 'admin_view', 'consultation du suivi')
    return Reply(200, app.store.admin_overview())


async def api_reset(app: App, token: str | None) -> Reply:
    """Efface la conversation de l'utilisateur : historique et action en attente. L'audit n'est pas touché."""
    user = session_user(app, token)
    if user is None:
        return Reply(401, {'error': 'Session expirée.'}, clear_cookie=bool(token))
    thread_id = f'jf:{user[0]}'
    async with app.lock_for(thread_id):  # après la réponse en cours, qui sinon réécrirait l'historique
        app.store.delete_history(thread_id)
        app.states.pop(thread_id, None)
    app.audit(user[1], 'reset', 'conversation effacée')
    return Reply(200, {})


async def api_chat(app: App, token: str | None, text: str) -> Reply:
    """Un message : session, rate-limit, appel LLM avec historique. La réponse part dans le corps HTTP."""
    user = session_user(app, token)
    if user is None:
        return Reply(401, {'error': 'Session expirée.'}, clear_cookie=bool(token))
    user_id, name = user
    text = text.strip()[:MAX_TEXT_CHARS]
    if not text:
        return Reply(400, {'error': 'Écris d’abord ta question.'})
    if not app.rate.allow(user_id, time.time()):
        M.MESSAGES.labels(status='rate_limited').inc()
        return Reply(429, {'error': 'Doucement, attends quelques secondes avant de renvoyer un message.'})
    app.audit(name, 'signalement' if text.startswith(REPORT_PREFIX) else 'message', text[:300])
    thread_id = f'jf:{user_id}'
    async with app.sem, app.lock_for(thread_id):  # un utilisateur = un tour à la fois (historique cohérent)
        try:
            reply = await run_agent(app, thread_id, name, text)
            M.MESSAGES.labels(status='ok').inc()
        except Exception as e:
            log.warning('échec traitement message de %s: %s', name, type(e).__name__)  # jamais str(e) (peut porter une URL/secret)
            M.MESSAGES.labels(status='error').inc()
            M.LLM_ERRORS.labels(status='exception').inc()
            reply = 'Erreur temporaire côté agent — réessaie dans un instant.'
    return Reply(200, {'reply': reply})


async def run_agent(app: App, thread_id: str, sender: str, text: str) -> str:
    s = app.settings
    if s.max_tokens_per_day and app.tokens_today() >= s.max_tokens_per_day:
        return 'Budget de tokens atteint pour aujourd\'hui — réessaie demain.'
    if not s.mistral_api_key:
        return 'Agent non configuré (MISTRAL_API_KEY absent).'
    model = mistral_responses(s.agent_model, s)
    agent: Agent[AgentDeps, str] = build_agent(model)
    history = app.store.load_history(thread_id)[-(s.context_turns * 2):] or None
    state = app.states.setdefault(thread_id, ConversationState(turn=0))
    state.turn += 1  # une action proposée à un tour ne peut être confirmée qu'au tour suivant (agent.py)
    deps = AgentDeps(clients=app.clients, settings=s, state=state,
                     audit=lambda action, detail: app.audit(sender, action, detail),
                     follow=lambda label, ref: app.store.add_followup(thread_id, sender, label, ref))
    try:
        async with asyncio.timeout(s.agent_timeout_s):
            result = await agent.run(text, deps=deps, message_history=history)
    finally:
        state.step = None  # plus rien en cours : la page revient à son message d'attente ordinaire
    app.add_tokens(result.usage.total_tokens)
    messages = result.all_messages()
    for part in messages[-1].parts if messages else []:
        if isinstance(part, TextPart):  # dans l'historique aussi : le modèle imite ce qu'il se relit dire
            part.content = plain_words(part.content)
    app.store.save_history(thread_id, messages)
    return plain_words(result.output)


# ---------- HTTP ----------


def make_handler(app: App, submit: Callable[[Coroutine[Any, Any, Reply]], Reply]):
    """submit(coro) exécute une coroutine api_* sur la boucle asyncio et rend son Reply (testable)."""
    s = app.settings
    base = s.base_path
    secure = s.public_origin.startswith('https://')
    # Sous un préfixe, Path=<préfixe> : le cookie n'est jamais envoyé à Jellyfin, servi à la même adresse.
    # __Host- exige Path=/ ; les deux préfixes exigent Secure (donc https).
    cookie_name = ('__Secure-la' if base else '__Host-la') if secure else 'la'
    cookie_attrs = f'Path={base or "/"}; HttpOnly; SameSite=Strict' + ('; Secure' if secure else '')

    def public_path(raw: str) -> str | None:
        """Chemin sans le préfixe public ; None hors du préfixe ; '' pour le préfixe sans barre finale."""
        if not base:
            return raw
        if raw == base:
            return ''
        return raw[len(base):] if raw.startswith(base + '/') else None

    class _Handler(BaseHTTPRequestHandler):
        timeout = 30  # un client muet ne garde pas un thread indéfiniment

        def log_message(self, fmt, *args):  # silence les logs d'accès
            log.debug(fmt, *args)

        def _send(self, status: int, body: bytes, ctype: str = 'text/plain; charset=utf-8',
                  headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            for key, value in {**SECURITY_HEADERS, **(headers or {})}.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, reply: Reply) -> None:
            headers = {'Cache-Control': 'no-store'}
            if reply.set_token:
                headers['Set-Cookie'] = (f'{cookie_name}={reply.set_token}; {cookie_attrs}; '
                                         f'Max-Age={s.session_ttl_days * 86400}')
            elif reply.clear_cookie:
                headers['Set-Cookie'] = f'{cookie_name}=; {cookie_attrs}; Max-Age=0'
            self._send(reply.status, json.dumps(reply.body).encode(), 'application/json', headers)

        def _token(self) -> str | None:
            try:
                morsel = SimpleCookie(self.headers.get('Cookie', '')).get(cookie_name)
            except CookieError:
                return None
            return morsel.value if morsel else None

        def _api(self, coro: Coroutine[Any, Any, Reply]) -> None:
            if app.loop is None:  # garde-fou : le serveur ne démarre qu'après la boucle
                coro.close()
                self._json(Reply(503, {'error': 'Service en cours de démarrage.'}))
                return
            try:
                reply = submit(coro)
            except TimeoutError:
                reply = Reply(504, {'error': 'Délai dépassé. Réessaie dans un instant.'})
            except CancelledError:  # arrêt du pod pendant l'attente
                reply = Reply(503, {'error': 'Redémarrage en cours. Réessaie dans un instant.'})
            except Exception as e:
                log.warning('api: échec interne (%s)', type(e).__name__)
                reply = Reply(500, {'error': 'Erreur interne.'})
            try:
                self._json(reply)
            except OSError:
                # Téléphone verrouillé ou autre appli pendant l'attente : la réponse est déjà dans l'historique,
                # la page la retrouve à son retour (app.js, recover).
                self.close_connection = True
                log.info('api: client parti avant la réponse')

        def do_GET(self) -> None:  # noqa: N802
            raw = self.path.split('?', 1)[0]
            # Sondes et métriques : à la racine (kubelet et Prometheus parlent au pod), jamais sous le préfixe public
            if raw == '/livez':
                self._send(200, b'ok')
                return
            if raw == '/healthz':
                if M.heartbeat_age() < 120:
                    self._send(200, b'ok')
                else:
                    self._send(503, b'stale')
                return
            if raw == '/metrics':
                self._send(200, generate_latest(), CONTENT_TYPE_LATEST)
                return
            path = public_path(raw)
            if path == '':  # /assistant -> /assistant/ : les liens de la page sont relatifs
                self._send(308, b'', headers={'Location': base + '/'})
                return
            if path == '/':
                path = '/static/index.html'
            if path in app.static:
                body, ctype = app.static[path]
                cache = 'no-store' if path.endswith('.html') else 'public, max-age=3600'
                self._send(200, body, ctype, {'Cache-Control': cache})
            elif path == '/api/history':
                self._api(api_history(app, self._token()))
            elif path == '/api/status':
                self._api(api_status(app, self._token()))
            elif path == '/api/followups':
                self._api(api_followups(app, self._token()))
            else:
                self._send(404, b'not found')

        def do_POST(self) -> None:  # noqa: N802
            path = public_path(self.path.split('?', 1)[0])
            if path not in ('/api/sso', '/api/chat', '/api/logout', '/api/reset', '/api/admin'):
                self._send(404, b'not found')
                return
            # Anti-CSRF : un autre site (ou un autre sous-domaine) ne peut ni forger Origin ni poster du JSON sans préflight
            if self.headers.get('Origin') != s.public_origin:
                self._json(Reply(403, {'error': 'Origine refusée.'}))
                return
            if not (self.headers.get('Content-Type') or '').startswith('application/json'):
                self._json(Reply(415, {'error': 'JSON attendu.'}))
                return
            try:
                length = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                length = -1
            if length < 0:
                self._json(Reply(400, {'error': 'Requête invalide.'}))
                return
            if length > MAX_BODY_BYTES:
                self._json(Reply(413, {'error': 'Message trop long.'}))
                return
            try:
                data = json.loads(self.rfile.read(length) or b'{}')
            except ValueError:
                data = None
            if not isinstance(data, dict):
                self._json(Reply(400, {'error': 'Requête invalide.'}))
                return
            if path in ('/api/sso', '/api/admin'):
                jellyfin_token = data.get('token')
                if not (isinstance(jellyfin_token, str) and 0 < len(jellyfin_token) <= 256):
                    self._json(Reply(400, {'error': 'Requête invalide.'}))
                    return
                self._api(api_sso(app, self._token(), jellyfin_token) if path == '/api/sso' else api_admin(app, jellyfin_token))
            elif path == '/api/chat':
                text = data.get('text')
                if not isinstance(text, str):
                    self._json(Reply(400, {'error': 'Requête invalide.'}))
                    return
                self._api(api_chat(app, self._token(), text))
            elif path == '/api/reset':
                self._api(api_reset(app, self._token()))
            else:
                self._api(api_logout(app, self._token()))

    return _Handler


async def _heartbeat_loop() -> None:
    while True:
        M.heartbeat()
        await asyncio.sleep(30)


async def _purge_loop(app: App) -> None:
    while True:
        await asyncio.sleep(3600)  # purge horaire, pas à chaque heartbeat
        app.store.purge(app.settings.history_retention_days, app.settings.audit_retention_days)


def serve(settings: Settings) -> None:
    """Point d'entrée : boucle asyncio (LLM, SQLite) + serveur HTTP dans des threads, même port.

    Le serveur HTTP ne démarre qu'une fois la boucle asyncio en place.
    SIGTERM (kubelet, stratégie Recreate) : on cesse d'accepter, on laisse 10 s aux réponses en cours,
    on annule le reste (le navigateur reçoit 503), puis on ferme proprement.
    """
    app = App(settings)
    in_flight: set = set()

    def submit(coro: Coroutine[Any, Any, Reply]) -> Reply:
        future = asyncio.run_coroutine_threadsafe(coro, app.loop)
        in_flight.add(future)
        future.add_done_callback(in_flight.discard)
        return future.result(timeout=settings.agent_timeout_s + 30)

    async def main() -> None:
        loop = asyncio.get_running_loop()
        app.loop = loop
        server = ThreadingHTTPServer(('0.0.0.0', settings.http_port), make_handler(app, submit))
        server.daemon_threads = False  # server_close() attend que les réponses en cours soient écrites
        threading.Thread(target=server.serve_forever, name='http', daemon=True).start()
        log.info('chat %s%s/ + /metrics + /healthz sur le port %d', settings.public_origin, settings.base_path,
                 settings.http_port)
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
            pending = list(in_flight)
            if pending:
                log.info('shutdown: %d requête(s) en cours (grâce 10 s)', len(pending))
                await asyncio.wait([asyncio.wrap_future(f) for f in pending], timeout=10)
                for future in pending:
                    future.cancel()
            await asyncio.to_thread(server.server_close)  # joint les threads HTTP (écriture des dernières réponses)
            await app.close()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

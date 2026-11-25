import asyncio
import contextlib
import http.client as http_client
import json
import socket
import sys
import threading
import time
from http.server import ThreadingHTTPServer

import pytest
from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, ToolCallPart, UserPromptPart

from library_agent import server as S
from library_agent.agent import ConversationState, PendingActions
from library_agent.config import Settings
from library_agent.jellyfin import JellyfinError, JellyfinUser

ORIGIN = 'http://test'
MARIE = JellyfinUser(id='id-1', name='Marie')


def make_app(tmp_path, **kw) -> S.App:
    s = Settings(
        mistral_api_key='k', public_origin=kw.pop('public_origin', ORIGIN),
        sonarr_api_key='s', radarr_api_key='r', prowlarr_api_key='p', jellyseerr_api_key='j',
        data_dir=tmp_path, **kw,
    )
    return S.App(s)


def fake_auth(result):
    """Remplace jellyfin.verify_token : rend `result` (ou le lève) et note les jetons reçus."""
    calls = []

    async def _verify(client, base_url, token):
        calls.append(token)
        if isinstance(result, Exception):
            raise result
        return result

    _verify.calls = calls
    return _verify


async def login(app, old_token=None) -> str:
    reply = await S.api_sso(app, old_token, 'jf-token')
    assert reply.status == 200, reply.body
    return reply.set_token


# ---------- logique de l'API (coroutines appelées directement) ----------


async def test_sso_creates_session_storing_only_the_hash(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    verify = fake_auth(MARIE)
    monkeypatch.setattr(S, 'verify_token', verify)
    reply = await S.api_sso(app, None, 'jf-token')
    assert reply.status == 200 and reply.body == {'name': 'Marie', 'admin': False} and len(reply.set_token) >= 43
    assert verify.calls == ['jf-token']
    rows = app.store.db.execute('SELECT * FROM sessions').fetchall()
    assert len(rows) == 1 and rows[0]['token_hash'] == S.hash_token(reply.set_token)
    stored = json.dumps([tuple(r) for r in rows])
    assert reply.set_token not in stored and 'jf-token' not in stored  # ni notre jeton ni celui de Jellyfin
    audit = app.store.db.execute('SELECT sender_id, action, detail FROM audit').fetchall()
    assert [tuple(r) for r in audit] == [('Marie', 'login', 'sso')]
    app.store.close()


async def test_sso_refused_token_opens_no_session(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(None))
    reply = await S.api_sso(app, None, 'jeton-perime')
    assert reply.status == 401 and reply.set_token is None
    assert app.store.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 0
    app.store.close()


async def test_sso_jellyfin_down_is_503(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(JellyfinError('ConnectError')))
    reply = await S.api_sso(app, None, 'jf-token')
    assert reply.status == 503 and reply.set_token is None and 'Réessaie' in reply.body['error']
    app.store.close()


async def test_sso_denied_by_allowlist(tmp_path, monkeypatch):
    app = make_app(tmp_path, allowed_users=['Paul'])
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    reply = await S.api_sso(app, None, 'jf-token')
    assert reply.status == 403 and reply.set_token is None
    assert app.store.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 0
    app.store.close()


async def test_sso_is_rate_limited_globally(tmp_path, monkeypatch):
    """/api/sso fait un appel amont par tentative : un plafond global le protège, sans bloquer les reconnexions légitimes."""
    app = make_app(tmp_path, global_per_minute=1)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    assert (await S.api_sso(app, None, 'jf-token')).status == 200
    limited = await S.api_sso(app, None, 'jf-token')
    assert limited.status == 429 and 'Doucement' in limited.body['error']
    assert app.store.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 1  # la tentative refusée n'ouvre rien
    app.store.close()


async def test_sso_replaces_the_previous_session_of_this_browser(tmp_path, monkeypatch):
    """Ordinateur partagé : Marie quitte Jellyfin, Paul s'y connecte. La session de Marie ne doit pas survivre."""
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    marie = await login(app)
    monkeypatch.setattr(S, 'verify_token', fake_auth(JellyfinUser(id='id-2', name='Paul')))
    paul = await login(app, old_token=marie)
    assert (await S.api_history(app, marie)).status == 401
    assert (await S.api_history(app, paul)).status == 200
    assert app.store.db.execute('SELECT user_name FROM sessions').fetchall()[0]['user_name'] == 'Paul'
    assert app.store.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 1
    # même quand le nouveau jeton Jellyfin est refusé, l'ancienne session est fermée et le cookie effacé
    monkeypatch.setattr(S, 'verify_token', fake_auth(None))
    reply = await S.api_sso(app, paul, 'jeton-perime')
    assert reply.status == 401 and reply.clear_cookie and (await S.api_history(app, paul)).status == 401
    app.store.close()


async def test_session_cut_when_removed_from_allowlist(tmp_path, monkeypatch):
    app = make_app(tmp_path, allowed_users=['MARIE'])  # insensible à la casse
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    assert (await S.api_history(app, token)).status == 200
    app.settings.allowed_users = ['paul']
    assert (await S.api_history(app, token)).status == 401
    assert (await S.api_chat(app, token, 'salut')).status == 401
    app.store.close()


async def test_expired_or_unknown_session_is_401_and_clears_cookie(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    app.store.db.execute('UPDATE sessions SET expires_at = ?', (time.time() - 1,))
    app.store.db.commit()
    for coro in (S.api_history(app, token), S.api_chat(app, token, 'salut'), S.api_history(app, 'jeton-invente')):
        reply = await coro
        assert reply.status == 401 and reply.clear_cookie
    assert (await S.api_history(app, None)).clear_cookie is False  # pas de cookie : rien à effacer
    app.store.close()


async def test_logout_deletes_session(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    reply = await S.api_logout(app, token)
    assert reply.status == 200 and reply.clear_cookie
    assert (await S.api_history(app, token)).status == 401
    assert (await S.api_logout(app, None)).status == 200  # sans session : toujours 200
    app.store.close()


async def test_chat_passes_identity_and_returns_reply(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    seen = []

    async def fake_run(a, thread_id, sender, text):
        seen.append((thread_id, sender, text))
        return 'réponse agent 🎬'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    token = await login(app)
    reply = await S.api_chat(app, token, '  pourquoi Dark ?  ')
    assert reply.status == 200 and reply.body == {'reply': 'réponse agent 🎬'}
    assert seen == [('jf:id-1', 'Marie', 'pourquoi Dark ?')]
    assert app.store.db.execute("SELECT detail FROM audit WHERE action='message'").fetchone()[0] == 'pourquoi Dark ?'
    app.store.close()


async def test_chat_rejects_empty_and_truncates_long_text(tmp_path, monkeypatch):
    app = make_app(tmp_path, user_cooldown_s=0)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    seen = []

    async def fake_run(a, thread_id, sender, text):
        seen.append(text)
        return 'ok'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    token = await login(app)
    assert (await S.api_chat(app, token, ' \n\t ')).status == 400
    assert (await S.api_chat(app, token, 'é' * 5000)).status == 200
    assert seen == ['é' * S.MAX_TEXT_CHARS]
    app.store.close()


async def test_chat_rate_limited_on_double_send(tmp_path, monkeypatch):
    app = make_app(tmp_path)  # cooldown 3 s par utilisateur
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))

    async def fake_run(a, thread_id, sender, text):
        return 'ok'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    token = await login(app)
    assert (await S.api_chat(app, token, 'un')).status == 200
    reply = await S.api_chat(app, token, 'deux')  # double clic, second onglet
    assert reply.status == 429 and 'attends' in reply.body['error']
    app.store.close()


async def test_chat_agent_failure_gives_friendly_reply(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))

    async def boom(a, thread_id, sender, text):
        raise RuntimeError('http://secret-url/?key=abc')

    monkeypatch.setattr(S, 'run_agent', boom)
    token = await login(app)
    reply = await S.api_chat(app, token, 'salut')
    assert reply.status == 200 and 'Erreur temporaire' in reply.body['reply'] and 'secret' not in reply.body['reply']
    app.store.close()


async def test_history_shows_questions_and_answers_only(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    assert (await S.api_history(app, token)).body == {'messages': []}
    app.store.save_history('jf:id-1', [
        ModelRequest(parts=[UserPromptPart('où est Dark ?')]),
        ModelResponse(parts=[ToolCallPart(tool_name='statut_serie', args={'titre': 'Dark'})]),
        ModelResponse(parts=[TextPart('Épisode 2 manquant.')]),
    ])
    app.store.save_history('jf:autre', [ModelRequest(parts=[UserPromptPart('secret de Paul')])])
    assert (await S.api_history(app, token)).body == {'messages': [
        {'role': 'user', 'text': 'où est Dark ?'}, {'role': 'agent', 'text': 'Épisode 2 manquant.'}]}
    app.store.close()


def test_history_view_keeps_the_last_messages():
    messages = [ModelRequest(parts=[UserPromptPart(f'q{i}')]) for i in range(S.HISTORY_VIEW_MESSAGES + 5)]
    view = S.history_view(messages)
    assert len(view) == S.HISTORY_VIEW_MESSAGES and view[-1]['text'] == f'q{S.HISTORY_VIEW_MESSAGES + 4}'


# ---------- HTTP (vrai serveur sur un port local, boucle asyncio dans un thread comme en production) ----------


@contextlib.contextmanager
def running(tmp_path, **kw):
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()

    def submit(coro):
        return asyncio.run_coroutine_threadsafe(coro, loop).result(10)

    async def _make():
        return make_app(tmp_path, **kw)

    async def _close():
        await app.close()

    app = submit(_make())  # Store ouvert dans le thread de la boucle, comme en production
    app.loop = loop
    httpd = ThreadingHTTPServer(('127.0.0.1', 0), S.make_handler(app, submit))
    app.unhandled = []  # exceptions sorties d'un handler HTTP (trace dans les logs en production)
    httpd.handle_error = lambda request, client_address: app.unhandled.append(sys.exc_info()[1])
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield app, httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()
        submit(_close())
        loop.call_soon_threadsafe(loop.stop)


@pytest.fixture()
def srv(tmp_path):
    with running(tmp_path) as ctx:
        yield ctx


def _req(port, method, path, body=None, headers=None):
    c = http_client.HTTPConnection('127.0.0.1', port, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data, r.headers


def _post(port, path, payload, cookie=None, origin=ORIGIN):
    headers = {'Content-Type': 'application/json'}
    if origin:
        headers['Origin'] = origin
    if cookie:
        headers['Cookie'] = cookie
    return _req(port, 'POST', path, json.dumps(payload).encode(), headers)


def test_health_metrics_404(srv):
    from library_agent import metrics as M
    _, port = srv
    assert _req(port, 'GET', '/livez')[0] == 200
    M._last_heartbeat = 0.0
    assert _req(port, 'GET', '/healthz')[0] == 503  # jamais de heartbeat = périmé
    M.heartbeat()
    assert _req(port, 'GET', '/healthz')[0] == 200
    status, body, _ = _req(port, 'GET', '/metrics')
    assert status == 200 and b'libraryagent_messages_total' in body and b'libraryagent_logins_total' in body
    assert _req(port, 'GET', '/nope')[0] == 404
    assert _req(port, 'POST', '/nope', b'{}')[0] == 404
    assert _req(port, 'POST', '/webhook', b'{}')[0] == 404  # l'ancien webhook n'existe plus


def test_index_and_static_with_security_headers(srv):
    _, port = srv
    status, body, headers = _req(port, 'GET', '/')
    assert status == 200 and b'<section id="chat"' in body and b'href="static/app.css"' in body
    assert headers['Content-Type'].startswith('text/html') and headers['Cache-Control'] == 'no-store'
    csp = headers['Content-Security-Policy']
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert 'unsafe' not in csp and 'data:' not in csp and '*' not in csp
    assert headers['X-Content-Type-Options'] == 'nosniff'
    status, _, headers = _req(port, 'GET', '/static/app.js?v=1')
    assert status == 200 and headers['Content-Type'].startswith('text/javascript')
    assert 'Content-Security-Policy' in headers
    for path in ['/static/', '/static/../config.py', '/static/%2e%2e/config.py', '/static/nope.css', '/index.html']:
        assert _req(port, 'GET', path)[0] == 404, path


def test_post_requires_exact_origin(srv):
    _, port = srv
    for origin in [None, 'http://evil.test', 'http://test.evil.net', 'null']:
        status, body, _ = _post(port, '/api/sso', {'token': 'jf-token'}, origin=origin)
        assert status == 403 and json.loads(body)['error'] == 'Origine refusée.', origin
        assert _post(port, '/api/logout', {}, origin=origin)[0] == 403


def test_post_requires_json_and_bounded_body(srv, monkeypatch):
    _, port = srv
    monkeypatch.setattr(S, 'verify_token', fake_auth(None))
    base = {'Origin': ORIGIN}
    form = {**base, 'Content-Type': 'application/x-www-form-urlencoded'}
    assert _req(port, 'POST', '/api/sso', b'token=jf-token', form)[0] == 415
    js = {**base, 'Content-Type': 'application/json'}
    assert _req(port, 'POST', '/api/sso', b'{pas du json', js)[0] == 400
    assert _req(port, 'POST', '/api/sso', b'[1, 2]', js)[0] == 400
    assert _req(port, 'POST', '/api/sso', b'\xff\xfe', js)[0] == 400
    assert _req(port, 'POST', '/api/chat', b'{"text": 5}', js)[0] == 400
    big = json.dumps({'text': 'x' * S.MAX_BODY_BYTES}).encode()
    assert _req(port, 'POST', '/api/chat', big, js)[0] == 413
    c = http_client.HTTPConnection('127.0.0.1', port, timeout=5)
    c.putrequest('POST', '/api/chat')
    for key, value in {**js, 'Content-Length': '-5'}.items():
        c.putheader(key, value)
    c.endheaders()
    r = c.getresponse(); r.read(); c.close()
    assert r.status == 400


@pytest.mark.parametrize('payload', [{}, {'token': ''}, {'token': ['x']}, {'token': 5}, {'token': 'x' * 257}])
def test_sso_validates_the_field_before_calling_jellyfin(srv, monkeypatch, payload):
    _, port = srv
    verify = fake_auth(MARIE)
    monkeypatch.setattr(S, 'verify_token', verify)
    assert _post(port, '/api/sso', payload)[0] == 400 and verify.calls == []


def test_sso_cookie_history_logout_roundtrip(srv, monkeypatch):
    app, port = srv
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    assert _req(port, 'GET', '/api/history')[0] == 401
    assert _req(port, 'GET', '/api/me')[0] == 404 and _post(port, '/api/login', {})[0] == 404  # routes retirées
    status, body, headers = _post(port, '/api/sso', {'token': 'jf-token'})
    assert status == 200 and json.loads(body) == {'name': 'Marie', 'admin': False} and headers['Cache-Control'] == 'no-store'
    cookie = headers['Set-Cookie']
    assert cookie.startswith('la=') and 'HttpOnly' in cookie and 'SameSite=Strict' in cookie and 'Path=/;' in cookie
    assert f'Max-Age={30 * 86400}' in cookie and 'Secure' not in cookie  # origine http de test
    pair = cookie.split(';')[0]
    status, body, _ = _req(port, 'GET', '/api/history', headers={'Cookie': f'autre=1; {pair}'})
    assert status == 200 and json.loads(body) == {'messages': []}
    assert _req(port, 'GET', '/api/history', headers={'Cookie': 'la=faux; =; ;;'})[0] == 401  # cookie cassé ou inconnu
    # une nouvelle connexion du même navigateur remplace la session précédente
    pair2 = _post(port, '/api/sso', {'token': 'jf-token'}, cookie=pair)[2]['Set-Cookie'].split(';')[0]
    assert pair2 != pair and _req(port, 'GET', '/api/history', headers={'Cookie': pair})[0] == 401
    status, _, headers = _post(port, '/api/logout', {}, cookie=pair2)
    assert status == 200 and headers['Set-Cookie'].startswith('la=;') and 'Max-Age=0' in headers['Set-Cookie']
    assert _req(port, 'GET', '/api/history', headers={'Cookie': pair2})[0] == 401


def test_chat_over_http_returns_utf8_json(srv, monkeypatch):
    _, port = srv
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))

    async def fake_run(a, thread_id, sender, text):
        return f'tu as dit « {text} » 🎬'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    pair = _post(port, '/api/sso', {'token': 'jf-token'})[2]['Set-Cookie'].split(';')[0]
    assert _post(port, '/api/chat', {'text': 'salut'})[0] == 401  # sans cookie
    status, body, headers = _post(port, '/api/chat', {'text': 'où est l’épisode ?'}, cookie=pair)
    assert status == 200 and headers['Content-Type'] == 'application/json'
    assert json.loads(body) == {'reply': 'tu as dit « où est l’épisode ? » 🎬'}


def test_secure_cookie_on_https_origin(tmp_path, monkeypatch):
    origin = 'https://assistant.example.test'
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    with running(tmp_path, public_origin=origin) as (_, port):
        cookie = _post(port, '/api/sso', {'token': 'jf-token'}, origin=origin)[2]['Set-Cookie']
        assert cookie.startswith('__Host-la=') and 'Secure' in cookie and 'Path=/;' in cookie and 'Domain' not in cookie
        assert _post(port, '/api/sso', {'token': 'jf-token'}, origin=ORIGIN)[0] == 403


def test_served_under_a_base_path_next_to_jellyfin(tmp_path, monkeypatch):
    """Même adresse que Jellyfin web : tout ce qui est public vit sous /assistant, rien d'autre ne répond."""
    origin = 'https://jellyfin.example.test'
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    with running(tmp_path, public_origin=origin, base_path='/assistant') as (_, port):
        status, _, headers = _req(port, 'GET', '/assistant')
        assert status == 308 and headers['Location'] == '/assistant/'  # sans la barre, les liens relatifs casseraient
        status, body, headers = _req(port, 'GET', '/assistant/')
        assert status == 200 and b'<section id="chat"' in body and 'Content-Security-Policy' in headers
        assert _req(port, 'GET', '/assistant/static/app.js')[0] == 200
        for path in ['/', '/static/app.js', '/api/history', '/assistantx/', '/assistant/metrics', '/assistant/livez',
                     '/web/index.html']:
            assert _req(port, 'GET', path)[0] == 404, path
        assert _post(port, '/api/sso', {'token': 'jf-token'}, origin=origin)[0] == 404
        # sondes et métriques : à la racine, pour kubelet et Prometheus qui parlent au pod directement
        assert _req(port, 'GET', '/livez')[0] == 200 and _req(port, 'GET', '/metrics')[0] == 200
        cookie = _post(port, '/assistant/api/sso', {'token': 'jf-token'}, origin=origin)[2]['Set-Cookie']
        # Path=/assistant : le cookie n'est jamais envoyé à Jellyfin ; __Host- exigerait Path=/
        assert cookie.startswith('__Secure-la=') and 'Path=/assistant;' in cookie and 'Secure' in cookie
        pair = cookie.split(';')[0]
        assert _req(port, 'GET', '/assistant/api/history', headers={'Cookie': pair})[0] == 200
        status, _, headers = _post(port, '/assistant/api/logout', {}, cookie=pair, origin=origin)
        assert status == 200 and headers['Set-Cookie'].startswith('__Secure-la=;') and 'Path=/assistant;' in headers['Set-Cookie']


def test_internal_failure_is_a_json_500_without_details(srv, monkeypatch):
    _, port = srv

    async def boom(client, base_url, token):
        raise RuntimeError('détail interne')

    monkeypatch.setattr(S, 'verify_token', boom)
    status, body, _ = _post(port, '/api/sso', {'token': 'jf-token'})
    assert status == 500 and json.loads(body) == {'error': 'Erreur interne.'}


def test_client_gone_before_the_reply_is_not_an_error(srv, monkeypatch, caplog):
    """Téléphone verrouillé ou autre appli pendant l'attente : la réponse reste dans l'historique, sans trace d'erreur."""
    app, port = srv
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    finished = threading.Event()

    async def slow_run(a, thread_id, sender, text):
        await asyncio.sleep(0.4)
        finished.set()
        return 'x' * 200_000  # assez gros pour que l'écriture échoue sur une connexion fermée

    monkeypatch.setattr(S, 'run_agent', slow_run)
    pair = _post(port, '/api/sso', {'token': 'jf-token'})[2]['Set-Cookie'].split(';')[0]
    body = json.dumps({'text': 'salut'}).encode()
    sock = socket.create_connection(('127.0.0.1', port))
    sock.sendall(b'POST /api/chat HTTP/1.1\r\nHost: x\r\nOrigin: ' + ORIGIN.encode() + b'\r\nContent-Type: application/json\r\n'
                 b'Cookie: ' + pair.encode() + b'\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')  # fermeture brutale (RST)
    sock.close()
    assert finished.wait(5)
    time.sleep(0.3)  # laisse le handler tenter d'écrire
    assert app.unhandled == []
    assert 'échec interne' not in caplog.text
    assert _req(port, 'GET', '/api/history', headers={'Cookie': pair})[0] == 200  # le serveur répond toujours


async def test_each_message_is_a_new_turn_of_the_users_own_conversation_state(tmp_path, monkeypatch):
    """Le garde-fou de confirmation repose sur ce compteur : il avance à chaque message, par utilisateur."""
    app = make_app(tmp_path)
    seen = []

    class FakeAgent:
        async def run(self, text, deps, message_history):
            seen.append((deps.state.turn, id(deps.state)))
            deps.state.actions = PendingActions(turn=deps.state.turn, expires=0, items=[{'kept': text}])

            class Result:
                output = 'ok'
                usage = type('U', (), {'total_tokens': 1})()

                def all_messages(self):
                    return []
            return Result()

    monkeypatch.setattr(S, 'build_agent', lambda model: FakeAgent())
    monkeypatch.setattr(S, 'mistral_responses', lambda name, settings: None)
    await S.run_agent(app, 'jf:marie', 'Marie', 'un')
    await S.run_agent(app, 'jf:marie', 'Marie', 'deux')
    await S.run_agent(app, 'jf:paul', 'Paul', 'un')
    assert [turn for turn, _ in seen] == [1, 2, 1]
    assert seen[0][1] == seen[1][1] != seen[2][1]  # même état d'un message à l'autre, jamais partagé entre utilisateurs
    assert app.states['jf:marie'].actions.items == [{'kept': 'deux'}] and app.states['jf:paul'].actions.items == [{'kept': 'un'}]
    app.store.close()


async def test_reset_erases_the_users_own_history_and_pending_action(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    for thread in ('jf:id-1', 'jf:autre'):
        app.store.save_history(thread, [ModelRequest(parts=[UserPromptPart('une question')])])
        app.states[thread] = ConversationState(turn=4)
    reply = await S.api_reset(app, token)
    assert reply.status == 200 and reply.body == {}
    assert (await S.api_history(app, token)).body == {'messages': []}
    assert 'jf:id-1' not in app.states  # une action proposée ne survit pas à l'effacement
    assert len(app.store.load_history('jf:autre')) == 1 and app.states['jf:autre'].turn == 4  # jamais celle d'un autre
    assert app.store.db.execute("SELECT COUNT(*) FROM audit WHERE action='reset'").fetchone()[0] == 1  # l'audit, lui, reste
    assert (await S.api_reset(app, 'jeton-invente')).status == 401
    app.store.close()


async def test_reset_waits_for_the_answer_in_progress(tmp_path, monkeypatch):
    """Sans cela, la réponse en cours réécrirait l'historique juste après l'effacement."""
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    order = []

    async def slow_run(a, thread_id, sender, text):
        await asyncio.sleep(0.2)
        a.store.save_history(thread_id, [ModelRequest(parts=[UserPromptPart(text)])])
        order.append('réponse enregistrée')
        return 'ok'

    monkeypatch.setattr(S, 'run_agent', slow_run)
    chat = asyncio.create_task(S.api_chat(app, token, 'salut'))
    await asyncio.sleep(0.05)
    await S.api_reset(app, token)
    order.append('effacement')
    await chat
    assert order == ['réponse enregistrée', 'effacement'] and app.store.load_history('jf:id-1') == []
    app.store.close()


def test_reset_over_http(srv, monkeypatch):
    app, port = srv
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    pair = _post(port, '/api/sso', {'token': 'jf-token'})[2]['Set-Cookie'].split(';')[0]
    assert _post(port, '/api/reset', {})[0] == 401  # sans cookie
    assert _post(port, '/api/reset', {}, cookie=pair, origin='http://evil.test')[0] == 403
    status, body, _ = _post(port, '/api/reset', {}, cookie=pair)
    assert status == 200 and json.loads(body) == {}


async def test_the_reply_and_the_saved_history_are_free_of_tool_names(tmp_path, monkeypatch):
    """Sinon l'assistant relit ses propres « Sonarr » au message suivant et recommence."""
    app = make_app(tmp_path)
    final = ModelResponse(parts=[TextPart('Sonarr a relancé la recherche via Prowlarr.')])

    class FakeAgent:
        async def run(self, text, deps, message_history):
            class Result:
                output = 'Sonarr a relancé la recherche via Prowlarr.'
                usage = type('U', (), {'total_tokens': 1})()

                def all_messages(self):
                    return [ModelRequest(parts=[UserPromptPart(text)]), final]
            return Result()

    monkeypatch.setattr(S, 'build_agent', lambda model: FakeAgent())
    monkeypatch.setattr(S, 'mistral_responses', lambda name, settings: None)
    reply = await S.run_agent(app, 'jf:marie', 'Marie', 'où en est Dark ?')
    assert reply == 'LA TV a relancé la recherche via LA TV.'
    assert S.history_view(app.store.load_history('jf:marie'))[-1] == {'role': 'agent', 'text': reply}
    app.store.close()


async def test_a_report_is_audited_as_such(tmp_path, monkeypatch):
    app = make_app(tmp_path, user_cooldown_s=0)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))

    async def fake_run(a, thread_id, sender, text):
        return 'ok'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    token = await login(app)
    assert (await S.api_chat(app, token, 'Signalement : film « Dune » (2021). Souci : image ou son abîmés.')).status == 200
    assert (await S.api_chat(app, token, 'Dune ne marche pas')).status == 200
    actions = [row[0] for row in app.store.db.execute("SELECT action FROM audit WHERE action IN ('signalement', 'message')")]
    assert actions == ['signalement', 'message']
    app.store.close()


async def test_followups_are_announced_once_when_done_and_unreadable_ones_are_skipped(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    for label, ref in (('Dune', {'app': 'radarr', 'id': 1}), ('Dark, saison 1', {'app': 'sonarr', 'id': 2, 'season': 1}),
                       ('Tenet', {'app': 'radarr', 'id': 3})):
        app.store.add_followup('jf:id-1', 'Marie', label, ref)
    app.store.add_followup('jf:id-2', 'Paul', 'Alien', {'app': 'radarr', 'id': 4})

    async def fake_progress(clients, ref, since):
        if ref['id'] == 3:
            raise RuntimeError('application injoignable')
        return ('done', 'c’est arrivé') if ref['id'] == 1 else ('active', '2 épisode(s) sur 3 arrivé(s)')

    monkeypatch.setattr(S.followup, 'progress', fake_progress)
    first = (await S.api_followups(app, token)).body['items']
    assert sorted((i['label'], i['state']) for i in first) == [('Dark, saison 1', 'active'), ('Dune', 'done')]  # ni Tenet, ni Alien
    second = (await S.api_followups(app, token)).body['items']
    assert [i['label'] for i in second] == ['Dark, saison 1']  # Dune a été annoncé, on n'en reparle pas
    assert (await S.api_followups(app, 'jeton-invente')).status == 401
    app.store.close()


async def test_status_tells_what_the_agent_is_doing_only_while_it_works(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    token = await login(app)
    seen = []

    class FakeAgent:
        async def run(self, text, deps, message_history):
            deps.state.step = 'Je regarde les fichiers…'  # ce que fait un outil en démarrant
            deps.follow('Dune', {'app': 'radarr', 'id': 1})
            seen.append((await S.api_status(app, token)).body)

            class Result:
                output = 'ok'
                usage = type('U', (), {'total_tokens': 1})()

                def all_messages(self):
                    return []
            return Result()

    monkeypatch.setattr(S, 'build_agent', lambda model: FakeAgent())
    monkeypatch.setattr(S, 'mistral_responses', lambda name, settings: None)
    assert (await S.api_status(app, token)).body == {'step': None}
    await S.run_agent(app, 'jf:id-1', 'Marie', 'où en est Dune ?')
    assert seen == [{'step': 'Je regarde les fichiers…'}]
    assert (await S.api_status(app, token)).body == {'step': None}
    assert [f['label'] for f in app.store.open_followups('jf:id-1')] == ['Dune']  # la demande est suivie pour cette personne
    app.store.close()


async def test_admin_view_asks_jellyfin_every_time(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    app.audit('Marie', 'signalement', 'From S1')
    monkeypatch.setattr(S, 'verify_token', fake_auth(MARIE))
    refused = await S.api_admin(app, 'jf-token')
    assert refused.status == 403 and 'events' not in refused.body
    monkeypatch.setattr(S, 'verify_token', fake_auth(None))
    assert (await S.api_admin(app, 'jeton-invente')).status == 403
    monkeypatch.setattr(S, 'verify_token', fake_auth(JellyfinUser(id='id-9', name='Guillaume', admin=True)))
    view = await S.api_admin(app, 'jf-token')
    actions = [e['action'] for e in view.body['events']]
    assert view.status == 200 and actions[0] == 'admin_view' and 'signalement' in actions  # la vue admin est auditée, comme les autres actions sensibles
    assert (await S.api_sso(app, None, 'jf-token')).body == {'name': 'Guillaume', 'admin': True}
    app.store.close()

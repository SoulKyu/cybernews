import asyncio
import contextlib
import http.client as http_client
import json
import threading
import time
from http.server import ThreadingHTTPServer

import pytest
from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, ToolCallPart, UserPromptPart

from library_agent import server as S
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
    """Remplace jellyfin.authenticate : rend `result` (ou le lève) et compte les appels."""
    calls = []

    async def _auth(client, base_url, username, password):
        calls.append((username, password))
        if isinstance(result, Exception):
            raise result
        return result

    _auth.calls = calls
    return _auth


async def login(app, username='Marie', ip='1.2.3.4') -> str:
    reply = await S.api_login(app, ip, username, 'pw')
    assert reply.status == 200, reply.body
    return reply.set_token


# ---------- logique de l'API (coroutines appelées directement) ----------


async def test_login_creates_session_storing_only_the_hash(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    reply = await S.api_login(app, '1.2.3.4', 'marie', 'pw')
    assert reply.status == 200 and reply.body == {'name': 'Marie'} and len(reply.set_token) >= 43
    rows = app.store.db.execute('SELECT * FROM sessions').fetchall()
    assert len(rows) == 1 and rows[0]['token_hash'] == S.hash_token(reply.set_token)
    assert reply.set_token not in json.dumps([tuple(r) for r in rows])
    assert (await S.api_me(app, reply.set_token)).body == {'name': 'Marie'}
    audit = app.store.db.execute('SELECT sender_id, action, detail FROM audit').fetchall()
    assert [tuple(r) for r in audit] == [('Marie', 'login', 'depuis 1.2.3.4')]  # jamais le mot de passe
    app.store.close()


async def test_login_bad_credentials_then_lockout_without_calling_jellyfin(tmp_path, monkeypatch):
    app = make_app(tmp_path, login_max_failures=2)
    auth = fake_auth(None)
    monkeypatch.setattr(S, 'authenticate', auth)
    for _ in range(2):
        reply = await S.api_login(app, '1.2.3.4', 'Marie', 'faux')
        assert reply.status == 401 and reply.set_token is None
    reply = await S.api_login(app, '9.9.9.9', 'MARIE', 'faux')  # autre IP, autre casse : même identifiant
    assert reply.status == 429 and len(auth.calls) == 2
    assert (await S.api_login(app, '9.9.9.9', 'paul', 'faux')).status == 401  # les autres comptes ne sont pas bloqués
    assert app.store.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 0
    app.store.close()


async def test_login_lockout_per_ip_is_wider(tmp_path, monkeypatch):
    app = make_app(tmp_path, login_max_failures=1)  # seuil IP = 4
    monkeypatch.setattr(S, 'authenticate', fake_auth(None))
    for i in range(4):
        assert (await S.api_login(app, '1.2.3.4', f'user{i}', 'faux')).status == 401
    assert (await S.api_login(app, '1.2.3.4', 'encore-un', 'faux')).status == 429
    app.store.close()


async def test_successful_login_resets_the_user_counter(tmp_path, monkeypatch):
    app = make_app(tmp_path, login_max_failures=2)
    monkeypatch.setattr(S, 'authenticate', fake_auth(None))
    await S.api_login(app, '1.2.3.4', 'marie', 'faux')
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    await login(app)
    monkeypatch.setattr(S, 'authenticate', fake_auth(None))
    assert (await S.api_login(app, '1.2.3.4', 'marie', 'faux')).status == 401  # compteur reparti de zéro
    assert (await S.api_login(app, '1.2.3.4', 'marie', 'faux')).status == 401
    assert (await S.api_login(app, '1.2.3.4', 'marie', 'faux')).status == 429
    app.store.close()


async def test_login_jellyfin_down_is_503_and_not_counted(tmp_path, monkeypatch):
    app = make_app(tmp_path, login_max_failures=1)
    monkeypatch.setattr(S, 'authenticate', fake_auth(JellyfinError('ConnectError')))
    for _ in range(3):
        assert (await S.api_login(app, '1.2.3.4', 'marie', 'pw')).status == 503  # une panne ne verrouille personne
    app.store.close()


async def test_login_denied_by_allowlist(tmp_path, monkeypatch):
    app = make_app(tmp_path, allowed_users=['Paul'])
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    reply = await S.api_login(app, '1.2.3.4', 'marie', 'pw')
    assert reply.status == 403 and reply.set_token is None
    assert app.store.db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 0
    app.store.close()


async def test_session_cut_when_removed_from_allowlist(tmp_path, monkeypatch):
    app = make_app(tmp_path, allowed_users=['MARIE'])  # insensible à la casse
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    token = await login(app)
    assert (await S.api_me(app, token)).status == 200
    app.settings.allowed_users = ['paul']
    assert (await S.api_me(app, token)).status == 401
    assert (await S.api_chat(app, token, 'salut')).status == 401
    app.store.close()


async def test_expired_or_unknown_session_is_401_and_clears_cookie(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    token = await login(app)
    app.store.db.execute('UPDATE sessions SET expires_at = ?', (time.time() - 1,))
    app.store.db.commit()
    for coro in (S.api_me(app, token), S.api_history(app, token), S.api_chat(app, token, 'salut'),
                 S.api_me(app, 'jeton-invente')):
        reply = await coro
        assert reply.status == 401 and reply.clear_cookie
    assert (await S.api_me(app, None)).clear_cookie is False  # pas de cookie : rien à effacer
    app.store.close()


async def test_logout_deletes_session(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    token = await login(app)
    reply = await S.api_logout(app, token)
    assert reply.status == 200 and reply.clear_cookie
    assert (await S.api_me(app, token)).status == 401
    assert (await S.api_logout(app, None)).status == 200  # sans session : toujours 200
    app.store.close()


async def test_chat_passes_identity_and_returns_reply(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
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
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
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
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))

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
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))

    async def boom(a, thread_id, sender, text):
        raise RuntimeError('http://secret-url/?key=abc')

    monkeypatch.setattr(S, 'run_agent', boom)
    token = await login(app)
    reply = await S.api_chat(app, token, 'salut')
    assert reply.status == 200 and 'Erreur temporaire' in reply.body['reply'] and 'secret' not in reply.body['reply']
    app.store.close()


async def test_history_shows_questions_and_answers_only(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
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
    assert status == 200 and b'<form id="login-form">' in body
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
        status, body, _ = _post(port, '/api/login', {'username': 'a', 'password': 'b'}, origin=origin)
        assert status == 403 and json.loads(body)['error'] == 'Origine refusée.', origin
        assert _post(port, '/api/logout', {}, origin=origin)[0] == 403


def test_post_requires_json_and_bounded_body(srv, monkeypatch):
    _, port = srv
    monkeypatch.setattr(S, 'authenticate', fake_auth(None))
    base = {'Origin': ORIGIN}
    form = {**base, 'Content-Type': 'application/x-www-form-urlencoded'}
    assert _req(port, 'POST', '/api/login', b'username=a&password=b', form)[0] == 415
    js = {**base, 'Content-Type': 'application/json'}
    assert _req(port, 'POST', '/api/login', b'{pas du json', js)[0] == 400
    assert _req(port, 'POST', '/api/login', b'[1, 2]', js)[0] == 400
    assert _req(port, 'POST', '/api/login', b'\xff\xfe', js)[0] == 400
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


@pytest.mark.parametrize('payload', [
    {}, {'username': 'marie'}, {'username': '', 'password': 'x'}, {'username': 'marie', 'password': ''},
    {'username': ['marie'], 'password': 'x'}, {'username': 'a' * 129, 'password': 'x'},
    {'username': 'marie', 'password': 'x' * 1025},
])
def test_login_validates_fields_before_calling_jellyfin(srv, monkeypatch, payload):
    _, port = srv
    auth = fake_auth(MARIE)
    monkeypatch.setattr(S, 'authenticate', auth)
    assert _post(port, '/api/login', payload)[0] == 400 and auth.calls == []


def test_login_cookie_me_logout_roundtrip(srv, monkeypatch):
    app, port = srv
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    assert _req(port, 'GET', '/api/me')[0] == 401
    status, body, headers = _post(port, '/api/login', {'username': 'Éloïse "x"', 'password': 'pä$$ word'})
    assert status == 200 and json.loads(body) == {'name': 'Marie'} and headers['Cache-Control'] == 'no-store'
    cookie = headers['Set-Cookie']
    assert cookie.startswith('la=') and 'HttpOnly' in cookie and 'SameSite=Strict' in cookie and 'Path=/' in cookie
    assert f'Max-Age={30 * 86400}' in cookie and 'Secure' not in cookie  # origine http de test
    pair = cookie.split(';')[0]
    status, body, _ = _req(port, 'GET', '/api/me', headers={'Cookie': f'autre=1; {pair}'})
    assert status == 200 and json.loads(body) == {'name': 'Marie'}
    assert _req(port, 'GET', '/api/history', headers={'Cookie': pair})[0] == 200
    assert _req(port, 'GET', '/api/me', headers={'Cookie': 'la=faux; =; ;;'})[0] == 401  # cookie cassé ou inconnu
    status, _, headers = _post(port, '/api/logout', {}, cookie=pair)
    assert status == 200 and headers['Set-Cookie'].startswith('la=;') and 'Max-Age=0' in headers['Set-Cookie']
    assert _req(port, 'GET', '/api/me', headers={'Cookie': pair})[0] == 401


def test_chat_over_http_returns_utf8_json(srv, monkeypatch):
    _, port = srv
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))

    async def fake_run(a, thread_id, sender, text):
        return f'tu as dit « {text} » 🎬'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    pair = _post(port, '/api/login', {'username': 'marie', 'password': 'pw'})[2]['Set-Cookie'].split(';')[0]
    assert _post(port, '/api/chat', {'text': 'salut'})[0] == 401  # sans cookie
    status, body, headers = _post(port, '/api/chat', {'text': 'où est l’épisode ?'}, cookie=pair)
    assert status == 200 and headers['Content-Type'] == 'application/json'
    assert json.loads(body) == {'reply': 'tu as dit « où est l’épisode ? » 🎬'}


def test_secure_cookie_on_https_origin(tmp_path, monkeypatch):
    origin = 'https://library-agent.public.soulkyu.net'
    monkeypatch.setattr(S, 'authenticate', fake_auth(MARIE))
    with running(tmp_path, public_origin=origin) as (_, port):
        cookie = _post(port, '/api/login', {'username': 'marie', 'password': 'pw'}, origin=origin)[2]['Set-Cookie']
        assert cookie.startswith('__Host-la=') and 'Secure' in cookie and 'Domain' not in cookie
        assert _post(port, '/api/login', {'username': 'marie', 'password': 'pw'}, origin=ORIGIN)[0] == 403


def test_internal_failure_is_a_json_500_without_details(srv, monkeypatch):
    _, port = srv

    async def boom(client, base_url, username, password):
        raise RuntimeError('détail interne')

    monkeypatch.setattr(S, 'authenticate', boom)
    status, body, _ = _post(port, '/api/login', {'username': 'marie', 'password': 'pw'})
    assert status == 500 and json.loads(body) == {'error': 'Erreur interne.'}

import hashlib
import hmac
import http.client as http_client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from library_agent import server as S
from library_agent.config import Settings
from library_agent.messenger import MsgEvent

SECRET = 'app-secret'


def make_app(tmp_path, **kw) -> S.App:
    s = Settings(
        mistral_api_key='k',
        messenger_page_access_token='tok', messenger_app_secret=SECRET, messenger_verify_token='vtok',
        messenger_page_id='PAGE',
        sonarr_api_key='s', radarr_api_key='r', prowlarr_api_key='p', jellyseerr_api_key='j',
        data_dir=tmp_path, **kw,
    )
    return S.App(s)


@pytest.fixture()
def srv(tmp_path):
    app = make_app(tmp_path)
    app.loop = object()  # la boucle asyncio n'existe pas dans ce test ; le handler ne fait que la référencer
    srv = ThreadingHTTPServer(('127.0.0.1', 0), S.make_handler(app, '/webhook', lambda ev: None))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield app, srv.server_address[1]
    srv.shutdown()
    app.store.close()


def _req(port, method, path, body=None, headers=None):
    c = http_client.HTTPConnection('127.0.0.1', port, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data


def test_get_verify_ok(srv):
    _, port = srv
    status, body = _req(port, 'GET', '/webhook?hub.mode=subscribe&hub.verify_token=vtok&hub.challenge=ABC')
    assert status == 200 and body == b'ABC'


def test_get_verify_wrong_token(srv):
    _, port = srv
    status, _ = _req(port, 'GET', '/webhook?hub.mode=subscribe&hub.verify_token=nope&hub.challenge=ABC')
    assert status == 403


def test_health_metrics_404(srv):
    from library_agent import metrics as M
    _, port = srv
    assert _req(port, 'GET', '/livez')[0] == 200
    assert _req(port, 'GET', '/healthz')[0] == 503  # jamais de heartbeat = périmé
    M.heartbeat()
    assert _req(port, 'GET', '/healthz')[0] == 200
    status, body = _req(port, 'GET', '/metrics')
    assert status == 200 and b'libraryagent_messages_total' in body
    assert _req(port, 'GET', '/nope')[0] == 404


def _signed(body: bytes) -> dict:
    return {'Content-Type': 'application/json', 'X-Hub-Signature-256':
            'sha256=' + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()}


def test_post_bad_signature(srv):
    _, port = srv
    status, _ = _req(port, 'POST', '/webhook', body=b'{}', headers={'X-Hub-Signature-256': 'sha256=00'})
    assert status == 403


def test_post_valid_event_acked(srv):
    app, port = srv
    scheduled = []
    handler = S.make_handler(app, '/webhook', scheduled.append)
    srv2 = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    import threading as th
    th.Thread(target=srv2.serve_forever, daemon=True).start()
    body = json.dumps({'object': 'page', 'entry': [{'messaging': [{
        'sender': {'id': '111'}, 'recipient': {'id': 'PAGE'}, 'timestamp': 1,
        'message': {'mid': 'm1', 'text': 'salut'}}]}]}).encode()
    status, resp = _req(srv2.server_address[1], 'POST', '/webhook', body=body, headers=_signed(body))
    srv2.shutdown()
    assert status == 200 and resp == b'EVENT_RECEIVED'
    assert len(scheduled) == 1 and scheduled[0].mid == 'm1'


def test_post_malformed_signed_payload_acked(srv):
    _, port = srv
    body = b'{"object":"page","entry":{"a":1}}'  # signé mais sans structure messaging valide
    status, resp = _req(port, 'POST', '/webhook', body=body, headers=_signed(body))
    assert status == 200 and resp == b'EVENT_RECEIVED'  # ACK quand même : Messenger sinon retente en boucle


def test_post_negative_content_length(srv):
    import http.client as hc
    _, port = srv
    c = hc.HTTPConnection('127.0.0.1', port, timeout=5)
    c.putrequest('POST', '/webhook')
    c.putheader('Content-Length', '-5')
    c.putheader('X-Hub-Signature-256', 'sha256=00')
    c.endheaders()
    r = c.getresponse(); r.read(); c.close()
    assert r.status == 400


def test_post_wrong_path_404(srv):
    _, port = srv
    status, _ = _req(port, 'POST', '/other', body=b'{}', headers=_signed(b'{}'))
    assert status == 404


async def test_process_event_dedup_and_reply(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    sent = []

    async def fake_run(a, ev):
        return 'réponse agent'

    async def fake_send(client, base, token, rid, text, max_chars=2000):
        sent.append((rid, text))

    monkeypatch.setattr(S, 'run_agent', fake_run)
    monkeypatch.setattr(S, 'send_message', fake_send)
    ev = MsgEvent(mid='m1', sender_id='111', thread_id='PAGE', text='salut', timestamp=1)
    await S.process_event(app, ev)
    await S.process_event(app, ev)  # doublon mid → ignoré
    assert sent == [('111', 'réponse agent')]  # 1:1 → réponse au sender
    app.store.close()


async def test_process_event_denied_sender(tmp_path, monkeypatch):
    app = make_app(tmp_path, messenger_allowed_sender_ids=['999'])
    called = []

    async def fake_run(a, ev):
        called.append(ev)
        return 'x'

    monkeypatch.setattr(S, 'run_agent', fake_run)
    ev = MsgEvent(mid='m1', sender_id='111', thread_id='G', text='salut', timestamp=1)
    await S.process_event(app, ev)
    assert called == []
    app.store.close()

import hashlib
import hmac
import json

import httpx
import pytest
import respx

from library_agent.messenger import (
    RateLimiter,
    SendError,
    handle_verify,
    parse_events,
    reply_target,
    send_message,
    split_text,
    u16len,
    verify_signature,
)
from library_agent.messenger import MsgEvent

SECRET = 'app-secret'


def _sig(body: bytes) -> str:
    return 'sha256=' + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def test_verify_signature_ok():
    body = b'{"object":"page"}'
    assert verify_signature(SECRET, _sig(body), body)


def test_verify_signature_bad():
    body = b'{"object":"page"}'
    assert not verify_signature(SECRET, _sig(b'tampered'), body)
    assert not verify_signature(SECRET, None, body)
    assert not verify_signature(SECRET, 'md5=abc', body)
    assert not verify_signature('', _sig(body), body)


def test_handle_verify():
    params = {'hub.mode': 'subscribe', 'hub.verify_token': 'tok', 'hub.challenge': 'CHALLENGE'}
    assert handle_verify(params, 'tok') == 'CHALLENGE'
    assert handle_verify(params, 'wrong') is None
    assert handle_verify({'hub.mode': 'other', 'hub.verify_token': 'tok', 'hub.challenge': 'x'}, 'tok') is None
    assert handle_verify(params, '') is None


def _payload(text='salut', mid='m1', sender='111', recipient='222', echo=False) -> dict:
    return {
        'object': 'page',
        'entry': [{'messaging': [{
            'sender': {'id': sender}, 'recipient': {'id': recipient}, 'timestamp': 1700000000,
            'message': {'mid': mid, 'text': text, **({'is_echo': True} if echo else {})},
        }] }],
    }


def test_parse_events_basic():
    evs = parse_events(_payload())
    assert len(evs) == 1
    e = evs[0]
    assert (e.mid, e.sender_id, e.thread_id, e.text) == ('m1', '111', '222', 'salut')


def test_parse_events_skip_echo_and_receipts_and_attachments():
    p = _payload(echo=True)
    p['entry'][0]['messaging'].append({'sender': {'id': '111'}, 'recipient': {'id': '222'}, 'delivery': {}})
    p['entry'][0]['messaging'].append({'sender': {'id': '111'}, 'recipient': {'id': '222'},
                                       'message': {'mid': 'm2', 'attachments': []}})
    assert parse_events(p) == []
    assert parse_events({'object': 'user'}) == []


def test_reply_target():
    e = MsgEvent(mid='m', sender_id='111', thread_id='PAGE', text='x', timestamp=0)
    assert reply_target(e, 'PAGE') == '111'  # 1:1 → répondre à l'auteur
    e2 = MsgEvent(mid='m', sender_id='111', thread_id='GROUP', text='x', timestamp=0)
    assert reply_target(e2, 'PAGE') == 'GROUP'  # groupe → répondre au fil
    assert reply_target(e2, '') == 'GROUP'  # page_id inconnu → le thread


def test_split_text():
    assert split_text('court') == ['court']
    long_text = ('mot ' * 600)  # ~2400 caractères
    parts = split_text(long_text, max_chars=500)
    assert all(len(p) <= 500 for p in parts)
    assert ' '.join(parts).replace(' ', '') == long_text.replace(' ', '')
    one_word = 'x' * 3000
    parts = split_text(one_word, max_chars=2000)
    assert all(len(p) <= 2000 for p in parts)


def test_rate_limiter():
    rl = RateLimiter(cooldown_s=3.0, per_minute=2)
    assert rl.allow('u1', 1000.0)
    assert not rl.allow('u1', 1001.0)  # cooldown
    assert rl.allow('u2', 1001.0)
    assert not rl.allow('u3', 1002.0)  # plafond global atteint
    assert not rl.allow('u1', 1004.0)  # cooldown écoulé mais plafond global toujours atteint
    assert rl.allow('u1', 1061.0)  # fenêtre 60 s passée


@respx.mock
async def test_send_message_splits_and_posts():
    route = respx.post('https://graph.facebook.com/v21.0/me/messages').mock(
        return_value=httpx.Response(200, json={'message_id': 'mid'}))
    text = 'a' * 2500
    async with httpx.AsyncClient() as client:
        await send_message(client, 'https://graph.facebook.com/v21.0', 'TOKEN', '123', text)
    assert route.call_count == 2  # 2000 + 500
    bodies = [json.loads(c.request.content) for c in route.calls]
    assert all(b['recipient'] == {'id': '123'} for b in bodies)
    assert sum(len(b['message']['text']) for b in bodies) == 2500
    assert all('access_token=TOKEN' in str(c.request.url) for c in route.calls)


@respx.mock
async def test_send_message_raises_send_error_without_token():
    # C1 : l'exception ne doit JAMAIS contenir l'URL (qui porte le page access token)
    respx.post('https://graph.facebook.com/v21.0/me/messages').mock(
        return_value=httpx.Response(400, json={'error': {'message': 'bad token'}}))
    async with httpx.AsyncClient() as client:
        with pytest.raises(SendError) as exc:
            await send_message(client, 'https://graph.facebook.com/v21.0', 'SECRET_PAGE_TOKEN', '123', 'x')
    assert 'SECRET_PAGE_TOKEN' not in str(exc.value)
    assert 'access_token' not in str(exc.value)


def test_u16len_emoji():
    assert u16len('abc') == 3
    assert u16len('🎉') == 2  # 1 code point = 2 unités UTF-16
    parts = split_text('🎉' * 1200, max_chars=2000)
    assert all(u16len(p) <= 2000 for p in parts)

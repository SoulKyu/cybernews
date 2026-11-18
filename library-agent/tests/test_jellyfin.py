import logging

import httpx
import pytest
import respx

from library_agent.jellyfin import JellyfinError, JellyfinUser, authenticate

BASE = 'http://jellyfin.test:8096'
OK = {'User': {'Id': 'abc123', 'Name': 'Marie', 'Policy': {'IsDisabled': False}}, 'AccessToken': 'deadbeef00'}


@respx.mock
async def test_authenticate_ok_revokes_token():
    auth = respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=httpx.Response(200, json=OK))
    logout = respx.post(f'{BASE}/Sessions/Logout').mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        user = await authenticate(client, BASE + '/', 'Marie', 's3cret')
    assert user == JellyfinUser(id='abc123', name='Marie')
    sent = auth.calls.last.request
    assert sent.headers['Authorization'].startswith('MediaBrowser Client="library-agent"')
    assert b'"Pw":"s3cret"' in sent.content.replace(b' ', b'')
    assert 'Token="deadbeef00"' in logout.calls.last.request.headers['Authorization']


@respx.mock
@pytest.mark.parametrize('status', [401, 403])
async def test_authenticate_refused(status):
    respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=httpx.Response(status, text='Error processing request.'))
    async with httpx.AsyncClient() as client:
        assert await authenticate(client, BASE, 'marie', 'faux') is None


@respx.mock
async def test_authenticate_disabled_account_is_refused_and_token_revoked():
    body = {**OK, 'User': {**OK['User'], 'Policy': {'IsDisabled': True}}}
    respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=httpx.Response(200, json=body))
    logout = respx.post(f'{BASE}/Sessions/Logout').mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        assert await authenticate(client, BASE, 'marie', 'x') is None
    assert logout.called


@respx.mock
@pytest.mark.parametrize('response', [
    httpx.Response(500),
    httpx.Response(400),
    httpx.Response(200, text='pas du json'),
    httpx.Response(200, json={'User': {'Name': 'Marie'}}),  # ni Id ni AccessToken
    httpx.Response(200, json={**OK, 'AccessToken': 'a"\r\nX-Evil: 1'}),  # jeton hors alphabet attendu
    httpx.Response(200, json=[1, 2]),
])
async def test_authenticate_unexpected_answer_raises(response):
    respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=response)
    async with httpx.AsyncClient() as client:
        with pytest.raises(JellyfinError):
            await authenticate(client, BASE, 'marie', 'x')


@respx.mock
async def test_authenticate_network_error_never_leaks_password(caplog):
    respx.post(f'{BASE}/Users/AuthenticateByName').mock(side_effect=httpx.ConnectError('boom s3cret'))
    async with httpx.AsyncClient() as client:
        with pytest.raises(JellyfinError) as err:
            await authenticate(client, BASE, 'marie', 's3cret')
    assert 's3cret' not in str(err.value) and 's3cret' not in caplog.text


@respx.mock
async def test_logout_failure_does_not_block_login(caplog):
    respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=httpx.Response(200, json=OK))
    respx.post(f'{BASE}/Sessions/Logout').mock(side_effect=httpx.ConnectError('down'))
    with caplog.at_level(logging.WARNING):
        async with httpx.AsyncClient() as client:
            user = await authenticate(client, BASE, 'marie', 'x')
    assert user is not None and 'révocation' in caplog.text and 'deadbeef00' not in caplog.text


@respx.mock
@pytest.mark.parametrize('username', ['Éloïse', 'a"b', 'x\r\nX-Evil: 1', 'MARIE'])
async def test_username_never_enters_the_header_raw(username):
    auth = respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=httpx.Response(401))
    async with httpx.AsyncClient() as client:
        assert await authenticate(client, BASE, username, 'x') is None
    header = auth.calls.last.request.headers['Authorization']
    assert username not in header and header.isascii() and '\n' not in header


@respx.mock
async def test_device_id_is_stable_per_account_ignoring_case():
    auth = respx.post(f'{BASE}/Users/AuthenticateByName').mock(return_value=httpx.Response(401))
    async with httpx.AsyncClient() as client:
        await authenticate(client, BASE, 'Marie', 'x')
        await authenticate(client, BASE, 'marie', 'y')
        await authenticate(client, BASE, 'paul', 'y')
    h = [c.request.headers['Authorization'] for c in auth.calls]
    assert h[0] == h[1] != h[2]

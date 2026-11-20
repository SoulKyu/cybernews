import httpx
import pytest
import respx

from library_agent.jellyfin import JellyfinError, JellyfinUser, verify_token

BASE = 'http://jellyfin.test:8096'
ME = {'Id': 'abc123', 'Name': 'Marie', 'Policy': {'IsDisabled': False}}


@respx.mock
async def test_verify_token_ok_sends_only_the_token():
    me = respx.get(f'{BASE}/Users/Me').mock(return_value=httpx.Response(200, json=ME))
    async with httpx.AsyncClient() as client:
        user = await verify_token(client, BASE + '/', 'deadbeef00')
    assert user == JellyfinUser(id='abc123', name='Marie')
    # ni Client ni Device : Jellyfin renommerait l'appareil de l'utilisateur avec ces valeurs
    assert me.calls.last.request.headers['Authorization'] == 'MediaBrowser Token="deadbeef00"'
    assert len(respx.calls) == 1  # le jeton est la session Jellyfin de l'utilisateur : jamais révoqué


@respx.mock
@pytest.mark.parametrize('status', [401, 403])
async def test_verify_token_refused(status):
    respx.get(f'{BASE}/Users/Me').mock(return_value=httpx.Response(status, text='Error processing request.'))
    async with httpx.AsyncClient() as client:
        assert await verify_token(client, BASE, 'deadbeef00') is None


@respx.mock
async def test_verify_token_disabled_account_is_refused():
    respx.get(f'{BASE}/Users/Me').mock(return_value=httpx.Response(200, json={**ME, 'Policy': {'IsDisabled': True}}))
    async with httpx.AsyncClient() as client:
        assert await verify_token(client, BASE, 'deadbeef00') is None


@respx.mock
@pytest.mark.parametrize('token', ['', 'a"b', 'x\r\nX-Evil: 1', 'é', 'a b', 'a' * 129])
async def test_malformed_token_never_reaches_jellyfin(token):
    me = respx.get(f'{BASE}/Users/Me').mock(return_value=httpx.Response(200, json=ME))
    async with httpx.AsyncClient() as client:
        assert await verify_token(client, BASE, token) is None
    assert not me.called


@respx.mock
@pytest.mark.parametrize('response', [
    httpx.Response(500),
    httpx.Response(400),
    httpx.Response(200, text='pas du json'),
    httpx.Response(200, json={'Name': 'Marie'}),  # pas d'Id
    httpx.Response(200, json={'Id': '', 'Name': 'Marie'}),
    httpx.Response(200, json=[1, 2]),
])
async def test_verify_token_unexpected_answer_raises(response):
    respx.get(f'{BASE}/Users/Me').mock(return_value=response)
    async with httpx.AsyncClient() as client:
        with pytest.raises(JellyfinError):
            await verify_token(client, BASE, 'deadbeef00')


@respx.mock
async def test_network_error_never_leaks_the_token(caplog):
    respx.get(f'{BASE}/Users/Me').mock(side_effect=httpx.ConnectError('boom deadbeef00'))
    async with httpx.AsyncClient() as client:
        with pytest.raises(JellyfinError) as err:
            await verify_token(client, BASE, 'deadbeef00')
    assert 'deadbeef00' not in str(err.value) and 'deadbeef00' not in caplog.text


@respx.mock
async def test_admin_flag_comes_from_the_jellyfin_policy():
    respx.get(f'{BASE}/Users/Me').mock(return_value=httpx.Response(200, json={**ME, 'Policy': {'IsAdministrator': True}}))
    async with httpx.AsyncClient() as client:
        assert (await verify_token(client, BASE, 'tok')).admin is True
    respx.get(f'{BASE}/Users/Me').mock(return_value=httpx.Response(200, json={**ME, 'Policy': {'IsAdministrator': 'true'}}))
    async with httpx.AsyncClient() as client:
        assert (await verify_token(client, BASE, 'tok')).admin is False  # seulement le booléen de Jellyfin

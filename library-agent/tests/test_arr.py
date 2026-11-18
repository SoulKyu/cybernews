import httpx
import pytest
import respx

from library_agent.arr import ArrClient, ArrClients, ArrError
from library_agent.config import Settings


def make_clients() -> ArrClients:
    s = Settings(sonarr_api_key='sk', radarr_api_key='rk', prowlarr_api_key='pk', jellyseerr_api_key='jk')
    client = httpx.AsyncClient()
    return ArrClients.from_settings(s, client)


@respx.mock
async def test_get_sends_api_key_and_parses():
    route = respx.get('http://sonarr.sonarr.svc.cluster.local:8989/api/v3/series').mock(
        return_value=httpx.Response(200, json=[{'id': 1, 'title': 'Dark'}]))
    c = make_clients()
    async with c.sonarr.client:
        data = await c.sonarr.get('/api/v3/series')
    assert data == [{'id': 1, 'title': 'Dark'}]
    assert route.calls[0].request.headers['X-Api-Key'] == 'sk'


@respx.mock
async def test_error_status_raises_arrerror_without_body():
    respx.get('http://radarr.radarr.svc.cluster.local:7878/api/v3/movie').mock(
        return_value=httpx.Response(401, text='secret internal path /config/config.xml'))
    c = make_clients()
    async with c.radarr.client:
        with pytest.raises(ArrError) as exc:
            await c.radarr.get('/api/v3/movie')
    assert exc.value.status == 401
    assert 'config.xml' not in str(exc.value)  # le corps de la réponse ne fuit pas


@respx.mock
async def test_connection_error_raises_arrerror():
    respx.get('http://prowlarr.prowlarr.svc.cluster.local:9696/api/v1/indexer').mock(
        side_effect=httpx.ConnectError('refused'))
    c = make_clients()
    async with c.prowlarr.client:
        with pytest.raises(ArrError) as exc:
            await c.prowlarr.get('/api/v1/indexer')
    assert exc.value.status is None


@respx.mock
async def test_post_sends_json():
    route = respx.post('http://jellyseerr.jellyseerr.svc.cluster.local:5055/api/v1/request').mock(
        return_value=httpx.Response(201, json={'id': 42, 'status': 1}))
    c = make_clients()
    async with c.jellyseerr.client:
        out = await c.jellyseerr.post('/api/v1/request', {'mediaType': 'movie', 'mediaId': 550})
    assert out['id'] == 42
    assert route.calls[0].request.headers['X-Api-Key'] == 'jk'


@respx.mock
async def test_query_is_percent_encoded_for_seerr():
    """Seerr répond 400 si la recherche contient un caractère réservé : « + » pour l'espace, « : », « ' », « ! »…"""
    route = respx.get(url__startswith='http://jellyseerr.jellyseerr.svc.cluster.local:5055/api/v1/search').mock(
        return_value=httpx.Response(200, json={'results': []}))
    c = make_clients()
    async with c.jellyseerr.client:
        await c.jellyseerr.get('/api/v1/search', params={'query': "Dune : l'été (2024) !", 'page': 1})
    sent = str(route.calls[0].request.url)
    assert sent.endswith('/api/v1/search?query=Dune%20%3A%20l%27%C3%A9t%C3%A9%20%282024%29%20%21&page=1')

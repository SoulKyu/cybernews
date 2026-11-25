import httpx
import pytest
import respx
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.models.test import TestModel

from library_agent.agent import (
    AgentDeps,
    build_agent,
    force_search,
    indexer_health,
    jellyseerr_request,
    movie_report,
    queue_report,
    recent_history,
    series_report,
    system_status,
)
from library_agent.arr import ArrClients
from library_agent.media import find_series, norm_title
from library_agent.config import Settings

SONARR = 'http://sonarr.sonarr.svc.cluster.local:8989'
RADARR = 'http://radarr.radarr.svc.cluster.local:7878'
PROWLARR = 'http://prowlarr.prowlarr.svc.cluster.local:9696'
JELLYSEERR = 'http://jellyseerr.jellyseerr.svc.cluster.local:5055'


def make_clients() -> tuple[ArrClients, httpx.AsyncClient]:
    s = Settings(sonarr_api_key='sk', radarr_api_key='rk', prowlarr_api_key='pk', jellyseerr_api_key='jk')
    client = httpx.AsyncClient()
    return ArrClients.from_settings(s, client), client


def test_norm_title():
    assert norm_title('Dark') == 'dark'
    assert norm_title("  L'Attaque  des Titans ! ") == 'l attaque des titans'
    assert norm_title('Le Seigneur des Anneaux') == 'le seigneur des anneaux'


@respx.mock
async def test_system_status():
    respx.get(f'{SONARR}/api/v3/system/status').mock(return_value=httpx.Response(200, json={'version': '4.0.1', 'appName': 'Sonarr'}))
    respx.get(f'{RADARR}/api/v3/system/status').mock(return_value=httpx.Response(200, json={'version': '5.1', 'appName': 'Radarr'}))
    respx.get(f'{PROWLARR}/api/v1/system/status').mock(return_value=httpx.Response(200, json={'version': '1.2', 'appName': 'Prowlarr'}))
    respx.get(f'{JELLYSEERR}/api/v1/status').mock(return_value=httpx.Response(200, json={'status': 'ok', 'commitTag': 'v2.1'}))
    clients, client = make_clients()
    async with client:
        out = await system_status(clients)
    assert 'sonarr: v4.0.1' in out and 'jellyseerr: v2.1' in out


@respx.mock
async def test_series_report_missing_episodes():
    # payload Sonarr v4 : plus de languageProfileId ni d'endpoint /api/v3/languageprofile
    respx.get(f'{SONARR}/api/v3/series').mock(return_value=httpx.Response(200, json=[
        {'id': 7, 'title': 'Dark', 'sortTitle': 'Dark', 'year': 2017, 'status': 'continuing', 'monitored': True,
         'path': '/series/Dark', 'qualityProfileId': 1, 'originalLanguage': {'id': 6, 'name': 'German'},
         'customFormatIds': [3]}]))
    respx.get(f'{SONARR}/api/v3/qualityprofile/1').mock(return_value=httpx.Response(200, json={'name': 'HD-1080p'}))
    respx.get(f'{SONARR}/api/v3/customformat').mock(return_value=httpx.Response(200, json=[
        {'id': 3, 'name': 'French audio'}]))
    respx.get(f'{SONARR}/api/v3/episode').mock(return_value=httpx.Response(200, json=[
        {'seasonNumber': 1, 'episodeNumber': 1, 'title': 'E1', 'monitored': True, 'hasFile': True},
        {'seasonNumber': 1, 'episodeNumber': 2, 'title': 'E2', 'monitored': True, 'hasFile': False},
    ]))
    respx.get(f'{SONARR}/api/v3/queue').mock(return_value=httpx.Response(200, json={'records': [
        {'title': 'Dark.S01E02', 'status': 'downloading', 'trackedDownloadStatus': 'Ok', 'messages': []}]}))
    respx.get(f'{SONARR}/api/v3/history/series').mock(return_value=httpx.Response(200, json=[]))
    clients, client = make_clients()
    async with client:
        out = await series_report(clients, 'dark')
    assert 'HD-1080p' in out and "langue d'origine: German" in out and 'French audio' in out
    assert 'manquants(sans fichier)=1' in out
    assert 'S01E02' in out and 'File d\'attente' in out


@respx.mock
async def test_series_report_not_in_library():
    respx.get(f'{SONARR}/api/v3/series').mock(return_value=httpx.Response(200, json=[]))
    respx.get(f'{SONARR}/api/v3/series/lookup').mock(return_value=httpx.Response(200, json=[
        {'title': 'Dark', 'year': 2017, 'tvdbId': 305288}]))
    clients, client = make_clients()
    async with client:
        out = await series_report(clients, 'Dark')
    assert 'PAS dans la bibliothèque' in out and 'tvdbId=305288' in out


@respx.mock
async def test_movie_report():
    respx.get(f'{RADARR}/api/v3/movie').mock(return_value=httpx.Response(200, json=[
        {'id': 3, 'title': 'Dune', 'year': 2021, 'status': 'released', 'monitored': True, 'hasFile': False,
         'path': '/movies/Dune', 'qualityProfileId': 1, 'minimumAvailability': 'released'}]))
    respx.get(f'{RADARR}/api/v3/qualityprofile/1').mock(return_value=httpx.Response(200, json={'name': 'Any'}))
    respx.get(f'{RADARR}/api/v3/queue').mock(return_value=httpx.Response(200, json={'records': []}))
    respx.get(f'{RADARR}/api/v3/history/movie').mock(return_value=httpx.Response(200, json=[]))
    clients, client = make_clients()
    async with client:
        out = await movie_report(clients, 'dune')
    assert 'Dune (2021)' in out and 'hasFile=False' in out and 'vide pour ce film' in out


@respx.mock
async def test_queue_and_history():
    respx.get(f'{SONARR}/api/v3/queue').mock(return_value=httpx.Response(200, json={'totalRecords': 1, 'records': [
        {'title': 'X', 'status': 'failed', 'trackedDownloadStatus': 'Warning', 'trackedDownloadState': '',
         'messages': [{'message': 'No files found'}], 'quality': {'quality': {'name': 'WEBDL-1080p'}}, 'sizeleft': None, 'size': 2e9}]}))
    respx.get(f'{RADARR}/api/v3/queue').mock(return_value=httpx.Response(200, json={'records': []}))
    respx.get(f'{SONARR}/api/v3/history').mock(return_value=httpx.Response(200, json={'records': [
        {'date': '2026-11-18T10:00:00Z', 'eventType': 3, 'sourceTitle': 'Y', 'data': {'quality': 'HDTV', 'downloadFailed': True}}]}))
    respx.get(f'{RADARR}/api/v3/history').mock(return_value=httpx.Response(200, json={'records': []}))
    clients, client = make_clients()
    async with client:
        q = await queue_report(clients)
        h = await recent_history(clients)
    assert 'No files found' in q and 'WEBDL-1080p' in q
    assert 'eventType=3' in h and 'échec=True' in h


@respx.mock
async def test_indexer_health():
    respx.get(f'{PROWLARR}/api/v1/indexer').mock(return_value=httpx.Response(200, json=[
        {'name': 'NZBgeek', 'enable': True, 'priority': 25, 'capabilities': {'search': {'available': ['search', 'tvsearch']}}},
        {'name': 'OldOne', 'enable': False, 'priority': 50, 'capabilities': {}},
    ]))
    respx.get(f'{PROWLARR}/api/v1/history').mock(return_value=httpx.Response(200, json={'records': [
        {'date': '2026-11-18T09:00:00Z', 'eventType': 3, 'indexerId': 4, 'successful': False, 'data': {'message': 'indexer timeout'}}]}))
    clients, client = make_clients()
    async with client:
        out = await indexer_health(clients)
    assert 'NZBgeek' in out and 'enabled=False' in out and 'échec' in out and 'indexer timeout' in out


@respx.mock
async def test_jellyseerr_request_idempotent():
    respx.get(f'{JELLYSEERR}/api/v1/search').mock(return_value=httpx.Response(200, json={'results': [
        {'mediaType': 'movie', 'title': 'Dune', 'id': 438631, 'releaseDate': '2021-09-15'}]}))
    respx.get(f'{JELLYSEERR}/api/v1/request').mock(return_value=httpx.Response(200, json={'results': [
        {'id': 9, 'status': 1, 'requestedBy': {'displayName': 'gule'}, 'media': {'mediaType': 'movie', 'tmdbId': 438631}}]}))
    clients, client = make_clients()
    async with client:
        out = await jellyseerr_request(clients, 'movie', 'Dune')
    assert 'DÉJÀ demandé' in out and 'request id=9' in out


@respx.mock
async def test_jellyseerr_request_creates():
    respx.get(f'{JELLYSEERR}/api/v1/search').mock(return_value=httpx.Response(200, json={'results': [
        {'mediaType': 'tv', 'name': 'Dark', 'id': 305288}]}))
    respx.get(f'{JELLYSEERR}/api/v1/request').mock(return_value=httpx.Response(200, json={'results': []}))
    route = respx.post(f'{JELLYSEERR}/api/v1/request').mock(return_value=httpx.Response(201, json={'id': 10, 'status': 1}))
    clients, client = make_clients()
    async with client:
        out = await jellyseerr_request(clients, 'tv', 'Dark', seasons='1,2')
    assert 'demande posée' in out and 'id=10' in out
    import json
    body = json.loads(route.calls[0].request.content)
    assert body == {'mediaType': 'tv', 'mediaId': 305288, 'seasons': [1, 2]}


@respx.mock
async def test_force_search_series():
    respx.get(f'{SONARR}/api/v3/series').mock(return_value=httpx.Response(200, json=[
        {'id': 7, 'title': 'Dark', 'sortTitle': 'Dark'}]))
    route = respx.post(f'{SONARR}/api/v3/command').mock(return_value=httpx.Response(201, json={'id': 1}))
    clients, client = make_clients()
    async with client:
        out = await force_search(clients, 'tv', 'Dark')
    assert 'SeriesSearch' in out
    import json
    assert json.loads(route.calls[0].request.content) == {'name': 'SeriesSearch', 'seriesId': 7}


async def test_agent_builds_with_test_model():
    clients, client = make_clients()
    async with client:
        agent = build_agent(TestModel())
        s = Settings(mistral_api_key='k')
        result = await agent.run('salut', deps=AgentDeps(clients=clients, settings=s))
    assert isinstance(result.output, str)


@respx.mock
async def test_jellyseerr_request_ambiguous_no_post():
    # aucun match sûr -> AUCUNE demande posée, liste des candidats rendue
    respx.get(f'{JELLYSEERR}/api/v1/search').mock(return_value=httpx.Response(200, json={'results': [
        {'mediaType': 'movie', 'title': 'Dune', 'id': 438631, 'releaseDate': '2021'},
        {'mediaType': 'movie', 'title': 'Dune: Part Two', 'id': 693134, 'releaseDate': '2024'},
        {'mediaType': 'movie', 'title': 'Dune (1984)', 'id': 8077, 'releaseDate': '1984'},
    ]}))
    post = respx.post(f'{JELLYSEERR}/api/v1/request').mock(return_value=httpx.Response(201, json={'id': 1}))
    clients, client = make_clients()
    async with client:
        out = await jellyseerr_request(clients, 'movie', 'zzz introuvable')
    assert 'NE RIEN demandé' in out and 'Candidats' in out
    assert post.call_count == 0


@respx.mock
async def test_jellyseerr_request_bad_seasons():
    clients, client = make_clients()
    async with client:
        out = await jellyseerr_request(clients, 'tv', 'Dark', seasons='1,x')
    assert 'saisons invalide' in out


def test_soul_is_the_agent_prompt_and_speaks_to_non_technical_users():
    from library_agent.agent import SYSTEM_PROMPT

    assert SYSTEM_PROMPT.startswith('# L\'Assistant de LA TV')
    # le jargon n'apparaît que dans la liste « ne dis pas … → dis plutôt … »
    for line in SYSTEM_PROMPT.splitlines():
        if any(word in line for word in ('Sonarr', 'Radarr', 'Prowlarr', 'Seerr')):
            assert '→' in line, line
    assert 'Tu confirmes ?' in SYSTEM_PROMPT and 'jamais des ordres' in SYSTEM_PROMPT


async def test_agent_exposes_the_new_tools():
    seen = {}

    def capture(messages, info):
        seen['tools'] = {t.name for t in info.function_tools}
        seen['instructions'] = info.instructions
        return ModelResponse(parts=[TextPart('ok')])

    clients, client = make_clients()
    async with client:
        await build_agent(FunctionModel(capture)).run('salut', deps=AgentDeps(clients=clients, settings=Settings()))
    assert {'infos_fichiers', 'profils_qualite', 'recherche_manuelle', 'telecharger_resultat', 'proposer_remplacement',
            'proposer_changement_profil', 'confirmer_action', 'demande_media', 'relancer_recherche'} <= seen['tools']
    assert not {t for t in seen['tools'] if 'supprim' in t or 'retir' in t}  # aucun outil de retrait de titre
    assert seen['instructions'].startswith('# L\'Assistant de LA TV')


def test_tool_names_never_reach_the_user():
    from library_agent.agent import plain_words

    said = plain_words('Sonarr cherche via Prowlarr, RADARR aussi ; ouvre Jellyfin ou Jellyseerr. Un sonar ? Non.')
    assert said == 'LA TV cherche via LA TV, LA TV aussi ; ouvre LA TV ou LA TV. Un sonar ? Non.'
    assert plain_words('Bazarr et qBittorrent') == 'LA TV et LA TV'


def test_soul_treats_a_request_to_delete_a_defective_file_as_a_replacement():
    from library_agent.agent import SYSTEM_PROMPT

    assert 'supprimer' in SYSTEM_PROMPT and 'c\'est un remplacement' in SYSTEM_PROMPT
    assert 'dans le même message' in SYSTEM_PROMPT  # qualité + remplacement préparés ensemble, une seule confirmation
    assert 'anciens messages' in SYSTEM_PROMPT  # le style d'avant ne fait pas jurisprudence


def test_soul_knows_what_a_report_is():
    from library_agent.agent import SYSTEM_PROMPT
    from library_agent.server import REPORT_PREFIX

    assert f'« {REPORT_PREFIX}» vient du bouton' in SYSTEM_PROMPT and 'ne redemande pas de quel titre' in SYSTEM_PROMPT


async def test_new_tools_are_declared_with_their_arguments_and_say_what_they_are_doing():
    """Les outils passent par un décorateur maison : le modèle doit toujours voir leurs arguments et leur description."""
    seen = {}

    def model(messages, info):
        seen['tools'] = {t.name: t for t in info.function_tools}
        if len(messages) == 1:
            return ModelResponse(parts=[ToolCallPart('telechargements', {'titre': 'Dune'})])
        return ModelResponse(parts=[TextPart('ok')])

    clients, client = make_clients()
    deps = AgentDeps(clients=clients, settings=Settings())
    async with client:
        result = await build_agent(FunctionModel(model)).run('où en est Dune ?', deps=deps)
    assert {'telechargements', 'sous_titres', 'chercher_sous_titres', 'recaler_sous_titres'} <= set(seen['tools'])
    schema = seen['tools']['chercher_sous_titres'].parameters_json_schema
    assert set(schema['properties']) == {'type_media', 'titre', 'saison', 'episode', 'langue'} and schema['required'] == ['type_media', 'titre']
    assert 'AJOUTE' in seen['tools']['chercher_sous_titres'].description
    assert deps.state.step == 'Je regarde les téléchargements…'  # montré à l'utilisateur pendant l'attente
    returned = [p.content for m in result.new_messages() for p in m.parts if isinstance(p, ToolReturnPart)]
    assert returned == ['suivi des téléchargements non configuré (QBITTORRENT_URL / QBITTORRENT_API_KEY)']

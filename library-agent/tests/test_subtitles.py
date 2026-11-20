import httpx
import respx

from library_agent import subtitles
from library_agent.arr import ArrClients
from library_agent.config import Settings

SONARR, RADARR, BAZARR = 'http://sonarr.test', 'http://radarr.test', 'http://bazarr.test'
FR_FILE = {'name': 'French', 'code2': 'fr', 'code3': 'fra', 'path': '/tv/Dark/S01E02.fr.srt', 'forced': False, 'hi': False}
EN_EMBEDDED = {'name': 'English', 'code2': 'en', 'code3': 'eng', 'path': None, 'forced': False, 'hi': False}


def episode(number: int, subs: list, season: int = 1) -> dict:
    return {'sonarrSeriesId': 7, 'sonarrEpisodeId': 700 + number, 'season': season, 'episode': number,
            'audio_language': [{'name': 'German', 'code2': 'de'}], 'subtitles': subs, 'missing_subtitles': []}


def clients(client: httpx.AsyncClient, bazarr_key: str = 'bk') -> ArrClients:
    return ArrClients.from_settings(Settings(sonarr_url=SONARR, radarr_url=RADARR, bazarr_url=BAZARR, sonarr_api_key='s',
                                             radarr_api_key='r', bazarr_api_key=bazarr_key), client)


def mock_library():
    respx.get(f'{SONARR}/api/v3/series').mock(return_value=httpx.Response(200, json=[{'id': 7, 'title': 'Dark'}]))
    respx.get(f'{RADARR}/api/v3/movie').mock(return_value=httpx.Response(200, json=[{'id': 3, 'title': 'Dune'}]))


@respx.mock
async def test_report_lists_languages_and_where_they_are():
    mock_library()
    listing = respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(return_value=httpx.Response(200, json={'data': [
        episode(2, [FR_FILE]), episode(1, [EN_EMBEDDED]), episode(1, [], season=2)]}))
    async with httpx.AsyncClient() as client:
        season = await subtitles.subtitle_report(clients(client), 'tv', 'Dark', 1)
        series = await subtitles.subtitle_report(clients(client), 'tv', 'Dark')
        assert 'non configurés' in await subtitles.subtitle_report(clients(client, ''), 'tv', 'Dark', 1)
    assert listing.calls[0].request.url.query == b'seriesid%5B%5D=7' and listing.calls[0].request.headers['X-Api-Key'] == 'bk'
    assert season.splitlines()[1:] == ['S01E01 | audio: German | sous-titres: anglais (intégré à la vidéo)',
                                       'S01E02 | audio: German | sous-titres: français (fichier)']
    assert 'saison 1 : 2 épisode(s), 1 avec sous-titres français' in series and 'saison 2 : 1 épisode(s), 0 avec' in series


@respx.mock
async def test_fetch_downloads_only_what_is_missing_and_reports_what_bazarr_shows_afterwards():
    mock_library()
    before = {'data': [episode(1, [EN_EMBEDDED]), episode(2, [FR_FILE]), episode(3, [])]}
    after = {'data': [episode(1, [EN_EMBEDDED, FR_FILE]), episode(2, [FR_FILE]), episode(3, [])]}
    respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(side_effect=[httpx.Response(200, json=before), httpx.Response(200, json=after)])
    download = respx.patch(url__startswith=f'{BAZARR}/api/episodes/subtitles').mock(
        side_effect=lambda request: httpx.Response(204 if b'episodeid=701' in request.url.query else 500))
    async with httpx.AsyncClient() as client:
        out = await subtitles.fetch_subtitles(clients(client), 'tv', 'Dark', 1)
        assert 'préciser la saison' in await subtitles.fetch_subtitles(clients(client), 'tv', 'Dark')
    asked = sorted(c.request.url.query.decode() for c in download.calls)
    assert asked == ['seriesid=7&episodeid=701&language=fr&forced=False&hi=False',
                     'seriesid=7&episodeid=703&language=fr&forced=False&hi=False']  # l'épisode 2 les a déjà
    assert out == ('série « Dark », saison 1 : sous-titres en français ajoutés pour 1 sur 2 ; rien pour : S01E03 '
                   '(aucun sous-titre trouvé chez les fournisseurs)')


@respx.mock
async def test_sync_targets_the_subtitle_file_of_one_title():
    mock_library()
    respx.get(url__startswith=f'{BAZARR}/api/movies').mock(return_value=httpx.Response(200, json={'data': [
        {'radarrId': 3, 'audio_language': [], 'subtitles': [EN_EMBEDDED, {**FR_FILE, 'path': '/movies/Dune/Dune.fr.srt'}]}]}))
    respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(return_value=httpx.Response(200, json={'data': [episode(1, [EN_EMBEDDED])]}))
    sync = respx.patch(url__startswith=f'{BAZARR}/api/subtitles').mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        assert await subtitles.sync_subtitles(clients(client), 'movie', 'Dune') == 'film « Dune » : sous-titres en français recalés sur la vidéo'
        assert 'intégrés à la vidéo ne peuvent pas' in await subtitles.sync_subtitles(clients(client), 'tv', 'Dark', 1, 1, 'en')
        assert 'préciser la saison et l\'épisode' in await subtitles.sync_subtitles(clients(client), 'tv', 'Dark', 1)
    assert sync.call_count == 1
    assert dict(sync.calls[0].request.url.params) == {'action': 'sync', 'language': 'fr', 'path': '/movies/Dune/Dune.fr.srt',
                                                      'type': 'movie', 'id': '3', 'forced': 'False', 'hi': 'False'}

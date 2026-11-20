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


def mock_bazarr_profile(profile_id):
    """La série 7 telle que Bazarr la connaît (avec ou sans profil de langue), et les profils existants."""
    respx.get(url__startswith=f'{BAZARR}/api/series').mock(return_value=httpx.Response(200, json={'data': [{'sonarrSeriesId': 7, 'profileId': profile_id}]}))
    respx.get(f'{BAZARR}/api/system/languages/profiles').mock(return_value=httpx.Response(200, json=[
        {'profileId': 4, 'name': 'English', 'items': [{'language': 'en'}]}, {'profileId': 1, 'name': 'French', 'items': [{'language': 'fr'}]}]))
    return respx.post(url__startswith=f'{BAZARR}/api/series').mock(return_value=httpx.Response(204))


@respx.mock
async def test_fetch_gives_the_title_a_language_profile_then_downloads_only_what_is_missing(monkeypatch):
    monkeypatch.setattr(subtitles, 'POLL_S', 0)
    mock_library()
    assign = mock_bazarr_profile(None)  # sans profil, la recherche de Bazarr plante : on lui en donne un
    before = {'data': [episode(1, [EN_EMBEDDED]), episode(2, [FR_FILE]), episode(3, [])]}
    after = {'data': [episode(1, [EN_EMBEDDED, FR_FILE]), episode(2, [FR_FILE]), episode(3, [])]}
    respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(side_effect=[httpx.Response(200, json=before), httpx.Response(200, json=after)])
    download = respx.patch(url__startswith=f'{BAZARR}/api/episodes/subtitles').mock(return_value=httpx.Response(204))
    jobs = respx.get(f'{BAZARR}/api/system/jobs').mock(side_effect=[  # la file de Bazarr travaille encore, puis a fini
        httpx.Response(200, json={'data': [{'status': 'running'}, {'status': 'completed'}]}),
        httpx.Response(200, json={'data': [{'status': 'failed'}, {'status': 'completed'}]})])
    async with httpx.AsyncClient() as client:
        out = await subtitles.fetch_subtitles(clients(client), 'tv', 'Dark', 1)
        assert 'préciser la saison' in await subtitles.fetch_subtitles(clients(client), 'tv', 'Dark')
    assert assign.calls[0].request.url.query == b'seriesid=7&profileid=1'  # le profil qui contient le français
    asked = sorted(c.request.url.query.decode() for c in download.calls)
    assert asked == ['seriesid=7&episodeid=701&language=fr&forced=False&hi=False',
                     'seriesid=7&episodeid=703&language=fr&forced=False&hi=False']  # l'épisode 2 les a déjà
    assert jobs.call_count == 2
    assert out == ('série « Dark », saison 1 : sous-titres en français ajoutés pour 1 sur 2 ; rien pour : S01E03 '
                   '(aucun sous-titre trouvé chez les fournisseurs)')


@respx.mock
async def test_fetch_keeps_an_existing_profile_and_says_when_bazarr_is_still_working(monkeypatch):
    monkeypatch.setattr(subtitles, 'POLL_S', 0)
    monkeypatch.setattr(subtitles, 'SETTLE_TIMEOUT_S', 0)
    mock_library()
    assign = mock_bazarr_profile(1)
    respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(return_value=httpx.Response(200, json={'data': [episode(1, [])]}))
    respx.patch(url__startswith=f'{BAZARR}/api/episodes/subtitles').mock(return_value=httpx.Response(204))
    respx.get(f'{BAZARR}/api/system/jobs').mock(return_value=httpx.Response(200, json={'data': [{'status': 'running'}]}))
    async with httpx.AsyncClient() as client:
        out = await subtitles.fetch_subtitles(clients(client), 'tv', 'Dark', 1, 1)
        assert 'aucun profil de langue pour le es' not in out
    assert not assign.called
    assert out.endswith('ajoutés pour 0 sur 1 ; rien pour : S01E01 (recherche encore en cours, revérifier dans quelques minutes)')


@respx.mock
async def test_fetch_refuses_a_language_bazarr_has_no_profile_for():
    mock_library()
    assign = mock_bazarr_profile(None)
    respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(return_value=httpx.Response(200, json={'data': [episode(1, [])]}))
    download = respx.patch(url__startswith=f'{BAZARR}/api/episodes/subtitles').mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        out = await subtitles.fetch_subtitles(clients(client), 'tv', 'Dark', 1, 1, 'es')
    assert 'aucun profil de langue pour le espagnol' in out and not assign.called and not download.called


@respx.mock
async def test_sync_targets_the_subtitle_file_of_one_title():
    mock_library()
    respx.get(url__startswith=f'{BAZARR}/api/movies').mock(return_value=httpx.Response(200, json={'data': [
        {'radarrId': 3, 'audio_language': [], 'subtitles': [EN_EMBEDDED, {**FR_FILE, 'path': '/movies/Dune/Dune.fr.srt'}]}]}))
    respx.get(url__startswith=f'{BAZARR}/api/episodes').mock(return_value=httpx.Response(200, json={'data': [episode(1, [EN_EMBEDDED])]}))
    sync = respx.patch(url__startswith=f'{BAZARR}/api/subtitles').mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        assert (await subtitles.sync_subtitles(clients(client), 'movie', 'Dune')).startswith('film « Dune » : recalage des sous-titres en français lancé')
        assert 'intégrés à la vidéo ne peuvent pas' in await subtitles.sync_subtitles(clients(client), 'tv', 'Dark', 1, 1, 'en')
        assert 'préciser la saison et l\'épisode' in await subtitles.sync_subtitles(clients(client), 'tv', 'Dark', 1)
    assert sync.call_count == 1
    assert dict(sync.calls[0].request.url.params) == {'action': 'sync', 'language': 'fr', 'path': '/movies/Dune/Dune.fr.srt',
                                                      'type': 'movie', 'id': '3', 'forced': 'False', 'hi': 'False'}

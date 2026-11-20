import httpx
import respx

from library_agent.arr import ArrClients
from library_agent.config import Settings
from library_agent.followup import ACTIVE, DONE, WAITING, progress

SONARR, RADARR, SEERR = 'http://sonarr.test', 'http://radarr.test', 'http://seerr.test'
SINCE = 1_800_000_000.0  # 2027-01-15T08:00:00Z
BEFORE, AFTER = '2027-01-10T10:00:00Z', '2027-01-16T10:00:00Z'


def clients(client: httpx.AsyncClient) -> ArrClients:
    return ArrClients.from_settings(Settings(sonarr_url=SONARR, radarr_url=RADARR, jellyseerr_url=SEERR), client)


@respx.mock
async def test_a_replaced_movie_is_done_only_once_a_newer_file_is_there():
    movie = respx.get(f'{RADARR}/api/v3/movie/3')
    queue = respx.get(url__startswith=f'{RADARR}/api/v3/queue')
    ref = {'app': 'radarr', 'id': 3}
    async with httpx.AsyncClient() as client:
        movie.mock(return_value=httpx.Response(200, json={'hasFile': True, 'movieFile': {'dateAdded': BEFORE}}))  # l'ancien fichier
        queue.mock(return_value=httpx.Response(200, json={'records': []}))
        assert await progress(clients(client), ref, SINCE) == (WAITING, 'toujours en recherche')
        queue.mock(return_value=httpx.Response(200, json={'records': [
            {'movieId': 3, 'size': 1000, 'sizeleft': 380}, {'movieId': 99, 'size': 1000, 'sizeleft': 1000}]}))  # 99 : un autre film
        assert await progress(clients(client), ref, SINCE) == (ACTIVE, 'en cours de téléchargement (62 %)')
        movie.mock(return_value=httpx.Response(200, json={'hasFile': True, 'movieFile': {'dateAdded': AFTER}}))
        assert await progress(clients(client), ref, SINCE) == (DONE, 'c’est arrivé')


@respx.mock
async def test_a_season_counts_the_episodes_that_came_back():
    def episodes(new: int) -> httpx.Response:
        return httpx.Response(200, json=[
            {'id': 100 + n, 'seasonNumber': 1, 'hasFile': n <= new, 'episodeFile': {'dateAdded': AFTER}} for n in range(1, 4)
        ] + [{'id': 200, 'seasonNumber': 2, 'hasFile': True, 'episodeFile': {'dateAdded': AFTER}}])

    listing = respx.get(url__startswith=f'{SONARR}/api/v3/episode')
    respx.get(url__startswith=f'{SONARR}/api/v3/queue').mock(return_value=httpx.Response(200, json={'records': [
        {'seriesId': 7, 'seasonNumber': 2, 'size': 10, 'sizeleft': 5}]}))  # une autre saison : ne compte pas
    ref = {'app': 'sonarr', 'id': 7, 'season': 1, 'episode_ids': [101, 102, 103]}
    async with httpx.AsyncClient() as client:
        listing.mock(return_value=episodes(0))
        assert await progress(clients(client), ref, SINCE) == (WAITING, 'toujours en recherche')
        listing.mock(return_value=episodes(2))
        assert await progress(clients(client), ref, SINCE) == (ACTIVE, '2 épisode(s) sur 3 arrivé(s)')
        listing.mock(return_value=episodes(3))
        assert await progress(clients(client), ref, SINCE) == (DONE, 'c’est arrivé')


@respx.mock
async def test_a_request_follows_its_status_in_seerr():
    info = respx.get(f'{SEERR}/api/v1/tv/603')
    async with httpx.AsyncClient() as client:
        for status, expected in ((2, WAITING), (3, ACTIVE), (4, ACTIVE), (5, DONE), (None, WAITING)):
            info.mock(return_value=httpx.Response(200, json={'mediaInfo': {'status': status} if status else None}))
            assert (await progress(clients(client), {'app': 'seerr', 'type': 'tv', 'tmdb': 603}, SINCE))[0] == expected

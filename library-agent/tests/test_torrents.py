import httpx
import respx

from library_agent.arr import ArrClients
from library_agent.config import Settings
from library_agent.torrents import downloads_report

QB = 'https://box.example/qbittorrent'
TORRENTS = [
    {'name': 'Dune.Part.Two.2024.MULTi.1080p.WEB', 'state': 'downloading', 'progress': 0.62, 'dlspeed': 5_400_000,
     'eta': 754, 'num_seeds': 12, 'size': 14_200_000_000},
    {'name': 'From.S01.FRENCH.1080p', 'state': 'stalledDL', 'progress': 0.1, 'dlspeed': 0, 'eta': 8_640_000,
     'num_seeds': 0, 'size': 21_000_000_000},
    {'name': 'Dune.2021.MULTi.2160p', 'state': 'stalledUP', 'progress': 1, 'dlspeed': 0, 'eta': 8_640_000,
     'num_seeds': 3, 'size': 60_000_000_000},
]


def clients(client: httpx.AsyncClient, **kw) -> ArrClients:
    return ArrClients.from_settings(Settings(**kw), client)


@respx.mock
async def test_downloads_in_progress_with_speed_eta_and_stalls():
    route = respx.get(url__startswith=f'{QB}/api/v2/torrents/info').mock(return_value=httpx.Response(200, json=TORRENTS))
    async with httpx.AsyncClient() as client:
        report = await downloads_report(clients(client, qbittorrent_url=QB + '/', qbittorrent_api_key='qbt_k'))
        about_dune = await downloads_report(clients(client, qbittorrent_url=QB, qbittorrent_api_key='qbt_k'), 'dune')
    assert route.calls[0].request.headers['Authorization'] == 'Bearer qbt_k'  # clé d'API de qBittorrent >= 5.2
    assert 'X-Api-Key' not in route.calls[0].request.headers
    lines = report.splitlines()
    assert lines[0].startswith('2 téléchargement(s) en cours') and len(lines) == 3  # le terminé n'y est pas
    assert 'en téléchargement | 62 % | 5.4 Mo/s | reste 12 min | sources connectées: 12 | 14.2 Go' in lines[1]
    assert 'BLOQUÉ : aucune source ne répond | 10 %' in lines[2] and 'reste inconnu' in lines[2]
    assert about_dune.count('Dune.') == 2 and 'terminé | 100 % | 60.0 Go' in about_dune and 'From' not in about_dune


@respx.mock
async def test_downloads_without_configuration_or_match():
    respx.get(url__startswith=f'{QB}/api/v2/torrents/info').mock(return_value=httpx.Response(200, json=TORRENTS[2:]))
    async with httpx.AsyncClient() as client:
        assert 'non configuré' in await downloads_report(clients(client))
        configured = clients(client, qbittorrent_url=QB, qbittorrent_api_key='k')
        assert await downloads_report(configured) == 'aucun téléchargement en cours (1 terminés)'
        assert 'aucun téléchargement ne correspond à « Dark »' in await downloads_report(configured, 'Dark')

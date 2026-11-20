"""Sous-titres via Bazarr (API /api, en-tête X-API-KEY) : état, téléchargement, recalage.

Bazarr range les films et épisodes sous les identifiants de Radarr et de Sonarr : on retrouve d'abord le titre
dans ces applications (media._find), puis on interroge Bazarr avec son identifiant.
Rien ici ne supprime de fichier : un téléchargement ajoute un fichier de sous-titres à côté de la vidéo.
"""

import asyncio
from typing import Any

from .arr import ArrClient, ArrClients, ArrError
from .media import BAD_TYPE, _find

NOT_CONFIGURED = 'sous-titres non configurés (BAZARR_API_KEY)'
SEARCH_TIMEOUT_S = 90.0  # Bazarr interroge ses fournisseurs pendant la requête
SYNC_TIMEOUT_S = 150.0   # le recalage analyse la piste audio de la vidéo
BATCH_TIMEOUT_S = 120.0  # une saison entière : on rend ce qui est fait à ce moment-là
MAX_BATCH = 26
PARALLEL = 3
LANGUAGES = {'fr': 'français', 'en': 'anglais', 'es': 'espagnol', 'de': 'allemand', 'it': 'italien', 'pt': 'portugais'}


def _lang(code: str) -> str:
    return LANGUAGES.get(code, code)


def _has(entry: dict[str, Any], lang: str) -> bool:
    return any(s.get('code2') == lang for s in entry.get('subtitles') or [])


def _where(entry: dict[str, Any]) -> str:
    return f'S{entry.get("season", 0):02d}E{entry.get("episode", 0):02d}' if 'sonarrEpisodeId' in entry else 'film'


def _line(entry: dict[str, Any]) -> str:
    audio = ', '.join(str(a.get('name')) for a in entry.get('audio_language') or []) or '?'
    subs = ', '.join(f'{_lang(str(s.get("code2")))} ({"fichier" if s.get("path") else "intégré à la vidéo"})'
                     for s in entry.get('subtitles') or []) or 'aucun'
    return f'{_where(entry)} | audio: {audio} | sous-titres: {subs}'


async def _entries(clients: ArrClients, media_type: str, title: str, season: int,
                   episode: int) -> tuple[list[dict[str, Any]], str] | str:
    """Les fiches Bazarr visées (un film, ou les épisodes d'une saison) et leur libellé ; ou un message d'erreur."""
    media_type = media_type.lower()
    if media_type not in ('movie', 'tv'):
        return BAD_TYPE
    if clients.bazarr is None:
        return NOT_CONFIGURED
    item = await _find(clients, media_type, title)
    if not item:
        return f'« {title} » est introuvable dans la médiathèque'
    if media_type == 'movie':
        data = (await clients.bazarr.get('/api/movies', params={'radarrid[]': item['id']}) or {}).get('data') or []
        return data[:1], f'film « {item.get("title")} »'
    data = (await clients.bazarr.get('/api/episodes', params={'seriesid[]': item['id']}) or {}).get('data') or []
    data = sorted((e for e in data if (not season or e.get('season') == season) and (not episode or e.get('episode') == episode)),
                  key=lambda e: (e.get('season', 0), e.get('episode', 0)))
    label = f'série « {item.get("title")} »' + (f', saison {season}' if season else '') + (f', épisode {episode}' if episode else '')
    return data, label


async def subtitle_report(clients: ArrClients, media_type: str, title: str, season: int = 0, episode: int = 0) -> str:
    found = await _entries(clients, media_type, title, season, episode)
    if isinstance(found, str):
        return found
    entries, label = found
    if not entries:
        return f'{label} : aucun fichier vidéo connu, donc aucun sous-titre'
    if media_type.lower() == 'tv' and not season:  # série entière : un résumé par saison suffit
        seasons: dict[int, list[dict[str, Any]]] = {}
        for e in entries:
            seasons.setdefault(e.get('season', 0), []).append(e)
        return '\n'.join([f'Sous-titres de {label} :'] + [
            f'saison {n} : {len(eps)} épisode(s), {sum(_has(e, "fr") for e in eps)} avec sous-titres français'
            for n, eps in sorted(seasons.items())])
    return '\n'.join([f'Sous-titres de {label} :'] + [_line(e) for e in entries[:MAX_BATCH]])


def _download(bazarr: ArrClient, entry: dict[str, Any], lang: str):
    params = {'language': lang, 'forced': 'False', 'hi': 'False'}
    if 'sonarrEpisodeId' in entry:
        return bazarr.patch('/api/episodes/subtitles', {'seriesid': entry['sonarrSeriesId'], 'episodeid': entry['sonarrEpisodeId'], **params},
                            timeout=SEARCH_TIMEOUT_S)
    return bazarr.patch('/api/movies/subtitles', {'radarrid': entry['radarrId'], **params}, timeout=SEARCH_TIMEOUT_S)


async def fetch_subtitles(clients: ArrClients, media_type: str, title: str, season: int = 0, episode: int = 0,
                          lang: str = 'fr') -> str:
    """Cherche et ajoute les sous-titres `lang` là où ils manquent. Série : `season` obligatoire."""
    if media_type.lower() == 'tv' and not season:
        return 'pour une série, préciser la saison (et éventuellement l\'épisode)'
    found = await _entries(clients, media_type, title, season, episode)
    if isinstance(found, str):
        return found
    entries, label = found
    todo = [e for e in entries if not _has(e, lang)][:MAX_BATCH]
    if not entries:
        return f'{label} : aucun fichier vidéo connu'
    if not todo:
        return f'{label} : les sous-titres en {_lang(lang)} sont déjà là'
    gate = asyncio.Semaphore(PARALLEL)

    async def one(entry: dict[str, Any]) -> None:
        async with gate:
            try:
                await _download(clients.bazarr, entry, lang)
            except ArrError:
                pass  # « rien trouvé » et panne se lisent ensuite au même endroit : la relecture ci-dessous

    tasks = [asyncio.create_task(one(e)) for e in todo]
    _, late = await asyncio.wait(tasks, timeout=BATCH_TIMEOUT_S)
    for task in late:
        task.cancel()
    after = await _entries(clients, media_type, title, season, episode)  # on ne croit que ce que Bazarr montre ensuite
    now = {_where(e) for e in after[0] if _has(e, lang)} if not isinstance(after, str) else set()
    done = [_where(e) for e in todo if _where(e) in now]
    missing = [_where(e) for e in todo if _where(e) not in now]
    out = f'{label} : sous-titres en {_lang(lang)} ajoutés pour {len(done)} sur {len(todo)}'
    if missing:
        out += (f' ; rien pour : {", ".join(missing)}'
                + (' (recherche encore en cours pour certains, revérifier dans quelques minutes)' if late
                   else ' (aucun sous-titre trouvé chez les fournisseurs)'))
    return out


async def sync_subtitles(clients: ArrClients, media_type: str, title: str, season: int = 0, episode: int = 0,
                         lang: str = 'fr') -> str:
    """Recale sur la vidéo un fichier de sous-titres décalé (un film ou un épisode précis)."""
    if media_type.lower() == 'tv' and not (season and episode):
        return 'pour une série, préciser la saison et l\'épisode à recaler'
    found = await _entries(clients, media_type, title, season, episode)
    if isinstance(found, str):
        return found
    entries, label = found
    if not entries:
        return f'{label} : aucun fichier vidéo connu'
    entry = entries[0]
    sub = next((s for s in entry.get('subtitles') or [] if s.get('code2') == lang and s.get('path')), None)
    if sub is None:
        return (f'{label} : aucun fichier de sous-titres en {_lang(lang)} à recaler '
                '(les sous-titres intégrés à la vidéo ne peuvent pas être recalés)')
    is_episode = 'sonarrEpisodeId' in entry
    await clients.bazarr.patch('/api/subtitles', {
        'action': 'sync', 'language': lang, 'path': sub['path'], 'type': 'episode' if is_episode else 'movie',
        'id': entry['sonarrEpisodeId'] if is_episode else entry['radarrId'], 'forced': 'False', 'hi': 'False',
    }, timeout=SYNC_TIMEOUT_S)
    return f'{label} : sous-titres en {_lang(lang)} recalés sur la vidéo'

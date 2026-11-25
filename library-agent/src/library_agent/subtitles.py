"""Sous-titres via Bazarr (API /api, en-tête X-API-KEY) : état, téléchargement, recalage.

Bazarr range les films et épisodes sous les identifiants de Radarr et de Sonarr : on retrouve d'abord le titre
dans ces applications (media.find_media), puis on interroge Bazarr avec son identifiant.
Rien ici ne supprime de fichier : un téléchargement ajoute un fichier de sous-titres à côté de la vidéo.

Deux comportements de Bazarr (1.6) constatés sur l'instance réelle, dont ce module dépend :
- Bazarr ne sait chercher que pour un titre qui a un « profil de langue » ; sans lui la recherche plante chez lui.
  On attribue donc au titre le profil qui contient la langue demandée, ce qui met aussi ce titre sous la
  surveillance de Bazarr (il cherchera de lui-même les sous-titres manquants des autres épisodes).
- Télécharger ou recaler rend la main tout de suite (204) : le travail part dans la file de tâches de Bazarr.
  On attend que cette file se vide, puis on relit ce que Bazarr montre.
"""

import asyncio
import time
from typing import Any

from .arr import ArrClient, ArrClients, ArrError
from .media import BAD_TYPE, find_media

NOT_CONFIGURED = 'sous-titres non configurés (BAZARR_API_KEY)'
SETTLE_TIMEOUT_S = 90.0  # attente de la file de tâches de Bazarr ; au-delà on rend ce qui est fait à ce moment-là
POLL_S = 3.0
MAX_BATCH = 26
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
                   episode: int) -> tuple[list[dict[str, Any]], str, dict[str, Any]] | str:
    """Les fiches Bazarr visées (un film, ou les épisodes d'une saison), leur libellé, et le titre auquel elles
    appartiennent ({'kind': 'movies' | 'series', 'key': nom du paramètre Bazarr, 'id': identifiant}) ; ou un message d'erreur."""
    media_type = media_type.lower()
    if media_type not in ('movie', 'tv'):
        return BAD_TYPE
    if clients.bazarr is None:
        return NOT_CONFIGURED
    item = await find_media(clients, media_type, title)
    if not item:
        return f'« {title} » est introuvable dans la médiathèque'
    if media_type == 'movie':
        data = (await clients.bazarr.get('/api/movies', params={'radarrid[]': item['id']}) or {}).get('data') or []
        return data[:1], f'film « {item.get("title")} »', {'kind': 'movies', 'key': 'radarrid', 'id': item['id']}
    data = (await clients.bazarr.get('/api/episodes', params={'seriesid[]': item['id']}) or {}).get('data') or []
    data = sorted((e for e in data if (not season or e.get('season') == season) and (not episode or e.get('episode') == episode)),
                  key=lambda e: (e.get('season', 0), e.get('episode', 0)))
    label = f'série « {item.get("title")} »' + (f', saison {season}' if season else '') + (f', épisode {episode}' if episode else '')
    return data, label, {'kind': 'series', 'key': 'seriesid', 'id': item['id']}


async def subtitle_report(clients: ArrClients, media_type: str, title: str, season: int = 0, episode: int = 0) -> str:
    found = await _entries(clients, media_type, title, season, episode)
    if isinstance(found, str):
        return found
    entries, label, _ = found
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


async def _ensure_lang_profile(bazarr: ArrClient, parent: dict[str, Any], lang: str) -> str | None:
    """Donne au titre un profil de langue contenant `lang` s'il n'en a pas. Rend un message d'erreur, ou None."""
    current = (await bazarr.get(f'/api/{parent["kind"]}', params={f'{parent["key"]}[]': parent['id']}) or {}).get('data') or [{}]
    if current[0].get('profileId'):
        return None
    profiles = await bazarr.get('/api/system/languages/profiles') or []
    profile = next((p for p in profiles if any(i.get('language') == lang for i in p.get('items') or [])), None)
    if profile is None:
        return (f'aucun profil de langue pour le {_lang(lang)} n\'existe dans l\'outil de sous-titres : '
                'l\'administrateur doit en créer un')
    await bazarr.post(f'/api/{parent["kind"]}', params={parent['key']: parent['id'], 'profileid': profile['profileId']})
    return None


async def _settled(bazarr: ArrClient) -> bool:
    """Attend que Bazarr ait fini ses tâches en file. False si elles tournent encore au bout du délai."""
    deadline = time.monotonic() + SETTLE_TIMEOUT_S
    while True:
        jobs = (await bazarr.get('/api/system/jobs') or {}).get('data') or []
        if all(job.get('status') in ('completed', 'failed') for job in jobs):
            return True
        if time.monotonic() + POLL_S > deadline:
            return False
        await asyncio.sleep(POLL_S)


async def fetch_subtitles(clients: ArrClients, media_type: str, title: str, season: int = 0, episode: int = 0,
                          lang: str = 'fr') -> str:
    """Cherche et ajoute les sous-titres `lang` là où ils manquent. Série : `season` obligatoire."""
    if media_type.lower() == 'tv' and not season:
        return 'pour une série, préciser la saison (et éventuellement l\'épisode)'
    found = await _entries(clients, media_type, title, season, episode)
    if isinstance(found, str):
        return found
    entries, label, parent = found
    todo = [e for e in entries if not _has(e, lang)][:MAX_BATCH]
    if not entries:
        return f'{label} : aucun fichier vidéo connu'
    if not todo:
        return f'{label} : les sous-titres en {_lang(lang)} sont déjà là'
    bazarr = clients.bazarr
    refused = await _ensure_lang_profile(bazarr, parent, lang)
    if refused:
        return refused
    wanted = {'language': lang, 'forced': 'False', 'hi': 'False'}
    for entry in todo:  # chaque appel met une tâche en file chez Bazarr et rend la main
        try:
            if 'sonarrEpisodeId' in entry:
                await bazarr.patch('/api/episodes/subtitles', {'seriesid': entry['sonarrSeriesId'], 'episodeid': entry['sonarrEpisodeId'], **wanted})
            else:
                await bazarr.patch('/api/movies/subtitles', {'radarrid': entry['radarrId'], **wanted})
        except ArrError:
            pass  # refus et « rien trouvé » se lisent ensuite au même endroit : la relecture ci-dessous
    finished = await _settled(bazarr)
    after = await _entries(clients, media_type, title, season, episode)  # on ne croit que ce que Bazarr montre ensuite
    now = {_where(e) for e in after[0] if _has(e, lang)} if not isinstance(after, str) else set()
    done = [_where(e) for e in todo if _where(e) in now]
    missing = [_where(e) for e in todo if _where(e) not in now]
    out = f'{label} : sous-titres en {_lang(lang)} ajoutés pour {len(done)} sur {len(todo)}'
    if missing:
        out += (f' ; rien pour : {", ".join(missing)}'
                + (' (aucun sous-titre trouvé chez les fournisseurs)' if finished
                   else ' (recherche encore en cours, revérifier dans quelques minutes)'))
    return out


async def sync_subtitles(clients: ArrClients, media_type: str, title: str, season: int = 0, episode: int = 0,
                         lang: str = 'fr') -> str:
    """Recale sur la vidéo un fichier de sous-titres décalé (un film ou un épisode précis)."""
    if media_type.lower() == 'tv' and not (season and episode):
        return 'pour une série, préciser la saison et l\'épisode à recaler'
    found = await _entries(clients, media_type, title, season, episode)
    if isinstance(found, str):
        return found
    entries, label, _ = found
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
    })
    return (f'{label} : recalage des sous-titres en {_lang(lang)} lancé ; il prend une à deux minutes, '
            'puis il faut relancer la lecture pour le voir')

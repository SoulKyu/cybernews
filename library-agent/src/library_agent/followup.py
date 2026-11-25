"""Où en est ce que l'utilisateur a demandé ou fait remplacer : arrivé, en cours, toujours en recherche.

Lu directement dans Sonarr, Radarr et Jellyseerr, sans passer par le modèle : la page l'affiche à chaque ouverture.
Une référence (`ref`) dit où regarder — contrat typé ci-dessous (sérialisé en JSON par store.add_followup) :
  RadarrRef  un film, SonarrRef des épisodes d'une saison, SeerrRef une demande d'ajout.
"""

from datetime import UTC, datetime
from typing import Any, Literal, TypedDict

from .arr import ArrClients


class SeerrRef(TypedDict):
    app: Literal['seerr']
    type: Literal['movie', 'tv']
    tmdb: int


class RadarrRef(TypedDict):
    app: Literal['radarr']
    id: int


class SonarrRef(TypedDict):
    app: Literal['sonarr']
    id: int
    season: int
    episode_ids: list[int]


FollowRef = SeerrRef | RadarrRef | SonarrRef

DONE, ACTIVE, WAITING = 'done', 'active', 'waiting'


def _after(stamp: Any, since: float) -> bool:
    """`stamp` (date ISO d'une application) est-il postérieur à `since` (secondes Unix) ?"""
    try:
        when = datetime.fromisoformat(str(stamp))
    except ValueError:
        return False
    return (when if when.tzinfo else when.replace(tzinfo=UTC)).timestamp() > since


def _downloading(queue: Any, **only: Any) -> str | None:
    """Phrase d'avancement si la file d'attente contient ce titre (filtré ici : on ne se fie pas au tri de l'application)."""
    records = [r for r in (queue.get('records', []) if isinstance(queue, dict) else [])
               if all(r.get(k) == v for k, v in only.items())]
    if not records:
        return None
    size, left = sum(r.get('size') or 0 for r in records), sum(r.get('sizeleft') or 0 for r in records)
    return f'en cours de téléchargement ({round(100 * (1 - left / size))} %)' if size else 'en cours de téléchargement'


async def progress(clients: ArrClients, ref: FollowRef, since: float) -> tuple[str, str]:
    """(état, phrase) : état DONE, ACTIVE ou WAITING. Lève ArrError si l'application ne répond pas."""
    if ref['app'] == 'seerr':
        info = await clients.jellyseerr.get(f'/api/v1/{ref["type"]}/{ref["tmdb"]}')
        status = (info.get('mediaInfo') or {}).get('status')  # 2 en attente, 3 en traitement, 4 partiel, 5 disponible
        return {5: (DONE, 'c’est arrivé'), 4: (ACTIVE, 'une partie est déjà arrivée'),
                3: (ACTIVE, 'en cours de récupération'), 2: (WAITING, 'en attente de validation')}.get(status, (WAITING, 'demande enregistrée'))
    if ref['app'] == 'radarr':
        movie = await clients.radarr.get(f'/api/v3/movie/{ref["id"]}')
        if movie.get('hasFile') and _after((movie.get('movieFile') or {}).get('dateAdded'), since):
            return DONE, 'c’est arrivé'
        queue = await clients.radarr.get('/api/v3/queue', params={'movieId': ref['id'], 'pageSize': 50})
        busy = _downloading(queue, movieId=ref['id'])
        return (ACTIVE, busy) if busy else (WAITING, 'toujours en recherche')
    season, wanted = ref.get('season'), set(ref.get('episode_ids') or [])
    episodes = await clients.sonarr.get('/api/v3/episode', params={'seriesId': ref['id'], 'seasonNumber': season,
                                                                  'includeEpisodeFile': 'true'})
    scope = [e for e in episodes or [] if e.get('seasonNumber') == season and (not wanted or e.get('id') in wanted)]
    expected = len(wanted) or sum(1 for e in scope if e.get('hasFile'))
    arrived = sum(1 for e in scope if e.get('hasFile') and _after((e.get('episodeFile') or {}).get('dateAdded'), since))
    if arrived and arrived >= expected:
        return DONE, 'c’est arrivé'
    if arrived:
        return ACTIVE, f'{arrived} épisode(s) sur {expected} arrivé(s)'
    queue = await clients.sonarr.get('/api/v3/queue', params={'seriesId': ref['id'], 'pageSize': 100})
    busy = _downloading(queue, seriesId=ref['id'], seasonNumber=season)
    return (ACTIVE, busy) if busy else (WAITING, 'toujours en recherche')

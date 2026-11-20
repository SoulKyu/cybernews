"""Agent pydantic-ai « médiathèque » : diagnostic (Sonarr/Radarr/Prowlarr), demandes (Jellyseerr), fichiers,
versions et qualité (media.py). Les actions qui suppriment ou remplacent passent par une confirmation en deux tours.

Les fonctions métier sont des async functions pures (testables avec respx) ; les tools de
l'agent n'en sont que des wrappers qui rendent une chaîne (un tool ne lève jamais).
"""

import functools
import re
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic_ai import Agent, RunContext
from pydantic_ai.models import Model

from . import media, subtitles, torrents
from .arr import ArrClients, ArrError
from .config import Settings

# La personnalité et les règles de l'assistant vivent dans soul.md, à côté de ce fichier : c'est le texte à
# retoucher pour changer son ton, pas le code.
SYSTEM_PROMPT = (Path(__file__).parent / 'soul.md').read_text(encoding='utf-8')

_NON_ALNUM = re.compile(r'[^a-z0-9]+')
_TOOL_NAMES = re.compile(r'\b(?:Sonarr|Radarr|Prowlarr|Jellyseerr|Overseerr|Seerr|Jellyfin|Bazarr|qBittorrent)\b', re.IGNORECASE)


def plain_words(text: str) -> str:
    """Filet de sécurité derrière soul.md : aucun nom de logiciel n'arrive à l'utilisateur, qui ne connaît que LA TV."""
    return _TOOL_NAMES.sub('LA TV', text)


def norm_title(s: str) -> str:
    s = unicodedata.normalize('NFKD', s).encode('ascii', 'ignore').decode()
    return _NON_ALNUM.sub(' ', s.lower()).strip()


def _pick(d: dict[str, Any], keys: list[str]) -> dict[str, Any]:
    return {k: d[k] for k in keys if k in d}


def _best_match(items: list[dict[str, Any]], title: str, keys: list[str]) -> dict[str, Any] | None:
    """Match exact (normalisé) puis substring ; None si aucun candidat."""
    target = norm_title(title)
    if not target:
        return None
    for it in items:
        for k in keys:
            if k in it and norm_title(str(it[k])) == target:
                return it
    for it in items:
        for k in keys:
            if k in it and target in norm_title(str(it[k])):
                return it
    return None


# ---------- lecture (fonctions pures) ----------


async def system_status(clients: ArrClients) -> str:
    out = []
    for name, c in (('sonarr', clients.sonarr), ('radarr', clients.radarr),
                    ('prowlarr', clients.prowlarr), ('jellyseerr', clients.jellyseerr)):
        if name in ('sonarr', 'radarr'):
            path = '/api/v3/system/status'
        elif name == 'prowlarr':
            path = '/api/v1/system/status'
        else:
            path = '/api/v1/status'  # Jellyseerr n'a pas /api/v1/system/status
        try:
            s = await c.get(path)
            version = s.get('version') or s.get('commitTag') or '?'
            if not version.startswith('v'):
                version = 'v' + version
            out.append(f'{name}: {version} ({s.get("appName") or s.get("status") or name})')
        except ArrError as e:
            out.append(f'{name}: INDISPONIBLE ({e.status or "connexion"})')
    return '\n'.join(out)


async def find_series(clients: ArrClients, title: str) -> dict[str, Any] | None:
    series = await clients.sonarr.get('/api/v3/series')
    return _best_match(series, title, ['title', 'sortTitle', 'originalTitle'])


async def find_movie(clients: ArrClients, title: str) -> dict[str, Any] | None:
    movies = await clients.radarr.get('/api/v3/movie')
    return _best_match(movies, title, ['title', 'sortTitle', 'originalTitle'])


async def series_report(clients: ArrClients, title: str) -> str:
    s = await find_series(clients, title)
    if not s:
        lookup = await clients.sonarr.get('/api/v3/series/lookup', params={'term': title})
        if not lookup:
            return f'aucune série trouvée pour « {title} » dans Sonarr (ni en bibliothèque ni via lookup TVDB/TMDB)'
        best = _best_match(lookup, title, ['title', 'originalTitle']) or lookup[0]
        return (f'« {title} » n\'est PAS dans la bibliothèque Sonarr. Résultat lookup le plus proche : '
                f'{best.get("title")} ({best.get("year")}, tvdbId={best.get("tvdbId")}) — à ajouter via Jellyseerr si souhaité')
    sid = s['id']
    qp = await clients.sonarr.get(f'/api/v3/qualityprofile/{s.get("qualityProfileId")}')
    # Sonarr v4 a supprimé les Language Profiles : la langue vient du payload série (originalLanguage)
    # et des custom formats ; ne JAMAIS appeler /api/v3/languageprofile (404 en v4).
    lang = (s.get('originalLanguage') or {}).get('name') or 'inconnue'
    cf = await clients.sonarr.get('/api/v3/customformat')
    series_cf = {c['id']: c['name'] for c in cf}
    lang_cf = [series_cf.get(cf_id) for cf_id in (s.get('customFormatIds') or []) if cf_id in series_cf]
    episodes = await clients.sonarr.get('/api/v3/episode', params={'seriesId': sid})
    monitored = [e for e in episodes if e.get('monitored')]
    missing = [e for e in monitored if not e.get('hasFile')]
    queue = await clients.sonarr.get('/api/v3/queue', params={'seriesId': sid, 'pageSize': 50})
    history = await clients.sonarr.get('/api/v3/history/series', params={'seriesId': sid})
    lines = [
        f'Série: {s.get("title")} ({s.get("year")}) — statut={s.get("status")}, monitored={s.get("monitored")}, '
        f'path={s.get("path")}',
        f'Profil qualité: {qp.get("name")} (id={s.get("qualityProfileId")}) ; langue d\'origine: {lang}'
        + (f' ; custom formats: {", ".join(lang_cf)}' if lang_cf else ''),
        f'Épisodes: total={len(episodes)}, monitorés={len(monitored)}, manquants(sans fichier)={len(missing)}',
    ]
    if missing:
        by_season: dict[int, list[str]] = {}
        for e in missing[:40]:
            by_season.setdefault(e.get('seasonNumber', 0), []).append(f'S{e.get("seasonNumber"):02d}E{e.get("episodeNumber"):02d} {e.get("title", "")}')
        lines.append('Épisodes manquants: ' + '; '.join(f'S{s}: {", ".join(eps[:8])}' for s, eps in sorted(by_season.items()))[:1500])
    q_items = queue.get('records', []) if isinstance(queue, dict) else []
    if q_items:
        lines.append('File d\'attente: ' + '; '.join(
            f'{q.get("title")} [{q.get("status")}/{q.get("trackedDownloadStatus")}] '
            f'{(q.get("messages") or [{}])[0].get("message", "")}'[:160] for q in q_items[:10]))
    if history:
        recent = sorted(history, key=lambda h: h.get('date', ''), reverse=True)[:8]
        lines.append('Historique récent: ' + '; '.join(
            f'{h.get("date", "")[:10]} eventType={h.get("eventType")} {h.get("sourceTitle", "")} '
            f'qualité={h.get("data", {}).get("quality", "")} langues={h.get("data", {}).get("languages", "")}'[:200]
            for h in recent))
    return '\n'.join(lines)


async def movie_report(clients: ArrClients, title: str) -> str:
    m = await find_movie(clients, title)
    if not m:
        lookup = await clients.radarr.get('/api/v3/movie/lookup', params={'term': title})
        if not lookup:
            return f'aucun film trouvé pour « {title} » dans Radarr (ni en bibliothèque ni via lookup TMDB)'
        best = _best_match(lookup, title, ['title', 'originalTitle']) or lookup[0]
        return (f'« {title} » n\'est PAS dans la bibliothèque Radarr. Résultat lookup le plus proche : '
                f'{best.get("title")} ({best.get("year")}, tmdbId={best.get("tmdbId")}) — à ajouter via Jellyseerr si souhaité')
    mid = m['id']
    qp = await clients.radarr.get(f'/api/v3/qualityprofile/{m.get("qualityProfileId")}')
    queue = await clients.radarr.get('/api/v3/queue', params={'movieId': mid, 'pageSize': 20})
    history = await clients.radarr.get('/api/v3/history/movie', params={'movieId': mid})
    lines = [
        f'Film: {m.get("title")} ({m.get("year")}) — statut={m.get("status")}, monitored={m.get("monitored")}, '
        f'hasFile={m.get("hasFile")}, path={m.get("path")}',
        f'Profil qualité: {qp.get("name")} (id={m.get("qualityProfileId")}), minimumAvailability={m.get("minimumAvailability")}',
    ]
    q_items = queue.get('records', []) if isinstance(queue, dict) else []
    if q_items:
        lines.append('File d\'attente: ' + '; '.join(
            f'{q.get("title")} [{q.get("status")}/{q.get("trackedDownloadStatus")}] '
            f'{(q.get("messages") or [{}])[0].get("message", "")}'[:160] for q in q_items[:10]))
    else:
        lines.append('File d\'attente: vide pour ce film')
    if history:
        recent = sorted(history, key=lambda h: h.get('date', ''), reverse=True)[:8]
        lines.append('Historique récent: ' + '; '.join(
            f'{h.get("date", "")[:10]} eventType={h.get("eventType")} {h.get("sourceTitle", "")} '
            f'qualité={h.get("data", {}).get("quality", "")}'[:200] for h in recent))
    return '\n'.join(lines)


async def queue_report(clients: ArrClients) -> str:
    parts = []
    for name, c, extra in (('sonarr', clients.sonarr, {'pageSize': 30}), ('radarr', clients.radarr, {'pageSize': 30})):
        q = await c.get('/api/v3/queue', params=extra)
        records = q.get('records', []) if isinstance(q, dict) else []
        parts.append(f'--- file {name}: {q.get("totalRecords", len(records))} item(s) ---')
        if not records:
            parts.append('(vide)')
        for r in records[:15]:
            msgs = '; '.join(m.get('message', '') for m in (r.get('messages') or []) if m.get('message'))
            parts.append(
                f'{r.get("title")} | statut={r.get("status")}DL={r.get("trackedDownloadStatus")}/{r.get("trackedDownloadState")} '
                f'| qualité={r.get("quality", {}).get("quality", {}).get("name")} | taille={(r.get("sizeleft") or r.get("size") or 0) / 1e9:.2f}Go restant | {msgs}'[:300]
            )
    return '\n'.join(parts)


async def recent_history(clients: ArrClients, limit: int = 20) -> str:
    parts = []
    for name, c in (('sonarr', clients.sonarr), ('radarr', clients.radarr)):
        h = await c.get('/api/v3/history', params={'page': 1, 'pageSize': limit, 'sortKey': 'date', 'sortDirection': 'descending'})
        records = h.get('records', []) if isinstance(h, dict) else []
        parts.append(f'--- historique {name} ({len(records)} derniers) ---')
        for r in records[:limit]:
            d = r.get('data', {})
            parts.append(
                f'{r.get("date", "")[:16]} eventType={r.get("eventType")} | {r.get("sourceTitle", r.get("series", {}).get("title", r.get("movie", {}).get("title", "")))} '
                f'| qualité={d.get("quality", "")} | langues={d.get("languages", "")} | indexer={d.get("indexer", "")} | échec={d.get("downloadFailed", "")}'[:300]
            )
    return '\n'.join(parts)


async def indexer_health(clients: ArrClients) -> str:
    indexers = await clients.prowlarr.get('/api/v1/indexer')
    lines = [f'--- prowlarr: {len(indexers)} indexeur(s) ---']
    for ix in indexers:
        lines.append(
            f'{ix.get("name")} | enabled={ix.get("enable")} priority={ix.get("priority")} '
            f'capas={",".join((ix.get("capabilities") or {}).get("search", {}).get("available", []) if isinstance(ix.get("capabilities"), dict) else [])}'[:220]
        )
    hist = await clients.prowlarr.get('/api/v1/history', params={'page': 1, 'pageSize': 50, 'sort': 'date', 'order': 'descending'})
    records = hist.get('records', []) if isinstance(hist, dict) else []
    fails = [r for r in records if r.get('eventType') in (3, 8) or not r.get('successful', True)]
    lines.append(f'historique prowlarr: {len(records)} entrées, {len(fails)} échec(s) récent(s)')
    for r in fails[:8]:
        d = r.get('data', {})
        lines.append(f'  échec {r.get("date", "")[:16]} indexerId={r.get("indexerId")} | {str(d.get("message", ""))[:160]}')
    return '\n'.join(lines)


async def jellyseerr_search(clients: ArrClients, query: str) -> str:
    res = await clients.jellyseerr.get('/api/v1/search', params={'query': query})
    results = res.get('results', []) if isinstance(res, dict) else []
    if not results:
        return f'jellyseerr: aucun résultat pour « {query} »'
    lines = []
    for r in results[:10]:
        lines.append(f'{r.get("mediaType")} | {r.get("title") or r.get("name")} ({r.get("releaseDate", "")[:4]}) | '
                     f'mediaId={r.get("id")} | dispo={r.get("mediaInfo", {}).get("status") if r.get("mediaInfo") else "nouveau"}')
    return '\n'.join(lines)


async def jellyseerr_request(clients: ArrClients, media_type: str, title: str, seasons: str = 'all',
                             on_request: Any = None) -> str:
    """Cherche sur Jellyseerr puis pose la demande (idempotent : si déjà demandé, le dit).
    `on_request(titre, référence)` est appelé quand une demande existe à la sortie, pour le suivi (followup.py).

    Ne pose JAMAIS de demande sur un match ambigu : sans correspondance (exacte ou substring),
    rend la liste des candidats pour que l'utilisateur précise.
    """
    media_type = media_type.lower()
    if media_type not in ('movie', 'tv'):
        return f'media_type doit être "movie" ou "tv" (reçu {media_type!r})'
    if media_type == 'tv' and seasons != 'all':
        parts = [s.strip() for s in seasons.split(',') if s.strip()]
        if not parts or not all(p.isdigit() for p in parts):
            return f'saisons invalide: {seasons!r} (attendu: "all" ou "1,2,3")'
        season_list = [int(p) for p in parts]
    else:
        season_list = None
    res = await clients.jellyseerr.get('/api/v1/search', params={'query': title})
    results = [r for r in (res.get('results', []) if isinstance(res, dict) else [])
               if r.get('mediaType') == media_type]
    if not results:
        return f'jellyseerr: aucun résultat {media_type} pour « {title} »'
    best = _best_match(results, title, ['title', 'name', 'originalTitle'])
    if best is None:
        cands = '; '.join(f'{r.get("title") or r.get("name")} ({r.get("releaseDate", "")[:4]}, id={r.get("id")})'
                          for r in results[:5])
        return f'aucun match sûr pour « {title} » — NE RIEN demandé. Candidats: {cands}. Précise le titre exact.'
    media_id = best.get('id')

    def requested() -> None:
        if on_request is not None:
            on_request(str(best.get('title') or best.get('name')), {'app': 'seerr', 'type': media_type, 'tmdb': media_id})
    # dédup : pagine les demandes existantes (take=200 ne suffit pas au-delà)
    seen: set[tuple[str, int]] = set()
    for skip in range(0, 1000, 200):
        existing = await clients.jellyseerr.get('/api/v1/request', params={'take': 200, 'skip': skip})
        page = existing.get('results', []) if isinstance(existing, dict) else []
        for req in page:
            mi = req.get('media', {})
            if mi.get('mediaType') == media_type and mi.get('tmdbId') == media_id:
                requested()
                return (f'« {best.get("title") or best.get("name")} » est DÉJÀ demandé sur Jellyseerr '
                        f'(request id={req.get("id")}, statut={req.get("status")}, '
                        f'demandé par {req.get("requestedBy", {}).get("displayName", "?")})')
            seen.add((mi.get('mediaType', ''), mi.get('tmdbId', 0)))
        if len(page) < 200:
            break
    body: dict[str, Any] = {'mediaType': media_type, 'mediaId': media_id}
    if media_type == 'tv':
        body['seasons'] = 'all' if season_list is None else season_list
    created = await clients.jellyseerr.post('/api/v1/request', body)
    requested()
    return (f'demande posée sur Jellyseerr: « {best.get("title") or best.get("name")} » ({media_type}, mediaId={media_id}) '
            f'-> request id={created.get("id")}, statut={created.get("status")}')


async def force_search(clients: ArrClients, media_type: str, title: str) -> str:
    """Relance une recherche manuelle (commande *arr) sur un média existant."""
    media_type = media_type.lower()
    if media_type == 'tv':
        s = await find_series(clients, title)
        if not s:
            return f'série « {title} » inconnue de Sonarr (l\'ajouter d\'abord)'
        await clients.sonarr.post('/api/v3/command', {'name': 'SeriesSearch', 'seriesId': s['id']})
        return f'recherche relancée sur Sonarr pour « {s.get("title")} » (SeriesSearch id={s["id"]})'
    if media_type == 'movie':
        m = await find_movie(clients, title)
        if not m:
            return f'film « {title} » inconnu de Radarr (l\'ajouter d\'abord)'
        await clients.radarr.post('/api/v3/command', {'name': 'MoviesSearch', 'movieIds': [m['id']]})
        return f'recherche relancée sur Radarr pour « {m.get("title")} » (MoviesSearch id={m["id"]})'
    return f'media_type doit être "tv" ou "movie" (reçu {media_type!r})'


# ---------- agent pydantic-ai ----------


@dataclass
class AgentDeps:
    clients: ArrClients
    settings: Settings
    audit: Any = None  # callable(action: str, detail: str) — renseigné par le serveur (SQLite + métrique)
    follow: Any = None  # callable(label: str, ref: dict) — demande à suivre jusqu'à son arrivée (followup.py)
    # État de la conversation, gardé par le serveur d'un message à l'autre : 'turn' (numéro du message en cours),
    # 'actions' (actions proposées, en attente de confirmation), 'releases' (dernière recherche manuelle),
    # 'step' (ce que l'agent fait en ce moment, montré à l'utilisateur pendant l'attente).
    state: dict[str, Any] = field(default_factory=lambda: {'turn': 1})


ACTION_TTL_S = 900  # une proposition non confirmée s'éteint ; elle ne vaut de toute façon que pour le message suivant
MAX_ACTIONS = 4  # actions préparées dans un même message et confirmées d'un seul oui, toutes sur le même titre
RELEASES_TTL_S = 1200  # les applications gardent leurs résultats de recherche 30 min : au-delà, la version n'existe plus


def build_agent(model: Model) -> Agent[AgentDeps, str]:
    agent: Agent[AgentDeps, str] = Agent(model, deps_type=AgentDeps, instructions=SYSTEM_PROMPT, output_type=str)

    def _failure(e: Exception) -> str:
        if isinstance(e, ArrError):
            return (f'erreur {e.app}: {"HTTP " + str(e.status) if e.status else "connexion refusée"} '
                    '— vérifier que le service tourne et la clé API')
        return f'erreur interne: {type(e).__name__}'

    async def _run(fn, *args) -> str:
        try:
            return await fn(*args)
        except Exception as e:  # un tool ne lève jamais
            return _failure(e)

    def tool(step: str):
        """Déclare un outil. `step` est la phrase montrée à l'utilisateur pendant que l'outil travaille."""
        def register(fn):
            @functools.wraps(fn)
            async def run(ctx: RunContext[AgentDeps], *args, **kwargs):
                ctx.deps.state['step'] = step
                return await fn(ctx, *args, **kwargs)
            return agent.tool(run)
        return register

    @tool('Je vérifie que tout fonctionne…')
    async def status_systemes(ctx: RunContext[AgentDeps]) -> str:
        """Versions et santé de Sonarr, Radarr, Prowlarr, Jellyseerr."""
        return await _run(system_status, ctx.deps.clients)

    @tool('Je regarde où en est cette série…')
    async def statut_serie(ctx: RunContext[AgentDeps], titre: str) -> str:
        """Pourquoi une série n'est pas téléchargée : épisodes manquants, profils qualité/langue, file d'attente, historique."""
        return await _run(series_report, ctx.deps.clients, titre)

    @tool('Je regarde où en est ce film…')
    async def statut_film(ctx: RunContext[AgentDeps], titre: str) -> str:
        """Pourquoi un film n'est pas téléchargé : statut Radarr, file d'attente, historique."""
        return await _run(movie_report, ctx.deps.clients, titre)

    @tool('Je regarde les téléchargements…')
    async def file_attente(ctx: RunContext[AgentDeps]) -> str:
        """File d'attente (queue) de Sonarr et Radarr : items en cours, bloqués, messages d'erreur."""
        return await _run(queue_report, ctx.deps.clients)

    @tool('Je regarde ce qui s’est passé récemment…')
    async def historique_recent(ctx: RunContext[AgentDeps], limite: int = 20) -> str:
        """Derniers événements de grab/import/échec de Sonarr et Radarr."""
        return await _run(recent_history, ctx.deps.clients, max(1, min(limite, 50)))

    @tool('Je vérifie les sources…')
    async def sante_indexeurs(ctx: RunContext[AgentDeps]) -> str:
        """Indexeurs Prowlarr (activés, priorités) et échecs récents de recherche/grab."""
        return await _run(indexer_health, ctx.deps.clients)

    @tool('Je cherche ce titre…')
    async def recherche_jellyseerr(ctx: RunContext[AgentDeps], query: str) -> str:
        """Recherche un film ou une série sur Jellyseerr (TMDB) sans rien demander."""
        return await _run(jellyseerr_search, ctx.deps.clients, query)

    def _audit(ctx: RunContext[AgentDeps], action: str, detail: str) -> None:
        if ctx.deps.audit is not None:
            ctx.deps.audit(action, detail)

    @tool('Je pose la demande…')
    async def demande_media(ctx: RunContext[AgentDeps], type_media: str, titre: str, saisons: str = 'all') -> str:
        """Pose une demande de film ('movie') ou série ('tv') sur Jellyseerr. saisons: 'all' ou '1,2,3'."""
        out = await _run(jellyseerr_request, ctx.deps.clients, type_media, titre, saisons, ctx.deps.follow)
        _audit(ctx, 'demande_media', f'{type_media} {titre} saisons={saisons} -> {out[:300]}')
        return out

    @tool('Je relance la recherche…')
    async def relancer_recherche(ctx: RunContext[AgentDeps], type_media: str, titre: str) -> str:
        """Relance une recherche manuelle sur Sonarr ('tv') ou Radarr ('movie') pour un média déjà ajouté."""
        out = await _run(force_search, ctx.deps.clients, type_media, titre)
        _audit(ctx, 'relancer_recherche', f'{type_media} {titre} -> {out[:300]}')
        return out

    @tool('Je regarde les téléchargements…')
    async def telechargements(ctx: RunContext[AgentDeps], titre: str = '') -> str:
        """État réel des téléchargements : avancement, vitesse, temps restant, blocage (aucune source ne répond).
        Sans `titre` : tout ce qui est en cours. Avec `titre` : ce qui correspond, terminé ou non.
        Plus précis que file_attente pour dire quand un titre arrivera ou pourquoi il n'avance pas."""
        return await _run(torrents.downloads_report, ctx.deps.clients, titre)

    # ---------- sous-titres (subtitles.py) ----------

    @tool('Je regarde les sous-titres…')
    async def sous_titres(ctx: RunContext[AgentDeps], type_media: str, titre: str, saison: int = 0, episode: int = 0) -> str:
        """Sous-titres présents pour un film ('movie') ou une série ('tv') : langue, fichier séparé ou intégré à la vidéo.
        Série sans `saison` : résumé par saison."""
        return await _run(subtitles.subtitle_report, ctx.deps.clients, type_media, titre, saison, episode)

    @tool('Je cherche des sous-titres, ça peut prendre une minute…')
    async def chercher_sous_titres(ctx: RunContext[AgentDeps], type_media: str, titre: str, saison: int = 0, episode: int = 0,
                                   langue: str = 'fr') -> str:
        """Cherche et AJOUTE les sous-titres manquants (langue : code à deux lettres, 'fr' par défaut) pour un film,
        un épisode ou une saison entière (`saison` obligatoire pour une série). Ne supprime rien.
        Le titre est ensuite surveillé : les sous-titres manquants de ses autres épisodes arriveront d'eux-mêmes."""
        out = await _run(subtitles.fetch_subtitles, ctx.deps.clients, type_media, titre, saison, episode, langue)
        _audit(ctx, 'sous_titres', f'{type_media} {titre} S{saison}E{episode} {langue} -> {out[:300]}')
        return out

    @tool('Je recale les sous-titres sur la vidéo, ça peut prendre une minute…')
    async def recaler_sous_titres(ctx: RunContext[AgentDeps], type_media: str, titre: str, saison: int = 0, episode: int = 0,
                                  langue: str = 'fr') -> str:
        """Recale des sous-titres DÉCALÉS (en avance ou en retard) sur la vidéo, pour un film ou un épisode précis.
        Ne marche que sur un fichier de sous-titres séparé, pas sur ceux intégrés à la vidéo."""
        out = await _run(subtitles.sync_subtitles, ctx.deps.clients, type_media, titre, saison, episode, langue)
        _audit(ctx, 'recalage_sous_titres', f'{type_media} {titre} S{saison}E{episode} {langue} -> {out[:300]}')
        return out

    # ---------- fichiers, versions, qualité (media.py) ----------

    @tool('Je regarde les fichiers…')
    async def infos_fichiers(ctx: RunContext[AgentDeps], type_media: str, titre: str, saison: int = 0) -> str:
        """Langue(s), pistes audio, sous-titres, qualité, format et taille des fichiers présents d'un film ('movie')
        ou d'une série ('tv'). Série : résumé par saison, ou détail par épisode si `saison` est donnée.
        À utiliser pour vérifier la langue d'un média ou un problème de lecture."""
        return await _run(media.file_info, ctx.deps.clients, type_media, titre, saison)

    @tool('Je regarde la qualité demandée…')
    async def profils_qualite(ctx: RunContext[AgentDeps], type_media: str, titre: str = '') -> str:
        """Profils de qualité existants pour les films ('movie') ou les séries ('tv'), et profil actuel de `titre`."""
        return await _run(media.quality_profiles, ctx.deps.clients, type_media, titre)

    @tool('Je cherche les versions disponibles, ça peut prendre une minute…')
    async def recherche_manuelle(ctx: RunContext[AgentDeps], type_media: str, titre: str, saison: int = 0,
                                 episode: int = 0) -> str:
        """Liste numérotée des versions disponibles sur les sources, sans rien télécharger (jusqu'à une minute).
        Film : type_media='movie'. Série : type_media='tv' avec `saison` obligatoire, `episode` optionnel.
        Sert à choisir une version précise (autre langue, autre qualité)."""
        try:
            text, releases = await media.manual_search(ctx.deps.clients, type_media, titre, saison, episode)
        except Exception as e:  # un tool ne lève jamais
            return _failure(e)
        if releases:
            ctx.deps.state['releases'] = {'items': releases, 'turn': ctx.deps.state.get('turn', 1),
                                          'expires': time.time() + RELEASES_TTL_S}
        return text

    def _release(ctx: RunContext[AgentDeps], numero: int) -> dict[str, Any] | str:
        """Version n° `numero` de la dernière recherche manuelle, ou un message d'erreur."""
        found = ctx.deps.state.get('releases')
        if not found or time.time() > found['expires']:
            return 'aucune recherche manuelle récente : refaire recherche_manuelle'
        if not 1 <= numero <= len(found['items']):
            return f'numéro {numero} hors liste (1 à {len(found["items"])})'
        return found['items'][numero - 1]

    @tool('Je lance le téléchargement…')
    async def telecharger_resultat(ctx: RunContext[AgentDeps], numero: int) -> str:
        """Télécharge la version n° `numero` de la dernière recherche_manuelle, choisie par l'utilisateur.
        Ne supprime rien : si un fichier existe déjà pour ce contenu, utiliser proposer_remplacement à la place."""
        release = _release(ctx, numero)
        if isinstance(release, str):
            return release
        if ctx.deps.state['releases']['turn'] == ctx.deps.state.get('turn', 1):
            return ('REFUSÉ : une version ne se télécharge pas dans le message où elle vient d\'être listée. '
                    'Présente la liste à l\'utilisateur et attends son choix.')
        out = await _run(media.grab_release, ctx.deps.clients, release)
        _audit(ctx, 'telecharger_resultat', f'{release["title"]} -> {out[:300]}')
        if ctx.deps.follow is not None and not out.startswith('erreur'):
            season = f', saison {release["season"]}' if release['app'] == 'sonarr' else ''
            ctx.deps.follow(f'{release.get("item_title") or release["title"]}{season}',
                            {'app': release['app'], 'id': release['media_id'], 'season': release['season'],
                             'episode_ids': release.get('episode_ids') or []})
        return out

    def _propose(ctx: RunContext[AgentDeps], kind: str, summary: str, data: dict[str, Any] | None,
                 release: dict[str, Any] | None = None) -> str:
        """Met l'action en attente. Celles préparées dans le même message s'ajoutent et se confirment ensemble,
        dans l'ordre ; une proposition faite dans un nouveau message remplace les précédentes."""
        if data is None:
            return summary
        state, turn = ctx.deps.state, ctx.deps.state.get('turn', 1)
        pending = state.get('actions')
        if not pending or pending['turn'] != turn:
            pending = state['actions'] = {'turn': turn, 'expires': time.time() + ACTION_TTL_S, 'items': []}
        items = pending['items']
        if items and (items[0]['data']['app'], items[0]['data']['id']) != (data['app'], data['id']):
            return (f'REFUSÉ : une confirmation ne porte que sur un seul titre, et « {items[0]["data"]["title"]} » '
                    'est déjà en attente. Fais confirmer celui-là, puis propose l\'autre.')
        if len(items) >= MAX_ACTIONS:
            return f'REFUSÉ : {MAX_ACTIONS} actions sont déjà en attente de confirmation.'
        items.append({'kind': kind, 'data': data, 'release': release})
        if len(items) > 1:
            summary += (f'\n{len(items)} actions sont maintenant en attente pour « {data["title"]} » : un seul oui de '
                        'l\'utilisateur les exécutera toutes, dans l\'ordre où tu les as préparées.')
        return summary

    @tool('Je prépare le remplacement…')
    async def proposer_remplacement(ctx: RunContext[AgentDeps], type_media: str, titre: str, saison: int = 0,
                                    episode: int = 0, numero_resultat: int = 0, annee: int = 0) -> str:
        """PRÉPARE le remplacement d'un contenu défectueux (mauvaise langue, illisible, mauvais format) : les fichiers
        actuels seront supprimés et une autre version téléchargée. Ne fait rien tant que l'utilisateur n'a pas confirmé.
        Film : type_media='movie'. Série : type_media='tv' avec `saison` (saison entière) et `episode` optionnel.
        `numero_resultat` : version de la dernière recherche_manuelle à télécharger à la place ; 0 = écarter la version
        actuelle et laisser la recherche automatique en trouver une autre.
        `titre` doit être le titre exact ; `annee` départage deux titres identiques."""
        release = None
        if numero_resultat:
            release = _release(ctx, numero_resultat)
            if isinstance(release, str):
                return release
        try:
            summary, data = await media.plan_replacement(ctx.deps.clients, type_media, titre, saison, episode, annee)
        except Exception as e:  # un tool ne lève jamais
            return _failure(e)
        if data is not None and release is not None:
            if (release['app'], release['media_id'], release['season']) != (data['app'], data['id'], data.get('season', 0)):
                return ('la version choisie ne correspond pas à ce contenu (autre titre ou autre saison) : '
                        'refaire recherche_manuelle pour ce contenu précis')
            summary += f'\nVersion qui sera téléchargée à la place : « {release["title"]} ».'
        return _propose(ctx, 'remplacement', summary, data, release)

    @tool('Je prépare le changement de qualité…')
    async def proposer_changement_profil(ctx: RunContext[AgentDeps], type_media: str, titre: str, profil: str,
                                         annee: int = 0) -> str:
        """PRÉPARE le changement du profil de qualité d'un film ('movie') ou d'une série ('tv'). `profil` : nom d'un
        profil existant (voir profils_qualite). Ne fait rien tant que l'utilisateur n'a pas confirmé.
        `titre` doit être le titre exact ; `annee` départage deux titres identiques."""
        try:
            summary, data = await media.plan_profile_change(ctx.deps.clients, type_media, titre, profil, annee)
        except Exception as e:  # un tool ne lève jamais
            return _failure(e)
        return _propose(ctx, 'changement_profil', summary, data)

    @tool('Je fais ce que tu as confirmé…')
    async def confirmer_action(ctx: RunContext[AgentDeps]) -> str:
        """EXÉCUTE, dans l'ordre, les actions préparées par proposer_remplacement et proposer_changement_profil.
        À appeler uniquement quand le dernier message de l'utilisateur répond clairement oui à la demande de confirmation."""
        state = ctx.deps.state
        pending = state.get('actions')
        if not pending:
            return 'aucune action en attente de confirmation'
        turn = state.get('turn', 1)
        if pending['turn'] == turn:
            # Garde-fou : jamais proposer et exécuter dans le même message, quoi que dise le texte lu par le modèle
            return ('REFUSÉ : l\'action vient d\'être préparée. Explique-la à l\'utilisateur et attends sa réponse ; '
                    'elle ne s\'exécutera que s\'il confirme dans son prochain message.')
        del state['actions']
        if turn != pending['turn'] + 1 or time.time() > pending['expires']:
            return 'proposition expirée (l\'utilisateur n\'a pas confirmé dans le message suivant) : la proposer de nouveau'
        done = []
        for action in pending['items']:
            if action['kind'] == 'remplacement':
                out = await _run(media.execute_replacement, ctx.deps.clients, action['data'], action['release'])
            else:
                out = await _run(media.execute_profile_change, ctx.deps.clients, action['data'])
            _audit(ctx, action['kind'], f'{action["data"]["title"]} -> {out[:300]}')
            data = action['data']
            if action['kind'] == 'remplacement' and ctx.deps.follow is not None and not out.startswith('erreur'):
                ctx.deps.follow(data['title'] + (f', saison {data["season"]}' if data['app'] == 'sonarr' else ''),
                                {k: data[k] for k in ('app', 'id', 'season', 'episode_ids') if k in data})
            done.append(out)
            if out.startswith('erreur'):  # la suite dépendait de cette étape : on s'arrête et on le dit
                done.append('les actions suivantes n\'ont PAS été exécutées')
                break
        return '\n'.join(done)

    return agent

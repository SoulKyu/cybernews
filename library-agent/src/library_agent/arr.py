"""Client HTTP minimal pour Sonarr / Radarr / Prowlarr / Jellyseerr / Bazarr (header X-Api-Key) et qBittorrent (Bearer).

Les clés arrivent par env (injectées par le Vault agent injector en K8s) : jamais logguées.
Toutes les méthodes lèvent ArrError (jamais de détail interne) — les outils de l'agent
les attrapent et rendent une chaîne d'erreur lisible.
"""

import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from .config import Settings

log = logging.getLogger('library_agent.arr')


class ArrError(Exception):
    def __init__(self, app: str, status: int | None, detail: str) -> None:
        self.app = app
        self.status = status
        super().__init__(f'{app}: HTTP {status} {detail}' if status else f'{app}: {detail}')


class ArrClient:
    """Un app *arr : base_url + X-Api-Key. Une seule responsabilité : GET/POST/PUT/DELETE typés."""

    def __init__(self, app: str, base_url: str, api_key: str, client: httpx.AsyncClient, timeout_s: float,
                 bearer: bool = False) -> None:
        self.app = app
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.headers = {'Authorization': f'Bearer {api_key}'} if bearer else {'X-Api-Key': api_key}
        self.client = client
        self.timeout_s = timeout_s

    async def get(self, path: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        # Encodage strict (%20, %3A, %27…) fait ici : httpx écrit l'espace « + », que Seerr refuse (400)
        query = '?' + urlencode(params, quote_via=quote) if params else ''
        return await self._request('GET', path, query=query, timeout=timeout)

    async def post(self, path: str, body: dict[str, Any] | None = None, timeout: float | None = None,
                   params: dict[str, Any] | None = None) -> Any:
        query = '?' + urlencode(params, quote_via=quote) if params else ''
        return await self._request('POST', path, query=query, timeout=timeout, json=body)

    async def put(self, path: str, body: dict[str, Any]) -> Any:
        return await self._request('PUT', path, json=body)

    async def patch(self, path: str, params: dict[str, Any], timeout: float | None = None) -> Any:
        """PATCH dont les arguments vont dans l'adresse (API de Bazarr)."""
        return await self._request('PATCH', path, query='?' + urlencode(params, quote_via=quote), timeout=timeout)

    async def delete(self, path: str, body: dict[str, Any] | None = None) -> Any:
        return await self._request('DELETE', path, **({'json': body} if body is not None else {}))

    async def _request(self, method: str, path: str, query: str = '', timeout: float | None = None, **kwargs: Any) -> Any:
        url = f'{self.base_url}{path}{query}'  # la requête n'est jamais logguée (texte de l'utilisateur)
        try:
            resp = await self.client.request(method, url, headers=self.headers, timeout=timeout or self.timeout_s, **kwargs)
        except httpx.HTTPError as e:
            raise ArrError(self.app, None, f'{type(e).__name__} sur {self.base_url}') from e
        if resp.status_code >= 400:
            # ne jamais remonter le corps brut (peut contenir des chemins internes) — juste le statut
            log.warning('%s %s -> %s', method, path, resp.status_code)
            raise ArrError(self.app, resp.status_code, 'réponse en erreur (voir logs pod)')
        if not resp.content:
            return None
        return resp.json()


@dataclass
class ArrClients:
    sonarr: ArrClient
    radarr: ArrClient
    prowlarr: ArrClient
    jellyseerr: ArrClient
    bazarr: ArrClient | None = None  # sous-titres ; None = non configuré
    qbittorrent: ArrClient | None = None  # téléchargements réels (hors cluster) ; None = non configuré

    @classmethod
    def from_settings(cls, settings: Settings, client: httpx.AsyncClient) -> 'ArrClients':
        t = settings.fetch_timeout_s
        return cls(
            sonarr=ArrClient('sonarr', settings.sonarr_url, settings.sonarr_api_key, client, t),
            radarr=ArrClient('radarr', settings.radarr_url, settings.radarr_api_key, client, t),
            prowlarr=ArrClient('prowlarr', settings.prowlarr_url, settings.prowlarr_api_key, client, t),
            jellyseerr=ArrClient('jellyseerr', settings.jellyseerr_url, settings.jellyseerr_api_key, client, t),
            bazarr=ArrClient('bazarr', settings.bazarr_url, settings.bazarr_api_key, client, t) if settings.bazarr_api_key else None,
            qbittorrent=(ArrClient('qbittorrent', settings.qbittorrent_url, settings.qbittorrent_api_key, client, t, bearer=True)
                         if settings.qbittorrent_url and settings.qbittorrent_api_key else None),
        )

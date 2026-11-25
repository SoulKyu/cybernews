"""Vérification d'identité auprès de Jellyfin à partir du jeton de session de Jellyfin web.

La page de l'assistant est servie à la même adresse que Jellyfin web : elle lit le jeton dans le stockage
du navigateur et nous l'envoie. On demande à Jellyfin à qui il appartient, puis on l'oublie : il n'est ni
stocké, ni loggué, ni révoqué (c'est la session Jellyfin de l'utilisateur, pas la nôtre).
"""

import logging
import re
from dataclasses import dataclass

import httpx

log = logging.getLogger('library_agent.jellyfin')

_TOKEN = re.compile(r'[A-Za-z0-9_-]{1,128}')  # alphabet sûr pour un en-tête ; Jellyfin émet 32 caractères hexadécimaux


class JellyfinError(Exception):
    """Jellyfin injoignable ou réponse inattendue — ne contient jamais de jeton."""


@dataclass(frozen=True)
class JellyfinUser:
    id: str
    name: str
    admin: bool = False  # administrateur de Jellyfin : seul à voir la vue de suivi de l'assistant


async def verify_token(client: httpx.AsyncClient, base_url: str, token: str) -> JellyfinUser | None:
    """None = jeton refusé, mal formé ou compte désactivé. JellyfinError = Jellyfin n'a pas répondu correctement."""
    if not _TOKEN.fullmatch(token):
        return None
    try:
        # Seulement Token= : avec Client=/Device=, Jellyfin renommerait l'appareil de l'utilisateur.
        resp = await client.get(f'{base_url.rstrip("/")}/Users/Me',
                                headers={'Authorization': f'MediaBrowser Token="{token}"'}, timeout=10.0)
    except httpx.HTTPError as e:
        log.warning('jellyfin injoignable: %s', type(e).__name__)  # jamais de détail d'URL/jeton côté client
        raise JellyfinError(type(e).__name__) from None
    if resp.status_code in (401, 403):
        return None
    if resp.status_code != 200:
        raise JellyfinError(f'HTTP {resp.status_code}')
    try:
        data = resp.json()
        policy = data.get('Policy', {})
        user = JellyfinUser(id=str(data['Id']), name=str(data['Name']), admin=policy.get('IsAdministrator') is True)
        disabled = bool(policy.get('IsDisabled', False))
        if not (user.id and user.name):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        log.warning('jellyfin: réponse inattendue (%s, status %s)', type(e).__name__, resp.status_code)
        raise JellyfinError('réponse inattendue') from None
    return None if disabled else user

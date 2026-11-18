"""Vérification d'identité auprès de Jellyfin (AuthenticateByName).

Le mot de passe et le jeton Jellyfin ne sont ni stockés ni loggués : le jeton est révoqué
(Sessions/Logout) dès l'identité confirmée, l'agent tient ensuite sa propre session.
"""

import hashlib
import logging
import re
from dataclasses import dataclass

import httpx

log = logging.getLogger('library_agent.jellyfin')


class JellyfinError(Exception):
    """Jellyfin injoignable ou réponse inattendue — ne contient jamais d'identifiants."""


@dataclass(frozen=True)
class JellyfinUser:
    id: str
    name: str


def _authorization(username: str, token: str = '') -> str:
    # DeviceId stable par compte : au plus un appareil « library-agent » par utilisateur côté Jellyfin.
    # Seule l'empreinte de l'identifiant entre dans l'en-tête (pas d'injection possible).
    device_id = hashlib.sha256(f'library-agent:{username.lower()}'.encode()).hexdigest()[:32]
    header = f'MediaBrowser Client="library-agent", Device="Assistant", DeviceId="{device_id}", Version="1"'
    return f'{header}, Token="{token}"' if token else header


async def authenticate(client: httpx.AsyncClient, base_url: str, username: str, password: str) -> JellyfinUser | None:
    """None = identifiants refusés ou compte désactivé. JellyfinError = Jellyfin n'a pas répondu correctement."""
    base = base_url.rstrip('/')
    try:
        resp = await client.post(f'{base}/Users/AuthenticateByName', json={'Username': username, 'Pw': password},
                                 headers={'Authorization': _authorization(username)}, timeout=10.0)
    except httpx.HTTPError as e:
        raise JellyfinError(type(e).__name__) from None
    if resp.status_code in (401, 403):
        return None
    if resp.status_code != 200:
        raise JellyfinError(f'HTTP {resp.status_code}')
    try:
        data = resp.json()
        token = data['AccessToken']
        user = JellyfinUser(id=str(data['User']['Id']), name=str(data['User']['Name']))
        disabled = bool(data['User'].get('Policy', {}).get('IsDisabled', False))
        if not (isinstance(token, str) and re.fullmatch(r'[A-Za-z0-9_-]+', token) and user.id and user.name):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise JellyfinError('réponse inattendue') from None
    try:  # seule l'identité nous intéresse : le jeton est révoqué tout de suite
        await client.post(f'{base}/Sessions/Logout', headers={'Authorization': _authorization(username, token)},
                          timeout=10.0)
    except httpx.HTTPError as e:
        log.warning('jellyfin: révocation du jeton échouée (%s)', type(e).__name__)
    return None if disabled else user

"""Messenger Platform : vérification du webhook (GET + X-Hub-Signature-256), parsing des événements,
Send API. Le handler réseau vit dans server.py ; tout est pur et testable ici.
"""

import hashlib
import hmac
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx

log = logging.getLogger('library_agent.messenger')

MESSAGE_MAX_CHARS = 2000  # limite dure de l'API Send (unités UTF-16, emoji = 2)


class SendError(Exception):
    """Échec d'envoi Send API — ne contient JAMAIS l'URL (qui porte le page access token)."""


def u16len(s: str) -> int:
    """Longueur en unités UTF-16, comme la limite de l'API Send."""
    return len(s.encode('utf-16-le')) // 2


def verify_signature(app_secret: str, header: str | None, body: bytes) -> bool:
    """X-Hub-Signature-256: sha256=<hex hmac-sha256 du body brut avec l'app secret>."""
    if not app_secret or not header or not header.startswith('sha256='):
        return False
    digest = hmac.new(app_secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header[7:], digest)


def handle_verify(params: dict[str, str], verify_token: str) -> str | None:
    """Handshake GET /webhook?hub.mode=subscribe&hub.verify_token=…&hub.challenge=… → challenge ou None."""
    if (params.get('hub.mode') == 'subscribe'
            and verify_token
            and hmac.compare_digest(params.get('hub.verify_token', ''), verify_token)):
        return params.get('hub.challenge', '')
    return None


@dataclass(frozen=True)
class MsgEvent:
    mid: str
    sender_id: str  # PSID de l'auteur
    thread_id: str  # recipient.id : page en 1:1, id du fil de groupe en conversation de groupe
    text: str
    timestamp: int


def parse_events(payload: dict[str, Any]) -> list[MsgEvent]:
    """Extrait les messages texte. Ignore échos du bot, accusés (delivery/read), pièces jointes seules."""
    if payload.get('object') != 'page':
        return []
    events: list[MsgEvent] = []
    for entry in payload.get('entry', []):
        for ev in entry.get('messaging', []):
            msg = ev.get('message') or {}
            if msg.get('is_echo') or not msg.get('mid') or not msg.get('text'):
                continue  # écho / pièce jointe / sticker
            sender = ev.get('sender') or {}
            recipient = ev.get('recipient') or {}
            if not sender.get('id') or not recipient.get('id'):
                continue
            events.append(MsgEvent(
                mid=msg['mid'], sender_id=sender['id'], thread_id=recipient['id'],
                text=msg['text'].strip()[:4000], timestamp=ev.get('timestamp', 0),
            ))
    return events


def reply_target(event: MsgEvent, page_id: str) -> str:
    """En 1:1 (recipient == page) on répond au sender ; en groupe on répond au fil (recipient.id)."""
    return event.sender_id if (page_id and event.thread_id == page_id) else event.thread_id


def split_text(text: str, max_chars: int = MESSAGE_MAX_CHARS) -> list[str]:
    """Découpe sur des fins de ligne, jamais au milieu d'un mot, en comptant en UTF-16 (limite Meta)."""
    if u16len(text) <= max_chars:
        return [text]
    parts: list[str] = []
    rest = text
    while u16len(rest) > max_chars:
        # borne en code points sûre (1 cp <= 2 unités UTF-16) puis affinage
        chunk = rest[: max_chars]
        while u16len(chunk) > max_chars:
            chunk = chunk[:-1]
        cut = chunk.rfind('\n')
        if cut < len(chunk) // 2:
            cut = chunk.rfind(' ')
        if cut <= 0:
            cut = len(chunk)
        parts.append(rest[:cut].rstrip())
        rest = rest[cut:].lstrip()
    if rest:
        parts.append(rest)
    return parts


async def send_message(client: httpx.AsyncClient, graph_base_url: str, page_token: str,
                       recipient_id: str, text: str, max_chars: int = MESSAGE_MAX_CHARS) -> None:
    """POST /me/messages — découpe le texte sous la limite de 2000 unités UTF-16.

    Le token reste dans l'URL (paramètre standard Graph API) : en cas d'erreur, on lève
    SendError SANS l'URL, jamais un HTTPStatusError dont str() contiendrait le token.
    """
    url = f'{graph_base_url.rstrip("/")}/me/messages'
    for part in split_text(text, max_chars):
        try:
            resp = await client.post(
                url, params={'access_token': page_token},
                json={'recipient': {'id': recipient_id}, 'message': {'text': part}},
                timeout=15.0,
            )
        except httpx.HTTPError as e:
            raise SendError(f'{type(e).__name__}') from None
        if resp.status_code >= 400:
            log.warning('send_message -> %s (corps tronqué, jamais l\'URL)', resp.status_code)
            raise SendError(f'HTTP {resp.status_code}')


class RateLimiter:
    """Cooldown par sender + plafond global par minute, en mémoire (1 replica)."""

    def __init__(self, cooldown_s: float, per_minute: int) -> None:
        self.cooldown_s = cooldown_s
        self.per_minute = per_minute
        self._last: dict[str, float] = {}
        self._global: list[float] = []

    def allow(self, sender_id: str, now: float) -> bool:
        self._global = [t for t in self._global if now - t < 60]
        if len(self._global) >= self.per_minute:
            return False
        last = self._last.get(sender_id)
        if last is not None and now - last < self.cooldown_s:
            return False
        if len(self._last) > 1000:
            self._last = {u: t for u, t in self._last.items() if now - t < 3600}
        self._last[sender_id] = now
        self._global.append(now)
        return True

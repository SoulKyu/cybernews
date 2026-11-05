import asyncio
import json
import logging
from pathlib import Path

import httpx

from .report import FeedReport

log = logging.getLogger('cybernews.discord')

_SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'unknown': 0}
MAX_FILE_BYTES = 8 * 1024 * 1024  # Discord per-attachment limit
MAX_FILES = 10
MAX_TOTAL_BYTES = 20 * 1024 * 1024  # Discord multipart body limit is 25 MiB
MAX_RETRY_AFTER_S = 30.0  # cap server-supplied retry_after so the watcher is never stalled


def _webhook_url(webhook_url: str) -> str:
    sep = '&' if '?' in webhook_url else '?'
    return f'{webhook_url}{sep}wait=true'


async def _post_with_retry(
    webhook_url: str, *, client: httpx.AsyncClient, payload: dict | None, files: list[tuple[str, bytes, str]] | None
) -> None:
    data: dict[str, str] = {}
    if payload is not None:
        data['payload_json'] = json.dumps(payload)
    url = _webhook_url(webhook_url)
    for attempt in range(3):
        try:
            if files:
                multipart = [(f'files[{i}]', (name, content, mime)) for i, (name, content, mime) in enumerate(files)]
                resp = await client.post(url, data=data, files=multipart, timeout=30)
            else:
                resp = await client.post(url, json=payload, timeout=30)
            if resp.status_code in (200, 204):
                return
            if resp.status_code == 429:
                try:
                    retry_after = float(resp.json().get('retry_after', 1))
                except (json.JSONDecodeError, AttributeError, ValueError):
                    retry_after = 1.0
                await asyncio.sleep(min(retry_after, MAX_RETRY_AFTER_S))
                continue
            if resp.status_code >= 500:
                log.warning('discord webhook 5xx (%s), retrying', resp.status_code)
                await asyncio.sleep(2**attempt)
                continue
            log.warning('discord webhook %s: %s', resp.status_code, resp.text[:200])
            return  # 4xx (bad webhook/payload) is not retryable
        except httpx.HTTPError as e:
            log.warning('discord webhook attempt %d failed: %s', attempt + 1, e)
            await asyncio.sleep(2**attempt)
    log.error('discord webhook failed after 3 attempts')


def _reports_embed(reports: list[tuple[FeedReport, Path]]) -> dict:
    lines = []
    for report, _path in reports:
        top = max(
            (v.severity for v in report.vulnerabilities),
            key=lambda s: _SEVERITY_ORDER.get(s, 0),
            default='none',
        )
        lines.append(
            f'• **{report.feed_name}** — {len(report.items)} item(s), {len(report.vulnerabilities)} vuln(s), sévérité max : {top}'
        )
    return {
        'title': 'Cybernews — nouveaux rapports de veille',
        'description': '\n'.join(lines)[:4096],
        'color': 0xE74C3C,
    }


async def notify_reports(
    webhook_url: str, reports: list[tuple[FeedReport, Path]], *, client: httpx.AsyncClient
) -> None:
    """Send one message with an embed summary + the .md reports as attachments. Never raises."""
    try:
        files: list[tuple[str, bytes, str]] = []
        total = 0
        for _report, path in reports[:MAX_FILES]:
            if not path.exists():
                continue
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                log.warning('skipping %s: too large for Discord (>8MiB)', path)
                continue
            if total + size > MAX_TOTAL_BYTES:
                log.warning('skipping %s: Discord body cap (%d MiB) reached', path, MAX_TOTAL_BYTES // 2**20)
                continue
            total += size
            files.append((path.name, path.read_bytes(), 'text/markdown'))
        payload = {'embeds': [_reports_embed(reports)], 'allowed_mentions': {'parse': []}}
        await _post_with_retry(webhook_url, client=client, payload=payload, files=files or None)
    except Exception:
        log.exception('notify_reports failed')


async def notify_error(webhook_url: str, message: str, *, client: httpx.AsyncClient) -> None:
    """Alert embed on pipeline failure. Never raises."""
    try:
        payload = {
            'embeds': [
                {
                    'title': 'Cybernews — ERREUR pipeline',
                    'description': message[:1000],
                    'color': 0xFF0000,
                }
            ],
            'allowed_mentions': {'parse': []},
        }
        await _post_with_retry(webhook_url, client=client, payload=payload, files=None)
    except Exception:
        log.exception('notify_error failed')

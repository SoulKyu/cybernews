import asyncio
import logging
from pathlib import Path

import httpx

from .report import FeedReport

log = logging.getLogger('cybernews.discord')

_SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'unknown': 0}


async def _post_with_retry(
    webhook_url: str, *, client: httpx.AsyncClient, payload: dict | None, files: list[tuple[str, bytes, str]] | None
) -> None:
    data: dict[str, str] = {}
    if payload is not None:
        import json

        data['payload_json'] = json.dumps(payload)
    for attempt in range(3):
        try:
            if files:
                multipart = [(f'files[{i}]', (name, content, mime)) for i, (name, content, mime) in enumerate(files)]
                resp = await client.post(f'{webhook_url}?wait=true', data=data, files=multipart, timeout=30)
            else:
                resp = await client.post(f'{webhook_url}?wait=true', json=payload, timeout=30)
            if resp.status_code in (200, 204):
                return
            if resp.status_code == 429:
                retry_after = resp.json().get('retry_after', 1)
                await asyncio.sleep(float(retry_after))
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
        files = [
            (path.name, path.read_bytes(), 'text/markdown') for _report, path in reports if path.exists()
        ]
        await _post_with_retry(
            webhook_url, client=client, payload={'embeds': [_reports_embed(reports)]}, files=files or None
        )
    except Exception:
        log.exception('notify_reports failed')


async def notify_error(webhook_url: str, message: str, *, client: httpx.AsyncClient) -> None:
    """Alert embed on pipeline failure. Never raises."""
    try:
        await _post_with_retry(
            webhook_url,
            client=client,
            payload={'embeds': [{'title': 'Cybernews — ERREUR pipeline', 'description': message[:1000], 'color': 0xFF0000}]},
            files=None,
        )
    except Exception:
        log.exception('notify_error failed')

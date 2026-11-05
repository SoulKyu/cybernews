import asyncio
import json
import logging
from urllib.parse import urlencode

import httpx

from .report import FeedReport

log = logging.getLogger('cybernews.discord')

_SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'unknown': 0}
_SEVERITY_COLOR = {
    'critical': 0xE74C3C,  # rouge
    'high': 0xE67E22,      # orange
    'medium': 0xF1C40F,    # jaune
    'low': 0x3498DB,       # bleu
    'unknown': 0x95A5A6,   # gris
}
_COLOR_NONE = 0x2ECC71  # vert : rien de notable

EMBED_DESC_MAX = 4096
EMBED_TOTAL_MAX = 6000  # Discord: total chars of one message's embeds (title+desc+fields+footer)
FIELD_VALUE_MAX = 1024
FIELD_NAME_MAX = 256
MAX_BUTTONS = 5  # 5 boutons max par action row
MAX_RETRY_AFTER_S = 30.0  # cap server-supplied retry_after so the watcher is never stalled


def _top_severity(report: FeedReport) -> str:
    return max(
        (v.severity for v in report.vulnerabilities),
        key=lambda s: _SEVERITY_ORDER.get(s, 0),
        default='none',
    )


def _chunk_field(name: str, lines: list[str]) -> list[dict]:
    """One embed field per chunk of lines, each value <= 1024 chars (Discord limit).

    Lines longer than the limit are hard-split — a single oversized line would produce
    a >1024 field value, Discord would 400, and the whole report message would be lost.
    """
    if not lines:
        return []
    chunks: list[str] = []
    current = ''
    for line in lines:
        # hard-split any single line exceeding the field value limit
        while len(line) > FIELD_VALUE_MAX:
            if current:
                chunks.append(current)
                current = ''
            chunks.append(line[:FIELD_VALUE_MAX])
            line = line[FIELD_VALUE_MAX:]
        candidate = f'{current}\n{line}' if current else line
        if len(candidate) > FIELD_VALUE_MAX and current:
            chunks.append(current)
            current = line
        else:
            current = candidate
    if current:
        chunks.append(current)
    n = len(chunks)
    fields = []
    for i, chunk in enumerate(chunks):
        fname = name if n == 1 else f'{name} ({i + 1}/{n})'
        fields.append({'name': fname[:FIELD_NAME_MAX], 'value': chunk, 'inline': False})
    return fields


def build_report_embed(report: FeedReport) -> dict:
    """One rich embed per feed report: color by top severity, chunked fields, reviewer footer."""
    top = _top_severity(report)
    color = _SEVERITY_COLOR.get(top, _COLOR_NONE)
    desc_lines = [
        f'**{len(report.items)}** item(s) analysé(s) — **{len(report.vulnerabilities)}** vulnérabilité(s)',
        f'Sévérité max : **{top}**',
    ]
    if report.vulnerabilities:
        v = max(report.vulnerabilities, key=lambda x: (x.cvss if x.cvss is not None else 0))
        desc_lines.append(
            f"La plus sévère : **{v.identifier}**"
            + (f' (CVSS {v.cvss})' if v.cvss is not None else '')
            + (' — ⚠️ exploitée dans la nature' if v.exploited_in_wild else '')
        )
    fields: list[dict] = []
    vuln_lines = [
        f'**{v.identifier}** — {v.severity}'
        + (f' CVSS {v.cvss}' if v.cvss is not None else '')
        + (' ⚠️ in-the-wild' if v.exploited_in_wild else '')
        + (f'\n{v.description[:200]}' if v.description else '')
        for v in report.vulnerabilities[:10]
    ]
    fields += _chunk_field('🚨 Vulnérabilités', vuln_lines)
    ap = report.attacker_perspective
    fields += _chunk_field('🎯 Chaîne d\'attaque', [f'{i}. {s}' for i, s in enumerate(ap.attack_chain, 1)])
    fields += _chunk_field('🗺️ MITRE ATT&CK', [f'`{t}`' for t in ap.mitre_attack_ttps])
    fields += _chunk_field('📋 Prérequis', [f'- {p}' for p in ap.prerequisites])
    fields += _chunk_field('🔎 IoC', [f'`{i}`' for i in ap.iocs])
    fields += _chunk_field('🛡️ Mitigations', [f'- {m}' for m in report.mitigations])
    fields += _chunk_field('👁️ Détection', [f'- {d}' for d in report.detection])
    fields += _chunk_field(
        '📰 Items',
        [
            f'- [{it.title[:80]}]({it.link})'
            if it.link.startswith(('http://', 'https://'))
            else f'- {it.title[:80]}'
            for it in report.items[:10]
        ],
    )
    reviewers = ' '.join(f'{"✅" if r.approved else "❌"} {r.reviewer_model}' for r in report.reviews)
    footer = f'cybernews-agent • période {report.period} • {report.run_tokens} tokens'
    if reviewers:
        footer += f' • reviewers : {reviewers}'
    if len(fields) > 25:  # Discord: 25 fields max per embed
        log.warning('embed %s: %d fields dropped (25 max)', report.feed_name, len(fields) - 25)
        fields = fields[:25]
    title = f'Rapport du {report.period}'
    description = '\n'.join(desc_lines)[:EMBED_DESC_MAX]
    author = f'Veille CTI — {report.feed_name}'
    footer_text = footer[:2048]
    # Discord caps the whole message at 6000 chars: drop lowest-priority fields (end of list) until it fits
    total = len(author) + len(title) + len(description) + len(footer_text) + sum(
        len(f['name']) + len(f['value']) for f in fields
    )
    while total > EMBED_TOTAL_MAX and fields:
        dropped = fields.pop()
        total -= len(dropped['name']) + len(dropped['value'])
        log.warning('embed %s: field %r dropped to fit the 6000-char Discord limit', report.feed_name, dropped['name'])
    return {
        'author': {'name': author},
        'title': title,
        'description': description,
        'color': color,
        'fields': fields,
        'timestamp': report.generated_at.isoformat(),
        'footer': {'text': footer_text},
    }


def build_link_buttons(report: FeedReport) -> list[dict]:
    """Action row of link buttons (Discord type 5) pointing at the source articles. Max 5."""
    seen: set[str] = set()
    buttons = []
    for it in report.items:
        if it.link and it.link not in seen and it.link.startswith(('http://', 'https://')):
            seen.add(it.link)
            buttons.append(
                {'type': 2, 'style': 5, 'label': (it.title or it.link)[:80], 'url': it.link}
            )
        if len(buttons) >= MAX_BUTTONS:
            break
    if not buttons:
        return []
    return [{'type': 1, 'components': buttons}]


def _webhook_url(webhook_url: str, *, with_components: bool) -> str:
    params = {'wait': 'true'}
    if with_components:
        params['with_components'] = 'true'  # required for link buttons on non-application-owned webhooks
    sep = '&' if '?' in webhook_url else '?'
    return f'{webhook_url}{sep}{urlencode(params)}'


async def _post_with_retry(webhook_url: str, *, client: httpx.AsyncClient, payload: dict) -> None:
    url = _webhook_url(webhook_url, with_components=bool(payload.get('components')))
    for attempt in range(3):
        try:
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
            if resp.status_code >= 500 and attempt < 2:
                log.warning('discord webhook 5xx (%s), retrying', resp.status_code)
                await asyncio.sleep(2**attempt)
                continue
            if resp.status_code >= 500:
                break  # last attempt: fall through to the final error log
            log.warning('discord webhook %s: %s', resp.status_code, resp.text[:200])
            return  # 4xx (bad webhook/payload) is not retryable
        except httpx.HTTPError as e:
            log.warning('discord webhook attempt %d failed: %s', attempt + 1, e)
            if attempt < 2:
                await asyncio.sleep(2**attempt)
    log.error('discord webhook failed after 3 attempts')


async def notify_reports(webhook_url: str, reports: list[FeedReport], *, client: httpx.AsyncClient) -> None:
    """One rich embed message per feed report (no file attachments). Never raises."""
    try:
        for report in reports:
            payload: dict = {
                'embeds': [build_report_embed(report)],
                'allowed_mentions': {'parse': []},
            }
            components = build_link_buttons(report)
            if components:
                payload['components'] = components
            await _post_with_retry(webhook_url, client=client, payload=payload)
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
        await _post_with_retry(webhook_url, client=client, payload=payload)
    except Exception:
        log.exception('notify_error failed')

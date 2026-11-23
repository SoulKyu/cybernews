import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlencode, urlparse

import httpx

from .report import FeedItemSummary, FeedReport, Vulnerability, md_escape, safe_url

log = logging.getLogger('cybernews.discord')
# l'URL du webhook EST son secret et httpx la logue en INFO : on la tait dès l'import, quel que soit le point d'entrée
logging.getLogger('httpx').setLevel(logging.WARNING)

_SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'unknown': 0}
_SEVERITY_COLOR = {
    'critical': 0xE74C3C,  # rouge
    'high': 0xE67E22,      # orange
    'medium': 0xF1C40F,    # jaune
    'low': 0x3498DB,       # bleu
    'unknown': 0x95A5A6,   # gris
}
_COLOR_NONE = 0x2ECC71  # vert : rien de notable

# Discord counts lengths in UTF-16 code units, not code points (astral emoji = 2 units)
EMBED_TOTAL_MAX = 6000  # total UTF-16 units of one message's embeds (author+title+desc+fields+footer)
EMBED_DESC_MAX = 4096
EMBED_TITLE_MAX = 256
EMBED_AUTHOR_MAX = 256
FIELD_VALUE_MAX = 1024
FIELD_NAME_MAX = 256
FIELD_MAX_COUNT = 25
FOOTER_MAX = 2048
MAX_BUTTONS = 5  # 5 boutons max par action row
MAX_RETRY_AFTER_S = 30.0  # cap server-supplied retry_after so the watcher is never stalled
MAX_RATE_LIMIT_HITS = 5  # 429s get their own budget, separate from the 3 transport retries


def _clen(s: str) -> int:
    """UTF-16 code-unit length — what Discord actually counts against its limits."""
    return len(s.encode('utf-16-le')) // 2


def _truncate(s: str, max_units: int) -> str:
    """Tronque à max_units unités UTF-16 sans jamais couper une paire supplétive (surrogate)."""
    while _clen(s) > max_units and s:
        s = s[:-1]
    if s and '\ud800' <= s[-1] <= '\udbff':  # surrogate haut orphelin → on le retire
        s = s[:-1]
    return s


def _fit(s: str, max_units: int) -> str:
    return _truncate(s, max_units)


def _code_cell(text: str, width: int) -> str:
    """Cell text for a monospace code-block table: no backticks, padded/truncated to width UTF-16 units."""
    cell = _truncate(text.replace('`', "'").replace('\n', ' '), width)
    return cell + ' ' * (width - _clen(cell))  # pad by units: astral chars count double


def _md_table(headers: list[str], rows: list[list[str]], widths: list[int]) -> str:
    """Monospace table rendered inside a ``` code block (Discord embeds don't render markdown tables)."""

    def fmt(cells: list[str]) -> str:
        return '| ' + ' | '.join(_code_cell(c, w) for c, w in zip(cells, widths)) + ' |'

    lines = [fmt(headers), '|' + '|'.join('-' * (w + 2) for w in widths) + '|']
    lines += [fmt(r) for r in rows]
    return '\n'.join(lines)


def _chunk_code_block(title: str, text: str) -> list[dict]:
    """Wrap a (possibly multi-part) code block in fields of <= 1024 UTF-16 units."""
    if not text:
        return []
    parts = []
    current = ''
    budget = FIELD_VALUE_MAX - 8  # -8 for the ``` fences
    for line in text.split('\n'):
        while _clen(line) > budget:  # hard-split oversized lines, lossless (by UTF-16 units)
            if current:
                parts.append(current)
                current = ''
            piece = line[:budget]
            while _clen(piece) > budget:
                piece = piece[:-1]
            parts.append(piece)
            line = line[len(piece):]
        candidate = f'{current}\n{line}' if current else line
        if _clen(candidate) > budget and current:
            parts.append(current)
            current = line
        else:
            current = candidate
    if current:
        parts.append(current)
    fields = []
    n = len(parts)
    for i, part in enumerate(parts):
        name = title if n == 1 else f'{title} ({i + 1}/{n})'
        fields.append({'name': _truncate(name, FIELD_NAME_MAX), 'value': f'```\n{part}\n```', 'inline': False})
    return fields


def _top_severity(report: FeedReport) -> str:
    return max(
        (v.severity for v in report.vulnerabilities),
        key=lambda s: _SEVERITY_ORDER.get(s, 0),
        default='none',
    )


def _chunk_field(name: str, lines: list[str]) -> list[dict]:
    """One embed field per chunk of lines, each value <= 1024 UTF-16 units (Discord limit).

    Lines longer than the limit are hard-split — a single oversized line would produce
    an oversized field value, Discord would 400, and the whole report message would be lost.
    """
    if not lines:
        return []
    chunks: list[str] = []
    current = ''
    for line in lines:
        while _clen(line) > FIELD_VALUE_MAX:  # hard-split oversized single lines (by UTF-16 units, no loss)
            if current:
                chunks.append(current)
                current = ''
            piece = _fit(line[:FIELD_VALUE_MAX], FIELD_VALUE_MAX)
            chunks.append(piece)
            line = line[len(piece):]
        candidate = f'{current}\n{line}' if current else line
        if _clen(candidate) > FIELD_VALUE_MAX and current:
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
        fields.append({'name': _truncate(fname, FIELD_NAME_MAX), 'value': chunk, 'inline': False})
    return fields


def _delta_tag(report: FeedReport) -> str:
    """FR-E: tag de l'embed selon le delta vs le rapport précédent."""
    kinds = {c.kind for c in report.changes}
    if 'escalated' in kinds:
        return '⬆️ ESCALADE'
    if 'updated' in kinds:
        return '🔄 MISE À JOUR'
    if 'new' in kinds:
        return '🆕 NOUVEAU'
    return ''


def build_report_embed(report: FeedReport) -> dict:
    """One rich embed per feed report: color by top severity, chunked fields, reviewer footer.

    All feed/LLM-derived text is markdown-escaped (untrusted input); only URLs stay raw
    (scheme-checked).
    """
    top = _top_severity(report)
    color = _SEVERITY_COLOR.get(top, _COLOR_NONE)
    desc_lines = [
        f'**{len(report.items)}** item(s) analysé(s) — **{len(report.vulnerabilities)}** vulnérabilité(s)',
        f'Sévérité max : **{top}**',
    ]
    if report.vulnerabilities:
        v = max(report.vulnerabilities, key=lambda x: (x.cvss if x.cvss is not None else 0))
        desc_lines.append(
            f"La plus sévère : **{md_escape(v.identifier)}**"
            + (f' (CVSS {v.cvss})' if v.cvss is not None else '')
            + (' — ⚠️ exploitée dans la nature' if v.exploited_in_wild else '')
        )
    fields: list[dict] = []
    # Vulnérabilités en tableau monospace (bloc code) — Discord ne rend pas les tableaux markdown
    vuln_rows = [
        [
            v.identifier,
            v.severity,
            str(v.cvss) if v.cvss is not None else '-',
            'oui ⚠️' if v.exploited_in_wild else 'non',
        ]
        for v in report.vulnerabilities[:10]
    ]
    if vuln_rows:
        fields += _chunk_code_block(
            '🚨 Vulnérabilités',
            _md_table(['Identifiant', 'Sévérité', 'CVSS', 'In-the-wild'], vuln_rows, [20, 9, 6, 12]),
        )
        affected = sorted({p for v in report.vulnerabilities[:10] for p in v.affected})
        if affected:
            fields += _chunk_field('📦 Produits affectés', [f'- {md_escape(p)}' for p in affected[:15]])
    # Liens importants en liens masqués cliquables, juste après le tableau
    link_lines = [
        f'- {md_escape(it.title[:80])} · [{md_escape(_short_url_label(it.link))}]({safe_url(it.link)})'
        if it.link.startswith(('http://', 'https://'))
        else f'- {md_escape(it.title[:80])}'
        for it in report.items[:10]
    ]
    fields += _chunk_field('🔗 Liens importants', link_lines)
    ap = report.attacker_perspective
    fields += _chunk_field('🎯 Chaîne d\'attaque', [f'{i}. {md_escape(s)}' for i, s in enumerate(ap.attack_chain, 1)])
    fields += _chunk_field('🗺️ MITRE ATT&CK', [f'`{md_escape(t)}`' for t in ap.mitre_attack_ttps])
    fields += _chunk_field('📋 Prérequis', [f'- {md_escape(p)}' for p in ap.prerequisites])
    fields += _chunk_field('🔎 IoC', [f'`{md_escape(i)}`' for i in ap.iocs])
    fields += _chunk_field('🛡️ Mitigations', [f'- {md_escape(m)}' for m in report.mitigations])
    fields += _chunk_field('👁️ Détection', [f'- {md_escape(d)}' for d in report.detection])
    if report.changes:
        tag_emoji = {'escalated': '⬆️', 'updated': '🔄', 'new': '🆕', 'resolved': '✅'}
        change_lines = [
            f'{tag_emoji.get(c.kind, "•")} {c.kind.upper()} — {md_escape(c.title)}' + (f' ({md_escape(c.detail)})' if c.detail else '')
            for c in report.changes[:15]
        ]
        fields += _chunk_field('📊 Δ vs rapport précédent', change_lines)
    if report.digest:
        fields += _chunk_field(
            '🧾 Digest (score faible)',
            [f'- {md_escape(d.title[:80])} (score {d.score})' for d in report.digest[:10]],
        )
    if len(fields) > FIELD_MAX_COUNT:
        log.warning('embed %s: %d fields dropped (25 max)', report.feed_name, len(fields) - FIELD_MAX_COUNT)
        fields = fields[:FIELD_MAX_COUNT]
    author = _truncate(f'Veille CTI — {report.feed_name}', EMBED_AUTHOR_MAX)
    tag = _delta_tag(report)
    title = _truncate(f'{tag + " " if tag else ""}Rapport du {report.period}', EMBED_TITLE_MAX)
    description = _truncate('\n'.join(desc_lines), EMBED_DESC_MAX)
    reviewers = ' '.join(f'{"✅" if r.approved else "❌"} {md_escape(r.reviewer_model)}' for r in report.reviews)
    footer_text = _truncate(
        f'cybernews-agent • période {report.period} • {report.run_tokens} tokens'
        + (f' • reviewers : {reviewers}' if reviewers else ''),
        FOOTER_MAX,
    )
    embed = {
        'author': {'name': author},
        'title': title,
        'description': description,
        'color': color,
        'fields': fields,
        'timestamp': report.generated_at.isoformat(),
        'footer': {'text': footer_text},
    }
    # Discord caps the whole message at 6000 UTF-16 units: drop lowest-priority fields
    # (end of list = items/detection/mitigations) until it fits
    while _embed_size(embed) > EMBED_TOTAL_MAX and embed['fields']:
        dropped = embed['fields'].pop()
        log.warning('embed %s: field %r dropped to fit the 6000-unit Discord limit', report.feed_name, dropped['name'])
    if _embed_size(embed) > EMBED_TOTAL_MAX:  # still over (huge description): truncate it
        embed['description'] = _truncate(embed['description'], EMBED_TOTAL_MAX - (_embed_size(embed) - _clen(embed['description'])))
    return embed


def _embed_size(e: dict) -> int:
    return (
        _clen(e['author']['name'])
        + _clen(e['title'])
        + _clen(e['description'])
        + _clen(e['footer']['text'])
        + sum(_clen(f['name']) + _clen(f['value']) for f in e['fields'])
    )


_DELTA_EMOJI = {'new': '🆕', 'updated': '🔄', 'escalated': '⬆️', 'resolved': '✅'}
CONTENT_MAX = 2000  # limite du champ content Discord (unités UTF-16)
SUPPRESS_EMBEDS = 1 << 2  # pas d'aperçu des liens : le site source affichait un encart géant


_URL_IN_TEXT_RE = re.compile(r'https?://\S+', re.IGNORECASE)


def _short_url_label(url: str) -> str:
    """Label court pour un lien masqué : domaine, sans www."""
    try:
        host = (urlparse(url).hostname or url)[:40]
    except ValueError:  # URL malformée venue d'un flux : pas de libellé plutôt qu'un rapport perdu
        return ''
    return host.removeprefix('www.')  # échappement au call site (évite le double escape)


def _clean_prose(text: str, max_len: int) -> str:
    """Prose compacte : URLs remplacées par leur domaine (jamais d'URL longue %20 en clair), tronquée."""
    text = _URL_IN_TEXT_RE.sub(lambda m: _short_url_label(m.group(0)), text)
    return _truncate(text, max_len)


_VERSION_RE = re.compile(r'^(KB\d+|v?\d+(?:\.\d+)+[-\w]*)', re.IGNORECASE)
_SENTENCE_END_RE = re.compile(r'(?<=[.!?])\s')
_UNKNOWN = '—'
_DELTA_LABELS = {  # (singulier, pluriel), dans l'ordre d'affichage
    'escalated': ('aggravée', 'aggravées'), 'updated': ('mise à jour', 'mises à jour'), 'new': ('nouvelle', 'nouvelles'),
    'resolved': ('résolue', 'résolues'),
}
MAX_SOURCE_URL = 300  # au-delà, le lien serait coupé entre deux messages : on l'écarte


def _count_label(vulns: list) -> str:
    """« 2 CVE » seulement si ce sont des CVE : une faille sans identifiant CVE n'en est pas une."""
    n = len(vulns)
    if all(v.identifier.upper().startswith('CVE-') for v in vulns):
        return f'{n} CVE'
    return f'{n} vulnérabilité' + 's' * (n > 1)


def _version(text: str) -> str:
    """Token version/KB en tête du texte (« 7.4.5 ou supérieur » → « 7.4.5 »), sinon '' : jamais de prose."""
    m = _VERSION_RE.match(text.strip())
    return m.group(0) if m else ''


def _cut_on_word(text: str, max_units: int) -> str:
    """Tronque sur une frontière de mot avec « … » : jamais « malveilla »."""
    text = ' '.join(text.split())
    if _clen(text) <= max_units:
        return text
    head = _truncate(text, max_units - 1)
    if ' ' in head:
        head = head[: head.rindex(' ')]
    return head.rstrip(' ,;:—-') + '…'


def _sentence(v: Vulnerability) -> str:
    """Phrase de la puce : `summary` du modèle, sinon la 1re phrase de la description.
    Une fin de phrase exige une majuscule derrière et 20 caractères devant : « e.g. », « v1.2. » ne coupent pas."""
    text = _URL_IN_TEXT_RE.sub(lambda m: _short_url_label(m.group(0)), (v.summary or '').strip() or v.description)
    text = ' '.join(text.split())
    for m in _SENTENCE_END_RE.finditer(text):
        if m.start() >= 20 and text[m.end():m.end() + 1].isupper():
            text = text[: m.start()]
            break
    return _cut_on_word(text, 120)


_CVE_HEADERS = ['CVE', 'SEV', 'CVSS', 'EPSS', 'KEV', 'PATCH']


def _cve_rows(vulns: list, default_patch: str) -> list[list[str]]:
    return [
        [
            v.identifier,
            {'critical': 'CRIT', 'high': 'HIGH', 'medium': 'MED', 'low': 'LOW'}.get(v.severity, _UNKNOWN),
            f'{v.cvss:.1f}' if v.cvss is not None else _UNKNOWN,
            f'{v.epss:.0%}' if v.epss is not None else _UNKNOWN,
            'oui' if v.kev_listed else 'non',
            (_version(v.patch or '') or default_patch or _UNKNOWN)[:12],
        ]
        for v in vulns
    ]


def _cve_widths(vulns: list, default_patch: str) -> list[int]:
    """Largeurs calculées sur TOUTES les CVE : tous les blocs ont la même largeur de ligne (découpage exact)."""
    rows = [_CVE_HEADERS, *_cve_rows(vulns, default_patch)]
    widths = [max(_clen(r[i]) for r in rows) for i in range(len(_CVE_HEADERS))]
    widths[0] = min(widths[0], 40)
    return widths


def _cve_table(vulns: list, default_patch: str, widths: list[int]) -> str:
    """Tableau monospace ASCII (pas d'emoji dans un bloc code)."""
    return _md_table(_CVE_HEADERS, _cve_rows(vulns, default_patch), widths)


_CVE_IN_TEXT = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)


def _item_line(it: FeedItemSummary) -> str:
    link = f'[{md_escape(_short_url_label(it.link))}]({safe_url(it.link)})' if it.link.startswith(('http://', 'https://')) else ''
    return f'• {md_escape(_cut_on_word(_clean_prose(it.title, 300), 100))}' + (f' {link}' if link else '')


def build_text_messages(report: FeedReport) -> list[str]:
    """Format DS-C : texte plat dans `content`. Tableau monospace (avec PATCH) + une puce par CVE
    (produit — phrase coupée sur un mot ; 🔥/KEV seulement si avéré), puces cappées à 15, puis une ligne
    de sources (chaque domaine une fois). Liens = [domaine](url), jamais d'URL longue en clair. Découpé à <= 2000 unités UTF-16, fences équilibrées, surrogate-safe.
    """
    # dédup des vulnérabilités par identifiant (le LLM peut répéter)
    seen_ids: set[str] = set()
    vulns = []
    for v in report.vulnerabilities:
        key = v.identifier.strip().upper()
        if key not in seen_ids:
            seen_ids.add(key)
            vulns.append(v)
    vulns.sort(key=lambda v: v.priority or 'P9')  # P1 d'abord ; sans carte tout est vide, l'ordre est inchangé

    emoji, label = {'alert': ('🚨', 'ALERTE CTI'), 'escalade': ('⬆️', 'ESCALADE CTI'),
                    'digest': ('📰', 'Digest CTI')}.get(report.alert_kind, ('🛡️', 'Veille CTI'))
    header = f'{emoji} **{label} — {md_escape(report.feed_name)}** · {report.period} · {_count_label(vulns)}'
    n_watch = sum(1 for v in vulns if v.watch_tags)
    if n_watch:  # PR-A — compte de CVE taguées (pas de technos), masqué si 0
        header += f' · 🎯 {n_watch} sur votre périmètre'
    elif report.alert_kind in ('alert', 'escalade') and vulns:
        header += ' · hors périmètre'
    delta = ''
    if report.changes:
        counts: dict[str, int] = {}
        for c in report.changes:
            counts[c.kind] = counts.get(c.kind, 0) + 1
        labels = [f'{n} {_DELTA_LABELS[k][1] if n > 1 else _DELTA_LABELS[k][0]}'
                  for k in _DELTA_LABELS if (n := counts.get(k))]
        delta = '📊 Δ : ' + ' · '.join(labels) if labels else ''

    change_by_cve = {(c.cve or '').strip().upper(): c.kind for c in report.changes if c.cve}
    parts: list[str] = [header + ('\n' + delta if delta else '')]
    bullets: list[str] = []
    if vulns:
        default_patch = ''
        # mitigation de niveau rapport : n'est attribuable à un CVE que si le rapport n'en a qu'un (S4)
        if report.mitigations and len(vulns) == 1:
            # seul le token version/KB, jamais la prose qui suit (« 7.4.5 ou supérieur » → « 7.4.5 »)
            default_patch = _version(report.mitigations[0])
        # lignes par bloc dérivées de la largeur d'une ligne (identique dans tous les blocs), en laissant
        # la place de l'en-tête + ligne Δ pour que le 1er bloc parte avec l'en-tête au lieu d'un message seul
        widths = _cve_widths(vulns, default_patch)
        row_units = sum(widths) + 3 * len(widths) + 2  # '| ' + cellules jointes par ' | ' + ' |' + saut de ligne
        ROWS_PER_BLOCK = max(1, (CONTENT_MAX - _clen(parts[0]) - 20) // row_units - 2)
        for i in range(0, len(vulns), ROWS_PER_BLOCK):
            chunk = vulns[i : i + ROWS_PER_BLOCK]
            suffix = f' ({i // ROWS_PER_BLOCK + 1})' if len(vulns) > ROWS_PER_BLOCK else ''
            parts.append('```' + suffix + '\n' + _cve_table(chunk, default_patch, widths) + '\n```')
        # une ligne par CVE : produit — phrase ; l'exploitation n'apparaît que si elle est avérée
        for v in vulns[:15]:  # cap des puces ; le tableau reste exhaustif
            tag = _DELTA_EMOJI.get(change_by_cve.get(v.identifier.strip().upper()), '') if report.changes else ''
            marks = tag + ('🎯' if v.watch_tags else '')
            line = '• ' + (f'{marks} ' if marks else '') + f'**{md_escape(_cut_on_word(v.identifier, 60))}**'
            if v.affected and (product := _cut_on_word(_clean_prose(v.affected[0], 200), 40)):
                line += ' · ' + md_escape(product)
            if sentence := _sentence(v):
                line += ' — ' + md_escape(sentence)
            if v.exploited_in_wild:
                line += ' · 🔥 exploitée'
            elif v.kev_listed:
                line += ' · KEV'
            if v.priority:
                line += f' · **{v.priority}** sous {md_escape(v.fix_within)} · {md_escape(v.layer)}'
            bullets.append(line)
    else:  # pas de CVE : liste compacte des items
        for it in report.items[:10]:
            bullets.append(_item_line(it))
    if len(vulns) > 15:
        bullets.append(f'… et {len(vulns) - 15} autres CVE (voir tableau)')
    links: dict[str, str] = {}  # domaine → 1re URL sûre : chaque source une seule fois
    for url in report.sources:
        safe = safe_url(url)
        if safe.startswith(('http://', 'https://')) and _clen(safe) <= MAX_SOURCE_URL:
            links.setdefault(_short_url_label(safe), safe)
    if links and vulns:
        label = 'Source' if len(links) == 1 else 'Sources'
        shown = ' · '.join(f'[{md_escape(d)}]({u})' for d, u in list(links.items())[:3])
        more = f' · +{len(links) - 3}' if len(links) > 3 else ''
        bullets.append(f'🔗 {label} : {shown}{more}')
    digest = []
    if report.alert_kind == 'digest':
        # le digest quotidien n'écarte rien : éléments sans CVE puis une ligne par sujet restant, sur autant de messages que nécessaire
        bullets += [_item_line(it) for it in report.items if not _CVE_IN_TEXT.search(f'{it.title} {it.summary}')]
        if report.digest:
            bullets.append(f'🧾 **Autres sujets ({len(report.digest)})**')
            bullets += [_item_line(d) for d in report.digest]
    elif report.digest:
        digest.append('🧾 Digest : ' + ', '.join(md_escape(_clean_prose(d.title, 60)) for d in report.digest[:5]))

    # assemblage en messages <= CONTENT_MAX unités, coupure sur les limites de blocs ;
    # blocs séparés par une ligne vide, puces consécutives par un simple saut de ligne
    blocks = [(b, '\n\n') for b in parts[1:]]
    blocks += [(b, '\n\n' if i == 0 else '\n') for i, b in enumerate(bullets)]
    blocks += [(b, '\n\n') for b in digest]
    messages: list[str] = []
    current = parts[0]
    for block, sep in blocks:
        candidate = f'{current}{sep}{block}' if current else block
        if _clen(candidate) > CONTENT_MAX:
            messages.append(current)
            current = block
        else:
            current = candidate
        while _clen(current) > CONTENT_MAX:  # hard-split surrogate-safe
            piece = _fit(current[:CONTENT_MAX], CONTENT_MAX)
            messages.append(piece)
            current = current[len(piece):]
    while _clen(current) > CONTENT_MAX:  # en-tête seul (aucun bloc) : la boucle ci-dessus n'a pas tourné
        piece = _fit(current[:CONTENT_MAX], CONTENT_MAX)
        messages.append(piece)
        current = current[len(piece):]
    if current.strip():
        messages.append(current)
    return messages or [_truncate(header, CONTENT_MAX)]


def build_link_buttons(report: FeedReport) -> list[dict]:
    """Action row of link buttons (Discord type 5) pointing at the source articles. Max 5."""
    seen: set[str] = set()
    buttons = []
    for it in report.items:
        if it.link and it.link not in seen and it.link.startswith(('http://', 'https://')):
            seen.add(it.link)
            buttons.append({'type': 2, 'style': 5, 'label': _truncate(it.title, 80) or it.link[:80], 'url': it.link})
        if len(buttons) >= MAX_BUTTONS:
            break
    if not buttons:
        return []
    return [{'type': 1, 'components': buttons}]


def _webhook_url(webhook_url: str, *, with_components: bool, thread_id: str | None = None) -> str:
    params = {'wait': 'true'}
    if with_components:
        params['with_components'] = 'true'  # required for link buttons on non-application-owned webhooks
    if thread_id:
        params['thread_id'] = thread_id  # message posté dans ce fil du salon du webhook
    sep = '&' if '?' in webhook_url else '?'
    return f'{webhook_url}{sep}{urlencode(params)}'


@dataclass(frozen=True)
class DeliveryResult:
    """Résultat de livraison. `__bool__` garde le pipeline (`all(results)`, `and ok`) intact.

    `message_ids` : ids des messages Discord créés (wait=true), un par chunk en format texte — un thread
    peut être ouvert sur n'importe lequel (Q&A thread P1). Égalité/hash générés par la dataclass.
    """
    ok: bool
    message_ids: tuple[str, ...] = ()
    channel_id: str | None = field(default=None, compare=False)  # salon du premier message : pour y ouvrir un fil

    @property
    def message_id(self) -> str | None:
        return self.message_ids[0] if self.message_ids else None

    def __bool__(self) -> bool:
        return self.ok


def _message_ids(resp: httpx.Response) -> tuple[str | None, str | None]:
    """(id du message, id de son salon). Discord renvoie le message créé seulement avec wait=true (200) ; 204 = pas de corps."""
    if resp.status_code != 200:
        return None, None
    try:
        data = resp.json()
    except (json.JSONDecodeError, ValueError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    return (str(data['id']) if data.get('id') else None), (str(data['channel_id']) if data.get('channel_id') else None)


async def _post_with_retry(webhook_url: str, *, client: httpx.AsyncClient, payload: dict,
                           thread_id: str | None = None) -> 'DeliveryResult':
    """POST with retries: 3 transport attempts (5xx/network, backoff), plus a separate budget
    of MAX_RATE_LIMIT_HITS for 429s (which don't consume the transport attempts)."""
    url = _webhook_url(webhook_url, with_components=bool(payload.get('components')), thread_id=thread_id)
    attempt = 0
    rate_limit_hits = 0
    while True:
        try:
            resp = await client.post(url, json=payload, timeout=30)
        except httpx.HTTPError as e:
            attempt += 1
            log.warning('discord webhook attempt %d failed: %s', attempt, type(e).__name__)  # str(e) peut contenir l'URL (= le secret)
            if attempt >= 3:
                break
            await asyncio.sleep(2 ** (attempt - 1))
            continue
        if resp.status_code in (200, 204):
            mid, channel = _message_ids(resp)
            return DeliveryResult(True, (mid,) if mid else (), channel)
        if resp.status_code == 429:
            rate_limit_hits += 1
            if rate_limit_hits > MAX_RATE_LIMIT_HITS:
                break
            try:
                retry_after = float(resp.json().get('retry_after', 1))
            except (json.JSONDecodeError, AttributeError, ValueError):
                retry_after = 1.0
            await asyncio.sleep(min(retry_after, MAX_RETRY_AFTER_S))
            continue
        if resp.status_code >= 500:
            attempt += 1
            if attempt >= 3:
                break
            log.warning('discord webhook 5xx (%s), retrying', resp.status_code)
            await asyncio.sleep(2 ** (attempt - 1))
            continue
        log.warning('discord webhook %s: %s', resp.status_code, resp.text[:200])
        return DeliveryResult(False)  # 4xx (bad webhook/payload) is not retryable
    log.error('discord webhook failed after retries')
    return DeliveryResult(False)


MONTHS = ('janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre')


async def _start_thread(token: str, channel_id: str, message_id: str, name: str, *, client: httpx.AsyncClient) -> bool:
    """Ouvre un fil sous un message (le fil porte l'id du message). Faux si Discord refuse, par exemple sans la
    permission « Créer des fils publics » : l'appelant continue alors dans le salon. Ne lève jamais."""
    try:
        resp = await client.post(f'https://discord.com/api/v10/channels/{channel_id}/messages/{message_id}/threads', timeout=15,
                                 headers={'Authorization': f'Bot {token}'}, json={'name': name[:100], 'auto_archive_duration': 1440})
    except httpx.HTTPError as e:
        log.warning('fil du digest non créé : %s', type(e).__name__)
        return False
    if resp.status_code not in (200, 201):
        log.warning('fil du digest non créé (%s) : %s', resp.status_code, resp.text[:200])
        return False
    return True


async def notify_reports(
    webhook_url: str,
    reports: list[FeedReport],
    *,
    client: httpx.AsyncClient,
    fmt: str = 'text',
    thread_token: str = '',
) -> list[DeliveryResult]:
    """Envoie les rapports. fmt='components' : Components V2 (fiches par CVE, digest tableau de bord silencieux).
    fmt='text' (DS-C) : messages `content` plats compacts. fmt='embed' : un embed riche par rapport (legacy). Never raises; one bad report must not abort
    the others. Returns one DeliveryResult per report (truthy = delivered 2xx) for per-feed mark_seen.
    `thread_token` (token du bot) : un digest de plusieurs messages continue dans un fil ouvert sous le premier."""
    results: list[DeliveryResult] = []
    for report in reports:
        try:
            if fmt in ('text', 'components'):
                if fmt == 'components':
                    from .discord_components import build_component_messages  # import tardif : il importe ce module

                    payloads = build_component_messages(report)
                else:
                    payloads = [{'content': c, 'flags': SUPPRESS_EMBEDS} for c in build_text_messages(report)]
                oks = []
                thread_id = None
                for payload in payloads:
                    oks.append(await _post_with_retry(
                        webhook_url, client=client, payload={**payload, 'allowed_mentions': {'parse': []}}, thread_id=thread_id,
                    ))
                    first = oks[0]
                    # digest en plusieurs messages : le premier reste dans le salon, la suite part dans un fil ouvert dessous
                    if (len(oks) == 1 and thread_token and report.alert_kind == 'digest' and len(payloads) > 1
                            and first.message_id and first.channel_id):
                        day = report.generated_at  # shortcut: date UTC ; avant 02:00 heure de Paris ce serait la veille, passer le fuseau si DIGEST_HOUR < 2
                        if await _start_thread(thread_token, first.channel_id, first.message_id,
                                               f'Digest du {day.day} {MONTHS[day.month - 1]} {day.year}', client=client):
                            thread_id = first.message_id
                    await asyncio.sleep(0.4)  # ≤ 2,5 msg/s : au plus le bucket webhook (5 / 2 s), évite le 429
                # un rapport = OK seulement si tous ses messages sont livrés ; on garde tous les ids (H1)
                results.append(DeliveryResult(all(oks), tuple(m for o in oks for m in o.message_ids)))
            else:
                payload: dict = {
                    'embeds': [build_report_embed(report)],
                    'allowed_mentions': {'parse': []},
                }
                components = build_link_buttons(report)
                if components:
                    payload['components'] = components
                results.append(await _post_with_retry(webhook_url, client=client, payload=payload))
        except Exception:
            results.append(DeliveryResult(False))
            log.exception('notify_reports: report %s failed, continuing with the rest', report.feed_name)
    return results


async def notify_canary(webhook_url: str, *, client: httpx.AsyncClient) -> DeliveryResult:
    """Test message (canary) to validate the webhook end-to-end. Never raises; returns success."""
    try:
        payload = {
            'embeds': [
                {
                    'author': {'name': 'cybernews-agent — canary'},
                    'title': '✅ Webhook Discord OK',
                    'description': (
                        'Ce message de test valide la configuration du webhook.\n'
                        'Rendu attendu : embed vert, ce lien masqué fonctionne — '
                        '[docs Discord webhooks](https://discord.com/developers/docs/resources/webhook), '
                        'et le bouton lien ci-dessous.'
                    ),
                    'color': 0x2ECC71,
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'footer': {'text': 'cybernews-agent canary — supprimer ce message si besoin'},
                }
            ],
            'components': [
                {
                    'type': 1,
                    'components': [
                        {
                            'type': 2,
                            'style': 5,
                            'label': 'Docs webhooks Discord',
                            'url': 'https://discord.com/developers/docs/resources/webhook',
                        }
                    ],
                }
            ],
            'allowed_mentions': {'parse': []},
        }
        return await _post_with_retry(webhook_url, client=client, payload=payload)
    except Exception:
        log.exception('notify_canary failed')
        return DeliveryResult(False)


async def notify_error(webhook_url: str, message: str, *, client: httpx.AsyncClient) -> None:
    """Alert embed on pipeline failure. Never raises."""
    try:
        payload = {
            'embeds': [
                {
                    'title': 'Cybernews — ERREUR pipeline',
                    'description': md_escape(message)[:1000],
                    'color': 0xFF0000,
                }
            ],
            'allowed_mentions': {'parse': []},
        }
        await _post_with_retry(webhook_url, client=client, payload=payload)
    except Exception:
        log.exception('notify_error failed')

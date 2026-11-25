"""Format Discord « components » (Components V2), maquettes validées le 2026-11-08.

- Alerte / rapport : en-tête, puis une fiche (container coloré) par CVE — couleur = sévérité, rouge si
  exploitée ou au KEV —, au-delà de 15 CVE une ligne par CVE, boutons-liens vers les sources.
- Digest quotidien : un tableau de bord (compteurs, puis périmètre, critiques, élevées…) envoyé sans
  notification.

Limites Discord par message : 40 composants (imbriqués compris), 4000 caractères de texte au total
(vérifié : « Components displayable text size exceeds maximum size of 4000 »). Tout est découpé en
autant de messages que nécessaire, sans rien perdre. Les champs du rapport (flux RSS, LLM) ne sont
jamais des instructions : tout passe par md_escape / safe_url.
"""

import re
from dataclasses import dataclass, field

from .discord_text import (
    CVE_IN_TEXT,
    DELTA_EMOJI,
    DELTA_LABELS,
    clean_prose,
    clen,
    count_label,
    cut_on_word,
    sentence,
    short_url_label,
    truncate,
    version,
)
from ..report_schema import FeedItemSummary, FeedReport, Vulnerability
from ..export.report import md_escape, safe_url

IS_COMPONENTS_V2 = 1 << 15
SUPPRESS_NOTIFICATIONS = 1 << 12
MAX_COMPONENTS = 40
TEXT_BUDGET = 3800  # sous les 4000 de Discord : marge pour sa façon de compter
MAX_CARDS = 15  # au-delà, une ligne par CVE : un rapport de 60 CVE reste à quelques messages
MAX_SOURCES = 5
MAX_BUTTON_URL = 512
CHUNK = 1500  # taille max d'un bloc de texte, pour pouvoir couper une longue liste entre deux messages

RED, ORANGE, YELLOW, BLUE, GREY = 0xE5484D, 0xF76B15, 0xFFC53D, 0x3E63DD, 0x8B8D98
_SEVERITY = {  # sévérité → (pastille, libellé, (singulier, pluriel), couleur, rang)
    'critical': ('🔴', 'Critique', ('critique', 'critiques'), RED, 0),
    'high': ('🟠', 'Élevée', ('élevée', 'élevées'), ORANGE, 1),
    'medium': ('🟡', 'Moyenne', ('moyenne', 'moyennes'), YELLOW, 2),
    'low': ('🔵', 'Faible', ('faible', 'faibles'), GREY, 3),
}
_UNKNOWN_SEV = ('⚪', 'Non classée', ('non classée', 'non classées'), GREY, 4)
_KIND = {'alert': ('🚨', 'ALERTE CTI'), 'escalate': ('⬆️', 'ESCALADE CTI'), 'escalade': ('⬆️', 'ESCALADE CTI')}  # 'escalade' = rapports legacy
_GHSA = re.compile(r'^GHSA(-[0-9a-z]{4}){3}$', re.IGNORECASE)


def _sev(v: Vulnerability) -> tuple:
    return _SEVERITY.get((v.severity or '').lower(), _UNKNOWN_SEV)


def _text(content: str) -> dict:
    return {'type': 10, 'content': content}


def _plural(n: int, forms: tuple[str, str]) -> str:
    return forms[1] if n > 1 else forms[0]


def _advisory_link(identifier: str) -> str:
    ident = identifier.strip()
    if re.fullmatch(r'CVE-\d{4}-\d{4,}', ident, re.IGNORECASE):
        return f'https://nvd.nist.gov/vuln/detail/{ident.upper()}'
    if _GHSA.match(ident):
        return f'https://github.com/advisories/{ident}'
    return ''


def _vulns(report: FeedReport) -> list[Vulnerability]:
    """Dédupliquées (le LLM peut répéter), puis : priorité carte, exploitée/KEV, sévérité, CVSS."""
    seen: set[str] = set()
    out = []
    for v in report.vulnerabilities:
        key = v.identifier.strip().upper()
        if key not in seen:
            seen.add(key)
            out.append(v)
    return sorted(out, key=lambda v: (v.priority or 'P9', not (v.exploited_in_wild or v.kev_listed),
                                      _sev(v)[4], -(v.cvss or 0)))


def _product(v: Vulnerability) -> str:
    return cut_on_word(clean_prose(v.affected[0], 200), 40) if v.affected else ''


MAX_PATCH = 24  # « 7.4.5-1 », « KB5041585 » : au-delà ce n'est plus une version, et la fiche déborderait


_ANY_VERSION = re.compile(r'(?<![\w.])v?\d+(?:\.\d+)+[-\w]*')


def _patch(v: Vulnerability, default: str) -> str:
    """La version en tête du champ, sinon la première qu'il contient (« KVM : 1.10.3+ (RM10…) » était affiché « non
    communiqué »). Un champ sans version (« Mettre à jour ») reste un conseil, pas un correctif nommé."""
    text = v.patch or ''
    return (version(text) or (m.group(0) if (m := _ANY_VERSION.search(text)) else '') or default)[:MAX_PATCH]


def _exploitation(v: Vulnerability) -> str:
    return '🔥 exploitée' if v.exploited_in_wild else ('KEV' if v.kev_listed else '')


def _short(text: str, n: int = 40) -> str:
    """Champ court échappé : borné AVANT l'échappement, qui peut doubler la longueur."""
    return md_escape(cut_on_word(clean_prose(text, 400), n))


def _priority(v: Vulnerability) -> str:
    if not v.priority:
        return ''
    out = f'**{_short(v.priority, 12)}**' + (f' sous {_short(v.fix_within, 20)}' if v.fix_within else '')
    return out + (f' · {_short(v.layer)}' if v.layer else '')


def _sources(report: FeedReport) -> list[tuple[str, str]]:
    """(libellé, URL) des sources distinctes ; limites Discord comptées en unités UTF-16."""
    out: dict[str, str] = {}  # URL → domaine affiché
    for url in report.sources:
        safe = safe_url(url)
        if safe.startswith(('http://', 'https://')) and clen(safe) <= MAX_BUTTON_URL and (label := short_url_label(safe)):
            out.setdefault(safe, label)
    return [(d, u) for u, d in out.items()][:MAX_SOURCES]


def _component_item_line(it: FeedItemSummary) -> str:  # format liste components V2 (« - »)
    title = md_escape(cut_on_word(clean_prose(it.title, 300), 100))
    if it.link.startswith(('http://', 'https://')) and (label := short_url_label(it.link)):
        return f'- {title} · [{md_escape(label)}]({safe_url(it.link)})'
    return f'- {title}'


# ---------- découpage en messages ----------


@dataclass
class _Unit:
    component: dict
    heading: str = ''  # titre de section, répété « (suite) » si la section continue dans le message suivant


@dataclass
class _Message:
    components: list = field(default_factory=list)
    count: int = 0
    size: int = 0


def _weight(c: dict) -> tuple[int, int]:
    """(composants, caractères) d'un composant, enfants et accessoire compris."""
    n, size = 1, clen(c['content']) if c['type'] == 10 else 0
    for child in c.get('components', []):
        cn, cs = _weight(child)
        n, size = n + cn, size + cs
    return n + (1 if 'accessory' in c else 0), size


def _text_units(heading: str, lines: list[str]) -> list[_Unit]:
    """Une section = un titre + ses lignes, en blocs de texte d'au plus CHUNK caractères."""
    units: list[_Unit] = []
    current = heading
    for line in lines:
        if current and clen(current) + 1 + clen(line) > CHUNK:
            units.append(_Unit(_text(current), heading))
            current = ''
        current = f'{current}\n{line}' if current else line
    if current:
        units.append(_Unit(_text(current), heading))
    return units


def _pack(units: list[_Unit], *, overhead: tuple[int, int] = (0, 0), continuation=None) -> list[_Message]:
    """Remplit les messages dans l'ordre. `overhead` : place prise par un container englobant ;
    `continuation(i)` : composant d'en-tête ajouté en tête des messages suivants."""
    limit_n, limit_s = MAX_COMPONENTS - overhead[0], TEXT_BUDGET - overhead[1]
    messages = [_Message()]
    for unit in units:
        n, s = _weight(unit.component)
        if s > limit_s - 200 and unit.component['type'] == 10:  # filet : un seul texte ne doit jamais dépasser
            unit = _Unit(_text(truncate(unit.component['content'], limit_s - 200)), unit.heading)
            n, s = _weight(unit.component)
        msg = messages[-1]
        if msg.components and (msg.count + n > limit_n or msg.size + s > limit_s):
            msg = _Message()
            messages.append(msg)
            if continuation is not None:
                head = continuation()
                msg.components.append(head)
                msg.count, msg.size = _weight(head)
            if unit.heading and not unit.component.get('content', '').startswith(unit.heading):
                unit = _Unit(_text(f'{unit.heading} (suite)\n{unit.component["content"]}'))
                n, s = _weight(unit.component)
        msg.components.append(unit.component)
        msg.count += n
        msg.size += s
    return messages


# ---------- alerte / rapport : une fiche par CVE ----------


def _header(report: FeedReport, vulns: list[Vulnerability]) -> str:
    emoji, label = _KIND.get(report.alert_kind, ('🛡️', 'Veille CTI'))
    meta = [f'<t:{int(report.generated_at.timestamp())}:f>']
    if report.changes:
        counts: dict[str, int] = {}
        for c in report.changes:
            counts[c.kind] = counts.get(c.kind, 0) + 1
        labels = [f'{n} {_plural(n, DELTA_LABELS[k])}' for k in DELTA_LABELS if (n := counts.get(k))]
        if labels:
            meta.append('📊 ' + ' · '.join(labels))
    itw = sum(v.exploited_in_wild for v in vulns)
    kev = sum(v.kev_listed for v in vulns)
    if vulns:
        exploited = [f'🔥 {itw} {_plural(itw, ("exploitée", "exploitées"))}'] if itw else []
        exploited += [f'KEV {kev}'] if kev else []
        meta.append(' · '.join(exploited) or 'aucune exploitée')
    n_watch = sum(1 for v in vulns if v.watch_tags)
    if n_watch:
        meta.append(f'🎯 {n_watch} dans votre périmètre')
    elif report.alert_kind in _KIND and vulns:
        meta.append('hors périmètre')
    return (f'## {emoji} {label} — {_short(report.feed_name, 80)} · {count_label(vulns)}\n-# ' + ' · '.join(meta))


def _card(v: Vulnerability, delta: str, default_patch: str) -> dict:
    emoji, label, _forms, color, _rank = _sev(v)
    title = ' '.join(x for x in (emoji, delta, '🎯' if v.watch_tags else '', md_escape(cut_on_word(v.identifier, 60))) if x)
    product = _product(v)
    line = ' — '.join(x for x in (f'**{md_escape(product)}**' if product else '', md_escape(sentence(v))) if x)
    patch = _patch(v, default_patch)
    meta = [label, f'CVSS {v.cvss:.1f}' if v.cvss is not None else 'CVSS —',
            f'EPSS {v.epss:.0%}' if v.epss is not None else 'EPSS —', _exploitation(v),
            f'correctif : `{md_escape(patch)}`' if patch else 'correctif : non communiqué', _priority(v)]
    if link := _advisory_link(v.identifier):
        meta.append(f'[{"NVD" if "nvd" in link else "GitHub"}]({link})')
    accent = RED if v.exploited_in_wild or v.kev_listed else color
    return {'type': 17, 'accent_color': accent, 'components': [
        _text(f'### {title}' + (f'\n{line}' if line else '')),
        _text('-# ' + ' · '.join(x for x in meta if x)),
    ]}


def _compact_line(v: Vulnerability) -> str:
    parts = [f'{_sev(v)[0]} **{md_escape(cut_on_word(v.identifier, 60))}**']
    if p := _product(v):
        parts.append(md_escape(p))
    line = ' · '.join(parts)
    if s := sentence(v):
        line += ' — ' + md_escape(s)
    return f'- {line}' + (f' · {x}' if (x := _exploitation(v)) else '')


def _alert_messages(report: FeedReport) -> list[dict]:
    vulns = _vulns(report)
    # mitigation de niveau rapport : attribuable à la CVE seulement si le rapport n'en a qu'une
    default_patch = version(report.mitigations[0]) if report.mitigations and len(vulns) == 1 else ''
    delta = {(c.cve or '').strip().upper(): c.kind for c in report.changes if c.cve}
    units = [_Unit(_text(_header(report, vulns)))]
    units += [_Unit(_card(v, DELTA_EMOJI.get(delta.get(v.identifier.strip().upper()), ''), default_patch))
              for v in vulns[:MAX_CARDS]]
    if rest := vulns[MAX_CARDS:]:
        units += _text_units(f'### Autres CVE ({len(rest)})', [_compact_line(v) for v in rest])
    if not vulns and report.items:
        units += _text_units('', [_component_item_line(it) for it in report.items[:10]])
    if report.digest and report.alert_kind != 'digest':
        units.append(_Unit(_text('-# 🧾 Aussi : ' + ' · '.join(
            md_escape(cut_on_word(clean_prose(d.title, 200), 60)) for d in report.digest[:5]))))
    messages = _pack(units)
    if sources := _sources(report):
        label = 'Source' if len(sources) == 1 else 'Sources'
        row = {'type': 1, 'components': [
            {'type': 2, 'style': 5, 'label': truncate(f'{label} · {d}', 80), 'url': u} for d, u in sources]}
        n, _s = _weight(row)
        if messages[-1].count + n > MAX_COMPONENTS:
            messages.append(_Message([_text('-# Sources')], *_weight(_text('-# Sources'))))
        messages[-1].components.append(row)
    return [{'flags': IS_COMPONENTS_V2, 'components': m.components} for m in messages]


# ---------- digest : tableau de bord silencieux ----------


def _digest_line(v: Vulnerability, delta: str, default_patch: str) -> str:
    ident = md_escape(cut_on_word(v.identifier, 60))
    ref = f'[{ident}]({link})' if (link := _advisory_link(v.identifier)) else f'**{ident}**'
    line = f'**{md_escape(p)}** · {ref}' if (p := _product(v)) else ref
    if s := sentence(v):
        line += ' — ' + md_escape(s)
    extras = [f'`{md_escape(patch)}`' if (patch := _patch(v, default_patch)) else '', _exploitation(v), _priority(v)]
    line += ''.join(f' · {x}' for x in extras if x)
    return f'- {delta} {line}' if delta else f'- {line}'


def _digest_messages(report: FeedReport) -> list[dict]:
    vulns = _vulns(report)
    default_patch = version(report.mitigations[0]) if report.mitigations and len(vulns) == 1 else ''
    # dans un digest tout est nouveau : on ne marque que ce qui a changé
    delta = {(c.cve or '').strip().upper(): DELTA_EMOJI[c.kind]
             for c in report.changes if c.cve and c.kind in ('updated', 'escalated', 'resolved')}
    stamp = int(report.generated_at.timestamp())

    kpi = []
    for sev in (*_SEVERITY.values(), _UNKNOWN_SEV):
        if n := sum(1 for v in vulns if _sev(v) == sev):
            kpi.append(f'{sev[0]} **{n}** {_plural(n, sev[2])}')
    itw = sum(1 for v in vulns if v.exploited_in_wild or v.kev_listed)
    kpi.append(f'🔥 **{itw}** {_plural(itw, ("exploitée", "exploitées"))}')
    kpi.append(f'🎯 **{sum(1 for v in vulns if v.watch_tags)}** périmètre')
    if n_upd := sum(1 for c in report.changes if c.kind == 'updated'):
        kpi.append(f'🔄 **{n_upd}** {_plural(n_upd, DELTA_LABELS["updated"])}')

    def line(v: Vulnerability) -> str:
        return _digest_line(v, delta.get(v.identifier.strip().upper(), ''), default_patch)

    units = [_Unit(_text(f'# 📰 Digest CTI du <t:{stamp}:D>')), _Unit(_text('  ·  '.join(kpi))),
             _Unit({'type': 14, 'divider': True, 'spacing': 1})]
    sections = [('### 🎯 Dans votre périmètre', [v for v in vulns if v.watch_tags])]
    sections += [(f'### {sev[0]} {sev[2][1].capitalize()}', [v for v in vulns if not v.watch_tags and _sev(v) == sev])
                 for sev in (*_SEVERITY.values(), _UNKNOWN_SEV)]
    first = True
    for heading, members in sections:
        if members:
            if not first:
                units.append(_Unit({'type': 14, 'divider': False, 'spacing': 1}))
            units += _text_units(heading, [line(v) for v in members])
            first = False
    listed = {v.identifier.strip().upper() for v in vulns}

    def already_listed(it: FeedItemSummary) -> bool:  # article dont toutes les CVE ont déjà leur ligne plus haut
        found = {c.upper() for c in CVE_IN_TEXT.findall(f'{it.title} {it.summary}')}
        return bool(found) and found <= listed

    others = [it for it in report.items if not already_listed(it)] + list(report.digest)
    if others:
        units.append(_Unit({'type': 14, 'divider': True, 'spacing': 1}))
        units += _text_units(f'### 🧾 Autres sujets ({len(others)})', [_component_item_line(it) for it in others])
    units.append(_Unit({'type': 14, 'divider': True, 'spacing': 1}))
    footer = [count_label(vulns)]
    if others:
        footer.append(f'{len(others)} {_plural(len(others), ("autre sujet", "autres sujets"))}')
    footer.append('🧵 une question ? ouvre un fil sous ce message et mentionne le bot')
    units.append(_Unit(_text('-# ' + ' · '.join(footer))))

    title = f'-# 📰 Digest CTI du <t:{stamp}:D>'
    marker = '\x00SUITE\x00'
    messages = _pack(units, overhead=(1, 0), continuation=lambda: _text(f'{title} · suite ({marker})'))
    total = len(messages)
    for i, m in enumerate(messages[1:], 2):
        m.components[0] = _text(m.components[0]['content'].replace(marker, f'{i}/{total}'))
    return [{'flags': IS_COMPONENTS_V2 | SUPPRESS_NOTIFICATIONS,
             'components': [{'type': 17, 'accent_color': BLUE, 'components': m.components}]} for m in messages]


def build_component_messages(report: FeedReport) -> list[dict]:
    """Charges utiles Discord (sans `allowed_mentions`, ajouté à l'envoi), une par message."""
    return _digest_messages(report) if report.alert_kind == 'digest' else _alert_messages(report)

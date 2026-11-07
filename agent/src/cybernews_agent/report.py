from datetime import datetime

from pydantic import BaseModel, Field


class FeedItemSummary(BaseModel):
    title: str
    link: str
    published: str = ''
    summary: str = ''
    # FR-B: triage + corrélation cross-feeds
    score: float = 0.0
    corroboration: int = 1  # nb de flux rapportant le même item (dédup cross-feeds)


class Change(BaseModel):
    """FR-E: delta vs le rapport précédent du même flux."""

    kind: str  # new / updated / escalated / resolved
    title: str
    cve: str | None = None
    detail: str = ''


class Vulnerability(BaseModel):
    identifier: str  # CVE-..., advisory id, product name
    severity: str  # critical/high/medium/low/unknown
    cvss: float | None = None
    affected: list[str] = Field(
        default_factory=list,
        description='Affected products, each entry self-contained: product name first, then the vulnerable '
        'version range if the source states it (e.g. "FortiOS 7.4.0-7.4.4"). Never "same as above", never an '
        'invented or placeholder version such as "< 0.0".',
    )
    exploited_in_wild: bool = False
    description: str = Field(default='', description='Full technical description in French (several sentences allowed).')
    summary: str = Field(
        default='',
        description='ONE French sentence, at most 120 characters, saying what an attacker can do, in plain words '
        '(e.g. "Une image malveillante peut s\'échapper vers l\'hôte via un lien symbolique."). No product name, '
        'no CVE id, no URL.',
    )
    # FR-A: enrichissement déterministe (écrase/valide les affirmations du LLM)
    kev_listed: bool = False  # présent dans le catalogue CISA KEV
    epss: float | None = None  # score EPSS 0-1
    patch: str = Field(
        default='',
        description='Fixed version or update id ONLY (e.g. "7.4.5", "KB5041585", "6.6-2"). Empty when the source '
        'does not name one. Never a sentence: remediation advice goes to the report mitigations.',
    )
    watch_tags: list[str] = Field(default_factory=list)  # PR-A: technos whitelist matchées (post-review)
    # Carte d'architecture : renseignés par le système après la revue (jamais par le modèle)
    layer: str = Field(default='', description='Laisser vide : renseigné par le système.')
    priority: str = Field(default='', description='Laisser vide : renseigné par le système.')
    fix_within: str = Field(default='', description='Laisser vide : renseigné par le système.')


class AttackerPerspective(BaseModel):
    """How an attacker would proceed — high-level TTPs for defensive prioritization.

    No weaponized exploit code: attack chain, ATT&CK mapping, prerequisites, IoCs only.
    """

    attack_chain: list[str] = Field(default_factory=list)
    mitre_attack_ttps: list[str] = Field(default_factory=list)  # e.g. T1190
    prerequisites: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)


class ReviewVerdict(BaseModel):
    reviewer_model: str
    approved: bool
    issues: list[str] = Field(default_factory=list)
    suggestions: list[str] = Field(default_factory=list)
    reviewed_at: datetime


class FeedReport(BaseModel):
    feed_name: str
    generated_at: datetime
    period: str  # e.g. 2026-11-05
    items: list[FeedItemSummary] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    attacker_perspective: AttackerPerspective = Field(default_factory=AttackerPerspective)
    mitigations: list[str] = Field(default_factory=list)
    detection: list[str] = Field(default_factory=list)  # sigma/yara/ids rules
    sources: list[str] = Field(default_factory=list)
    reviews: list[ReviewVerdict] = Field(default_factory=list)
    run_tokens: int = 0  # LLM tokens consumed for this report (analyst + reviewers)
    # FR-E: delta vs rapport précédent
    changes: list[Change] = Field(default_factory=list)
    # FR-B: items écartés du rapport détaillé (score < seuil) → section digest
    digest: list[FeedItemSummary] = Field(default_factory=list)
    # PR-A: union des watch_tags des vulnérabilités
    watch_tags: list[str] = Field(default_factory=list)
    # Livraison scindée : '' (legacy) | 'alert' | 'escalade' | 'digest' — pilote l'en-tête Discord
    alert_kind: str = ''


_MD_CHARS = '\\`*_[]()#>|~'


def md_escape(text: str) -> str:
    """Escape markdown metacharacters — feed/article text is attacker-controlled."""
    text = text.replace('\n', ' ')
    return ''.join(f'\\{c}' if c in _MD_CHARS else c for c in text)


def _esc(cell: str) -> str:
    return md_escape(cell)  # includes pipe escaping, safe in table cells


def safe_url(url: str) -> str:
    """URL for a markdown autolink <...>: keep http(s) links intact, neutralize <, > and spaces.

    Inside <> autolinks CommonMark takes content literally, so md_escape would corrupt the href.
    Non-http(s) values are escaped as plain text instead.
    """
    u = ''.join(c for c in url if c >= ' ' and c != '\x7f')  # strip control chars / newlines
    if u.lower().startswith(('http://', 'https://')):
        # encode what breaks a markdown link/autolink slot: spaces, <>, and parens
        return u.replace(' ', '%20').replace('<', '%3C').replace('>', '%3E').replace('(', '%28').replace(')', '%29')
    return md_escape(url)


def render_markdown(report: FeedReport) -> str:
    lines = [
        f'# Rapport de veille — {report.feed_name}',
        '',
        f'- Généré le : {report.generated_at.isoformat()}',
        f'- Période : {report.period}',
        f"- Items analysés : {len(report.items)}",
        '',
        '## Synthèse',
        '',
    ]
    if report.vulnerabilities:
        top = max(
            report.vulnerabilities,
            key=lambda v: (v.cvss if v.cvss is not None else 0),
        )
        lines.append(
            f"{len(report.vulnerabilities)} vulnérabilité(s) identifiée(s), "
            f"la plus sévère : **{top.identifier}** (sévérité {top.severity}"
            + (f", CVSS {top.cvss}" if top.cvss is not None else '')
            + (', exploitée dans la nature' if top.exploited_in_wild else '')
            + ').'
        )
    else:
        lines.append('Aucune vulnérabilité critique identifiée sur la période.')
    lines += ['', '## Items', '']
    for i, item in enumerate(report.items, 1):
        lines.append(f"{i}. **{md_escape(item.title)}** — {md_escape(item.summary)} (<{safe_url(item.link)}>)")
    lines += ['', '## Vulnérabilités', '']
    if report.vulnerabilities:
        lines += [
            '| Identifiant | Sévérité | CVSS | Exploitée | Produits affectés |',
            '|---|---|---|---|---|',
        ]
        for v in report.vulnerabilities:
            lines.append(
                f'| {_esc(v.identifier)} | {_esc(v.severity)} | {v.cvss if v.cvss is not None else ""} '
                f'| {"oui" if v.exploited_in_wild else "non"} | {_esc(", ".join(v.affected))} |'
            )
        lines.append('')
        for v in report.vulnerabilities:
            lines += [f'### {md_escape(v.identifier)}', '']
            # résumé et correctif alimentent l'alerte Discord : reviewers et boucle de correction doivent les voir
            if v.summary:
                lines.append(f'- Résumé : {md_escape(v.summary)}')
            if v.patch:
                lines.append(f'- Correctif : {md_escape(v.patch)}')
            lines += ([''] if v.summary or v.patch else []) + [md_escape(v.description), '']
    else:
        lines += ['Aucune.', '']
    ap = report.attacker_perspective
    lines += [
        '## Perspective attaquant (analyse Senior Cybersecurity Engineer)',
        '',
        '> Objectif : comprendre comment un attaquant s\'y prendrait pour prioriser la défense. '
        'Niveau TTP, aucun code d\'exploit opérationnel.',
        '',
        '### Chaîne d\'attaque',
        '',
    ]
    lines += [f'{i}. {md_escape(step)}' for i, step in enumerate(ap.attack_chain, 1)] or ['- Non évalué', '']
    lines += ['', '### TTP MITRE ATT&CK', '']
    lines += [f'- {md_escape(t)}' for t in ap.mitre_attack_ttps] or ['- Aucun mapping', '']
    lines += ['', '### Prérequis', '']
    lines += [f'- {md_escape(p)}' for p in ap.prerequisites] or ['- Aucun', '']
    lines += ['', '### IoC', '']
    lines += [f'- `{md_escape(ioc)}`' for ioc in ap.iocs] or ['- Aucun publié', '']
    lines += ['', '## Mitigations', '']
    lines += [f'- {md_escape(m)}' for m in report.mitigations] or ['- Aucune', '']
    lines += ['', '## Détection', '']
    lines += [f'- {md_escape(d)}' for d in report.detection] or ['- Aucune règle proposée', '']
    lines += ['', '## Sources', '']
    lines += [f'- <{safe_url(s)}>' for s in report.sources] or ['- Aucune', '']
    if report.watch_tags:  # PR-A : invisible si vide
        lines += ['', '## 🎯 Périmètre surveillé', '']
        lines += [f'- {md_escape(t)}' for t in report.watch_tags]
        lines.append('')
    if report.changes:  # FR-E
        lines += ['', '## Δ vs rapport précédent', '']
        icons = {'new': '🆕', 'updated': '🔄', 'escalated': '⬆️', 'resolved': '✅'}
        for c in report.changes[:20]:
            lines.append(f'- {icons.get(c.kind, "•")} **{c.kind.upper()}** — {md_escape(c.title)}'
                         + (f' ({md_escape(c.detail)})' if c.detail else ''))
        lines.append('')
    if report.digest:  # FR-B
        lines += ['', '## 🧾 Digest (score faible)', '']
        for d in report.digest[:15]:
            lines.append(f'- {md_escape(d.title)} (score {d.score})')
        lines.append('')
    if report.reviews:
        lines += ['', '## Avis des reviewers', '']
        for r in report.reviews:
            status = 'APPROUVÉ' if r.approved else 'CHANGEMENTS DEMANDÉS'
            lines.append(f'- **{r.reviewer_model}** — {status} ({r.reviewed_at.isoformat()})')
            for issue in r.issues:
                lines.append(f'  - issue : {md_escape(issue)}')
            for s in r.suggestions:
                lines.append(f'  - suggestion : {md_escape(s)}')
        lines.append('')
    if report.run_tokens:
        lines += ['', f'---\n*Coût LLM : {report.run_tokens} tokens (analyste + reviewers).*', '']
    return '\n'.join(lines)

from datetime import datetime

from pydantic import BaseModel, Field


class FeedItemSummary(BaseModel):
    title: str
    link: str
    published: str = ''
    summary: str = ''


class Vulnerability(BaseModel):
    identifier: str  # CVE-..., advisory id, product name
    severity: str  # critical/high/medium/low/unknown
    cvss: float | None = None
    affected: list[str] = Field(default_factory=list)
    exploited_in_wild: bool = False
    description: str = ''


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


def _esc(cell: str) -> str:
    return cell.replace('|', '\\|').replace('\n', ' ')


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
        lines.append(f"{i}. **{item.title}** — {item.summary} ({item.link})")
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
            lines += [f'### {v.identifier}', '', v.description, '']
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
    lines += [f'{i}. {step}' for i, step in enumerate(ap.attack_chain, 1)] or ['- Non évalué', '']
    lines += ['', '### TTP MITRE ATT&CK', '']
    lines += [f'- {t}' for t in ap.mitre_attack_ttps] or ['- Aucun mapping', '']
    lines += ['', '### Prérequis', '']
    lines += [f'- {p}' for p in ap.prerequisites] or ['- Aucun', '']
    lines += ['', '### IoC', '']
    lines += [f'- `{ioc}`' for ioc in ap.iocs] or ['- Aucun publié', '']
    lines += ['', '## Mitigations', '']
    lines += [f'- {m}' for m in report.mitigations] or ['- Aucune', '']
    lines += ['', '## Détection', '']
    lines += [f'- {d}' for d in report.detection] or ['- Aucune règle proposée', '']
    lines += ['', '## Sources', '']
    lines += [f'- {s}' for s in report.sources] or ['- Aucune', '']
    if report.reviews:
        lines += ['', '## Avis des reviewers', '']
        for r in report.reviews:
            status = 'APPROUVÉ' if r.approved else 'CHANGEMENTS DEMANDÉS'
            lines.append(f'- **{r.reviewer_model}** — {status} ({r.reviewed_at.isoformat()})')
            for issue in r.issues:
                lines.append(f'  - issue : {issue}')
            for s in r.suggestions:
                lines.append(f'  - suggestion : {s}')
        lines.append('')
    return '\n'.join(lines)

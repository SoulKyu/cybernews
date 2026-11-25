"""Formats de sortie Markdown : rendu du rapport et échappement (md_escape/safe_url).

Les modèles du domaine vivent dans report_schema.py (feuille) ; on les ré-importe ici pour le rendu.
"""

import re

from ..report_schema import (  # noqa: F401  (ré-exportés pour le rendu)
    AttackerPerspective, Change, ChangeKind, FeedItemSummary, FeedReport, ReviewVerdict, SEVERITY_ORDER, Severity,
    Vulnerability,
)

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


_AUTHORED = {'items': True, 'attacker_perspective': True, 'mitigations': True, 'detection': True, 'sources': True,
             'vulnerabilities': {'__all__': {'identifier', 'severity', 'cvss', 'affected', 'exploited_in_wild', 'description',
                                             'summary', 'patch'}}}


def review_view(report: FeedReport) -> str:
    """Ce que l'analyste a écrit, en JSON : ni le gabarit Markdown (tableaux, échappements, sections du système) ni les
    champs que le système remplit après la revue — les relecteurs les prenaient pour des défauts du rapport."""
    return report.model_dump_json(include=_AUTHORED, indent=1)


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
            key=lambda v: (SEVERITY_ORDER.get(v.severity, 0), v.cvss if v.cvss is not None else 0),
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
                f'| {_esc(v.identifier)} | {_esc(v.severity)} | {v.cvss if v.cvss is not None else "n/d"} '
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

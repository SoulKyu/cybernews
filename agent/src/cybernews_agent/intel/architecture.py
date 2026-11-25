"""Sous-projet B : carte d'architecture par couches (pré-filtrage et priorité orientés platform engineer).

Pur : pas d'I/O hors lecture/écriture du YAML de graine. Ne pas
importer store/bot ici.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .watchlist import MIN_LEN, CompiledRule, compile_rules, normalize

EXPOSURES = ('internet', 'internal', 'restricted')
Exposure = Literal['internet', 'internal', 'restricted']
DEFAULT_SLA = {'P1': '24 h', 'P2': '72 h', 'P3': '14 j', 'P4': '30 j'}
MAX_NAME_LEN = 100
MAX_ALIASES = 10
_LAYER_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')


@dataclass(frozen=True)
class Assessment:
    priority: str  # P1..P4
    fix_within: str  # ex. « 24 h »
    reason: str


def has_cycle(deps: dict[str, list[str]]) -> bool:
    """Vrai si le graphe `couche → couches dont elle dépend` contient un cycle."""
    state: dict[str, int] = {}  # 1 = en cours, 2 = fini

    def visit(node: str) -> bool:
        if state.get(node) == 2:
            return False
        if state.get(node) == 1:
            return True
        state[node] = 1
        if any(visit(n) for n in deps.get(node, [])):
            return True
        state[node] = 2
        return False

    return any(visit(n) for n in list(deps))


def dependents_map(deps: dict[str, list[str]]) -> dict[str, int]:
    """Rayon d'impact : pour chaque couche, nombre de AUTRES couches qui en dépendent (directement ou non)."""
    counts = {n: 0 for n in deps}
    for start in deps:
        seen: set[str] = set()
        stack = list(deps.get(start, []))
        while stack:
            n = stack.pop()
            if n in seen or n == start:
                continue
            seen.add(n)
            stack.extend(deps.get(n, []))
        for n in seen:
            counts[n] = counts.get(n, 0) + 1
    return counts


def assess(*, kev: bool, exploited: bool, cvss: float | None, epss: float | None, exposure: Exposure,
           transversal: bool, dependents: int, sla: dict[str, str] | None = None) -> Assessment:
    """Priorité et délai de correction : signal de base, puis remontée par exposition et rayon d'impact."""
    reasons: list[str] = []
    if kev or exploited:
        level = 2
        reasons.append('exploitée')
    elif (cvss is not None and cvss >= 9) or (epss is not None and epss >= 0.5):
        level = 3
        reasons.append('critique')
    else:
        level = 4
        reasons.append('non exploitée')
    if exposure == 'internet':
        level -= 1
        reasons.append('exposée internet')
    if transversal:
        level -= 1
        reasons.append('couche transversale')
    elif dependents >= 3:
        level -= 1
        reasons.append(f'{dependents} couches en dépendent')
    priority = f'P{max(1, level)}'
    return Assessment(priority, {**DEFAULT_SLA, **(sla or {})}[priority], ' · '.join(reasons))


def _component(raw: object, layer: str) -> dict:
    if isinstance(raw, str):
        raw = {'name': raw}
    if not isinstance(raw, dict) or not str(raw.get('name', '')).strip():
        raise ValueError(f'composant invalide dans la couche {layer!r} : nom requis')
    name = str(raw['name']).strip()
    aliases = [str(a).strip() for a in (raw.get('aliases') or []) if str(a).strip()]
    if len(name) > MAX_NAME_LEN or any(len(a) > MAX_NAME_LEN for a in aliases):
        raise ValueError(f'composant {name!r} : {MAX_NAME_LEN} caractères max')
    if len(aliases) > MAX_ALIASES:
        raise ValueError(f'composant {name!r} : {MAX_ALIASES} alias max')
    if len(normalize(name)) < MIN_LEN:
        raise ValueError(f'composant {name!r} : nom trop court après normalisation')
    return {'name': name, 'aliases': aliases}


def validate_seed(data: object) -> dict:
    """Valide et normalise la graine ; lève ValueError avec un message exploitable."""
    if not isinstance(data, dict) or not isinstance(data.get('layers'), list) or not data['layers']:
        raise ValueError("graine invalide : clé 'layers' (liste non vide) requise")
    layers: list[dict] = []
    ids: set[str] = set()
    names: dict[str, str] = {}
    for raw in data['layers']:
        if not isinstance(raw, dict):
            raise ValueError('couche invalide : mapping attendu')
        lid = str(raw.get('id', '')).strip()
        if not _LAYER_ID.fullmatch(lid):
            raise ValueError(f'identifiant de couche invalide : {lid!r}')
        if lid in ids:
            raise ValueError(f'couche en double : {lid!r}')
        ids.add(lid)
        exposure = raw.get('exposure', 'internal')
        if exposure not in EXPOSURES:
            raise ValueError(f'couche {lid!r} : exposition {exposure!r} inconnue ({", ".join(EXPOSURES)})')
        comps = []
        for c in raw.get('components') or []:
            comp = _component(c, lid)
            norm = normalize(comp['name'])
            if norm in names:
                raise ValueError(f'composant en double : {comp["name"]!r} (déjà dans {names[norm]!r})')
            names[norm] = lid
            comps.append(comp)
        layers.append({
            'id': lid, 'label': str(raw.get('label') or lid), 'exposure': exposure,
            'transversal': bool(raw.get('transversal', False)),
            'depends_on': [str(d) for d in raw.get('depends_on') or []], 'components': comps,
        })
    for layer in layers:
        for d in layer['depends_on']:
            if d not in ids:
                raise ValueError(f'couche {layer["id"]!r} : depends_on vers une couche inconnue {d!r}')
            if d == layer['id']:
                raise ValueError(f'couche {layer["id"]!r} : dépendance sur elle-même')
    if has_cycle({layer['id']: layer['depends_on'] for layer in layers}):
        raise ValueError('dépendance circulaire entre couches')
    sla = data.get('sla') or {}
    if not isinstance(sla, dict) or set(sla) - set(DEFAULT_SLA):
        raise ValueError('sla : clés P1..P4 attendues')
    return {'layers': layers, 'sla': {k: str(v) for k, v in sla.items()}}


def load_seed(path: Path) -> dict:
    import yaml

    return validate_seed(yaml.safe_load(path.read_text()) or {})


@dataclass
class Layer:
    id: str
    label: str
    exposure: Exposure
    transversal: bool
    depends_on: list[str]
    dependents: int = 0


@dataclass
class Component:
    name: str
    layer: str
    aliases: list[str] = field(default_factory=list)
    source: str = 'seed'


class Architecture:
    """Carte courante (lue du magasin) : règles de correspondance, couche dominante, évaluation."""

    def __init__(self, layers: list[dict], deps: dict[str, list[str]], components: list[dict],
                 sla: dict[str, str] | None = None, max_components: int = 300) -> None:
        self.sla = {**DEFAULT_SLA, **(sla or {})}
        counts = dependents_map({layer['id']: list(deps.get(layer['id'], [])) for layer in layers})
        self.layers = {
            layer['id']: Layer(layer['id'], layer['label'], layer['exposure'], bool(layer['transversal']),
                               list(deps.get(layer['id'], [])), counts.get(layer['id'], 0))
            for layer in layers
        }
        self.components = [
            Component(c['name'], c['layer'], list(c.get('aliases') or []), c.get('source', 'seed'))
            for c in components if c['layer'] in self.layers
        ][:max_components]
        self._by_norm = {normalize(c.name): c for c in self.components}
        self.rules: list[CompiledRule]
        self.rules, self.warnings = compile_rules(
            [{'pattern': c.name, 'kind': 'term', 'aliases': c.aliases, 'id': None} for c in self.components],
            max_entries=max_components,
        )

    def components_for(self, tags: list[str]) -> list[Component]:
        # par nom normalisé : un tag venu de la whitelist (« nginx ») retrouve le composant « NGINX » de la carte
        return [self._by_norm[n] for t in tags if (n := normalize(t)) in self._by_norm]

    def dominant_layer(self, components: list[Component]) -> Layer | None:
        """Plusieurs couches touchées : la plus exposée, puis transversale, puis au plus grand rayon d'impact."""
        found = [self.layers[c.layer] for c in components if c.layer in self.layers]
        return max(found, key=lambda lay: (lay.exposure == 'internet', lay.transversal, lay.dependents), default=None)

    def assess(self, layer: Layer, *, kev: bool = False, exploited: bool = False,
               cvss: float | None = None, epss: float | None = None) -> Assessment:
        return assess(kev=kev, exploited=exploited, cvss=cvss, epss=epss, exposure=layer.exposure,
                      transversal=layer.transversal, dependents=layer.dependents, sla=self.sla)

    def scenarios(self, layer: Layer) -> dict[str, Assessment]:
        return {
            'exploitée (KEV)': self.assess(layer, kev=True),
            'critique (CVSS ≥ 9)': self.assess(layer, cvss=9.8),
            'autre': self.assess(layer),
        }

    def to_yaml(self) -> str:
        """Export de la carte courante, relisible par `validate_seed` (à versionner dans Git)."""
        import yaml

        out = []
        for layer in self.layers.values():
            comps = []
            for c in self.components:
                if c.layer != layer.id:
                    continue
                comps.append({'name': c.name, 'aliases': c.aliases} if c.aliases else {'name': c.name})
            out.append({'id': layer.id, 'label': layer.label, 'exposure': layer.exposure,
                        'transversal': layer.transversal, 'depends_on': layer.depends_on, 'components': comps})
        data: dict = {'layers': out}
        if self.sla != DEFAULT_SLA:
            data['sla'] = self.sla
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)

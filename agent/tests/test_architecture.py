from pathlib import Path

import pytest

from cybernews_agent.intel.architecture import (
    DEFAULT_SLA,
    Architecture,
    assess,
    dependents_map,
    has_cycle,
    validate_seed,
)

SEED_FILE = Path(__file__).parents[1] / 'architecture.yaml'


def seed(**over) -> dict:
    data = {'layers': [
        {'id': 'edge', 'label': 'Edge', 'exposure': 'internet', 'depends_on': ['os'],
         'components': [{'name': 'HAProxy'}, 'NGINX']},
        {'id': 'os', 'label': 'OS', 'exposure': 'restricted', 'components': [{'name': 'Linux kernel', 'aliases': ['noyau linux']}]},
    ]}
    data.update(over)
    return data


def test_validate_seed_normalizes_components_and_defaults():
    out = validate_seed(seed())
    assert [layer['id'] for layer in out['layers']] == ['edge', 'os']
    assert out['layers'][0]['components'] == [{'name': 'HAProxy', 'aliases': []}, {'name': 'NGINX', 'aliases': []}]
    assert out['layers'][1]['transversal'] is False and out['sla'] == {}


@pytest.mark.parametrize('mutate, message', [
    (lambda d: d['layers'][0].update(exposure='dmz'), 'exposition'),
    (lambda d: d['layers'][0].update(id='Edge!'), 'identifiant'),
    (lambda d: d['layers'][1].update(id='edge'), 'en double'),
    (lambda d: d['layers'][0].update(depends_on=['nope']), 'inconnue'),
    (lambda d: d['layers'][0].update(depends_on=['edge']), 'elle-même'),
    (lambda d: d['layers'][1].update(depends_on=['edge']), 'circulaire'),
    (lambda d: d['layers'][1]['components'].append({'name': 'haproxy'}), 'en double'),
    (lambda d: d['layers'][1]['components'].append({'name': 'Go'}), 'trop court'),
    (lambda d: d['layers'][1]['components'].append({'name': ''}), 'nom requis'),
])
def test_validate_seed_rejects(mutate, message):
    data = seed()
    mutate(data)
    with pytest.raises(ValueError, match=message):
        validate_seed(data)


def test_validate_seed_rejects_empty_and_bad_sla():
    with pytest.raises(ValueError):
        validate_seed({})
    with pytest.raises(ValueError):
        validate_seed(seed(sla={'P9': '1 h'}))


def test_has_cycle_and_dependents_map():
    assert not has_cycle({'a': ['b'], 'b': ['c'], 'c': []})
    assert has_cycle({'a': ['b'], 'b': ['a']})
    deps = {'app': ['platform', 'data'], 'platform': ['os'], 'data': ['os'], 'os': []}
    assert dependents_map(deps) == {'app': 0, 'platform': 1, 'data': 1, 'os': 3}   # os : app, platform, data


@pytest.mark.parametrize('kw, expected', [
    (dict(kev=True, exposure='internet', dependents=0), 'P1'),                          # exploitée + face avant
    (dict(kev=True, exposure='internal', dependents=0), 'P2'),
    (dict(kev=True, exposure='internal', dependents=3), 'P1'),                          # rayon d'impact
    (dict(kev=True, exposure='restricted', transversal=True, dependents=0), 'P1'),      # transversale
    (dict(kev=True, exposure='internet', transversal=True, dependents=9), 'P1'),        # borné à P1
    (dict(exploited=True, exposure='internal', dependents=0), 'P2'),
    (dict(cvss=9.8, exposure='internal', dependents=0), 'P3'),
    (dict(cvss=9.8, exposure='internet', dependents=0), 'P2'),
    (dict(epss=0.6, exposure='internal', dependents=0), 'P3'),
    (dict(cvss=7.5, epss=0.2, exposure='internal', dependents=0), 'P4'),
    (dict(cvss=7.5, exposure='internet', dependents=0), 'P3'),
    (dict(exposure='restricted', dependents=2), 'P4'),
])
def test_assess_table(kw, expected):
    args = dict(kev=False, exploited=False, cvss=None, epss=None, exposure='internal', transversal=False, dependents=0)
    args.update(kw)
    result = assess(**args)
    assert result.priority == expected
    assert result.fix_within == DEFAULT_SLA[expected] and result.reason


def test_assess_custom_sla():
    r = assess(kev=True, exploited=False, cvss=None, epss=None, exposure='internet', transversal=False,
               dependents=0, sla={'P1': '12 h'})
    assert (r.priority, r.fix_within) == ('P1', '12 h')


def build(seed_data=None) -> Architecture:
    data = validate_seed(seed_data or seed())
    layers = [{k: layer[k] for k in ('id', 'label', 'exposure', 'transversal')} for layer in data['layers']]
    deps = {layer['id']: layer['depends_on'] for layer in data['layers']}
    comps = [{'name': c['name'], 'aliases': c['aliases'], 'layer': layer['id']}
             for layer in data['layers'] for c in layer['components']]
    return Architecture(layers, deps, comps)


def test_architecture_matches_components_and_picks_most_exposed_layer():
    arch = build()
    from cybernews_agent.intel.watchlist import match_text

    tags = match_text('Critical flaw in HAProxy 2.8 and the Linux kernel', arch.rules)
    assert sorted(tags) == ['HAProxy', 'Linux kernel']
    comps = arch.components_for(tags)
    assert {c.layer for c in comps} == {'edge', 'os'}
    assert arch.dominant_layer(comps).id == 'edge'                                    # la plus exposée l'emporte
    assert match_text('noyau linux : élévation de privilèges', arch.rules) == ['Linux kernel']   # alias
    assert match_text('Flaw in Apache Kafka', arch.rules) == []                       # hors carte


def test_architecture_scenarios_and_export_roundtrip():
    arch = build()
    layer = arch.layers['edge']
    sc = arch.scenarios(layer)
    assert sc['exploitée (KEV)'].priority == 'P1' and sc['autre'].priority == 'P3'
    validate_seed(__import__('yaml').safe_load(arch.to_yaml()))                       # l'export est une graine valide


def test_reference_seed_is_valid_and_complete():
    import yaml

    data = validate_seed(yaml.safe_load(SEED_FILE.read_text()))
    ids = {layer['id'] for layer in data['layers']}
    assert {'edge', 'app-front', 'platform', 'app-internal', 'data', 'compute', 'os-hardware',
            'identity', 'pki-secrets', 'dns-time', 'supply-chain', 'core-libs'} <= ids
    total = sum(len(layer['components']) for layer in data['layers'])
    assert 120 <= total <= 300
    arch = Architecture(
        [{k: layer[k] for k in ('id', 'label', 'exposure', 'transversal')} for layer in data['layers']],
        {layer['id']: layer['depends_on'] for layer in data['layers']},
        [{'name': c['name'], 'aliases': c['aliases'], 'layer': layer['id']}
         for layer in data['layers'] for c in layer['components']], data['sla'])
    assert len(arch.rules) == total                                                   # aucune entrée ignorée par le moteur
    assert arch.layers['os-hardware'].dependents >= 3 and arch.layers['edge'].dependents == 0
    from cybernews_agent.intel.watchlist import match_text

    assert match_text('Critical Kubernetes kubelet flaw (CVE-2026-1)', arch.rules) == ['Kubernetes']
    assert match_text('FortiGate SSL-VPN actively exploited', arch.rules) == ['FortiOS']
    assert match_text('A new Flux of phishing mails', arch.rules) == []               # mot courant, pas Flux CD


# --- magasin (schéma v7) ---------------------------------------------------------------------------------

from cybernews_agent.store import Store  # noqa: E402


def store_with_seed(tmp_path) -> Store:
    st = Store(tmp_path / 'state.db')
    st.arch_seed(validate_seed(seed()))
    return st


def names(st: Store, layer: str | None = None) -> list[str]:
    return [c['name'] for c in st.arch_components() if layer in (None, c['layer'])]


def test_seed_is_idempotent_and_loads_layers_and_deps(tmp_path):
    st = store_with_seed(tmp_path)
    st.arch_seed(validate_seed(seed()))
    assert [layer['id'] for layer in st.arch_layers()] == ['edge', 'os']
    assert st.arch_deps() == {'edge': ['os'], 'os': []}
    assert names(st) == ['HAProxy', 'NGINX', 'Linux kernel']


def test_removed_seed_component_stays_disabled_after_reseed_and_can_be_revived(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_component_remove('haproxy') == 'disabled'                         # casse ignorée
    st.arch_seed(validate_seed(seed()))                                              # redémarrage
    assert 'HAProxy' not in names(st)
    assert st.arch_component_remove('HAProxy') == 'missing'
    assert st.arch_component_add('HAProxy', 'edge', ['haproxy-ee'], 'discord:1') == 'revived'
    revived = next(c for c in st.arch_components() if c['name'] == 'HAProxy')
    assert revived['aliases'] == ['haproxy-ee'] and revived['layer'] == 'edge'
    st.arch_seed(validate_seed(seed()))
    assert names(st).count('HAProxy') == 1


def test_bot_component_is_really_deleted_and_duplicates_are_normalized(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_component_add('Apache Kafka', 'os', ['kafka'], 'discord:1') == 'ok'
    assert st.arch_component_add('apache  KAFKA!', 'edge', [], 'discord:1') == 'exists'    # même nom normalisé
    assert st.arch_component_add('Redis', 'nope', [], 'discord:1') == 'no_layer'
    assert st.arch_component_remove('Apache Kafka') == 'deleted'
    assert 'Apache Kafka' not in names(st, 'os') and len(st.arch_components(include_disabled=True)) == 3


def test_edit_renames_moves_and_merges_aliases(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_component_edit('NGINX', layer='os', add_aliases=['nginx plus', 'NGINX  plus'], new_name='nginx oss') == 'ok'
    c = next(c for c in st.arch_components() if c['name'] == 'nginx oss')
    assert c['layer'] == 'os' and c['aliases'] == ['nginx plus']                     # alias dédoublonné
    assert st.arch_component_edit('nginx oss', remove_aliases=['Nginx Plus']) == 'ok'
    assert next(c for c in st.arch_components() if c['name'] == 'nginx oss')['aliases'] == []
    assert st.arch_component_edit('nginx oss', new_name='haproxy') == 'exists'
    assert st.arch_component_edit('nginx oss', layer='nope') == 'no_layer'
    assert st.arch_component_edit('inconnu') == 'missing'


def test_dependency_cycle_is_refused_and_state_unchanged(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_dep_set('os', 'edge', True) == 'cycle'
    assert st.arch_dep_set('edge', 'edge', True) == 'cycle'
    assert st.arch_deps() == {'edge': ['os'], 'os': []}
    assert st.arch_dep_set('edge', 'nope', True) == 'missing'
    assert st.arch_dep_set('edge', 'os', False) == 'ok' and st.arch_deps()['edge'] == []
    st.arch_seed(validate_seed(seed()))
    assert st.arch_deps()['edge'] == []                                              # la re-graine ne réajoute pas


def test_layer_edit_create_and_remove_rules(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_layer_set('os', exposure='internal', transversal=True) == 'ok'
    layer = next(layer for layer in st.arch_layers() if layer['id'] == 'os')
    assert layer['exposure'] == 'internal' and layer['transversal'] is True
    assert st.arch_layer_set('nope', exposure='internal') == 'missing'
    assert st.arch_layer_add('mesh', 'Service mesh', 'internal') == 'ok'
    assert st.arch_layer_add('mesh', 'Autre', 'internal') == 'exists'
    assert st.arch_component_add('Istio', 'mesh', [], 'discord:1') == 'ok'
    assert st.arch_layer_remove('mesh') == 'populated'
    assert st.arch_component_remove('Istio') == 'deleted'
    assert st.arch_layer_remove('mesh') == 'ok'
    assert st.arch_layer_remove('edge') == 'protected'                               # reviendrait à la re-graine
    assert st.arch_layer_remove('nope') == 'missing'


def test_architecture_built_from_store_matches_text(tmp_path):
    from cybernews_agent.intel.watchlist import match_text

    st = store_with_seed(tmp_path)
    st.arch_component_add('Apache Kafka', 'os', ['kafka'], 'discord:1')
    arch = Architecture(st.arch_layers(), st.arch_deps(), st.arch_components())
    assert match_text('Kafka broker flaw', arch.rules) == ['Apache Kafka']
    st.arch_component_remove('Apache Kafka')
    arch = Architecture(st.arch_layers(), st.arch_deps(), st.arch_components())
    assert match_text('Kafka broker flaw', arch.rules) == []


# --- pipeline : évaluation de bout en bout ------------------------------------------------------------------

def _vuln(identifier: str, affected: str, **kw) -> dict:
    v = {'identifier': identifier, 'severity': 'critical', 'cvss': 9.8, 'affected': [affected],
         'exploited_in_wild': False, 'description': 'RCE à distance.', 'summary': 'Exécution de code.'}
    v.update(kw)
    return v


def _models_with(vulns: list[dict]) -> dict:
    from pydantic_ai.models.test import TestModel
    from conftest import fake_models, report_args

    models = fake_models()
    args = report_args()
    args['vulnerabilities'] = vulns
    models['analyst'] = TestModel(custom_output_args=args)
    return models


async def _run(tmp_path, *, enabled: bool, vulns: list[dict]):
    import httpx
    import respx
    from conftest import make_settings, write_feeds
    from test_split_delivery import A_URL, rss

    from cybernews_agent.pipeline import run_once

    settings = make_settings(tmp_path, write_feeds(tmp_path, {'a': A_URL})).model_copy(
        update={'architecture_enabled': enabled, 'architecture_config': SEED_FILE})
    with respx.mock:
        respx.get(A_URL).mock(return_value=httpx.Response(200, content=rss(
            ('Kubernetes kubelet flaw CVE-2026-4242', 'https://x.test/k8s', 'RCE'))))
        reports = await run_once(settings, models=_models_with(vulns))
    return reports[0][0]


async def test_pipeline_assesses_vulnerabilities_touching_the_map(tmp_path):
    report = await _run(tmp_path, enabled=True, vulns=[
        _vuln('CVE-2026-4242', 'Kubernetes kubelet 1.29'),
        _vuln('CVE-2026-4243', 'Acme Widget 2.0'),
    ])
    k8s, other = report.vulnerabilities
    assert (k8s.priority, k8s.fix_within) == ('P2', '72 h')             # CVSS 9.8 (P3) + rayon d'impact de la plateforme
    assert k8s.layer.startswith('Plateforme') and k8s.watch_tags == ['Kubernetes']
    assert (other.priority, other.layer, other.fix_within) == ('', '', '')   # hors carte : aucune évaluation


async def test_pipeline_ignores_model_hallucinated_priority(tmp_path):
    report = await _run(tmp_path, enabled=True, vulns=[_vuln('CVE-2026-4243', 'Acme Widget', priority='P1', layer='x')])
    assert report.vulnerabilities[0].priority == '' and report.vulnerabilities[0].layer == ''


async def test_pipeline_without_architecture_leaves_reports_untouched(tmp_path):
    report = await _run(tmp_path, enabled=False, vulns=[_vuln('CVE-2026-4242', 'Kubernetes kubelet 1.29', priority='P1')])
    v = report.vulnerabilities[0]
    assert (v.priority, v.layer, v.fix_within, v.watch_tags) == ('', '', '', [])


def test_load_architecture_unreadable_seed_keeps_current_map(tmp_path):
    from conftest import make_settings, write_feeds

    from cybernews_agent.bootstrap import load_architecture

    st = store_with_seed(tmp_path)
    s = make_settings(tmp_path, write_feeds(tmp_path, {'a': 'https://x.test/a'})).model_copy(
        update={'architecture_enabled': True, 'architecture_config': tmp_path / 'absent.yaml'})
    arch = load_architecture(s, st)
    assert arch is not None and 'edge' in arch.layers                       # la carte du magasin reste utilisable
    assert load_architecture(s.model_copy(update={'architecture_enabled': False}), st) is None


# --- passe de revue : faux positifs, renommage de graine, graine invalide, whitelist, EPSS ---------------------

NOT_TECH = [
    'Hong Kong police arrest hackers', 'special envoy visits', 'Pearl Harbor anniversary', 'safe harbor agreement',
    'at the helm of the company', 'Squid Game season', 'hyper-converged infrastructure',
    'Check Point Research reports a new campaign', 'ILO report on labour', 'Jenkins said in a statement',
    'Prometheus ransomware gang', 'a rancher in Texas', 'guard rails for AI', 'Moby Dick novel',
    'Firecracker festival', 'Longhorn cattle show', 'Calico cat', 'Kafka the author', 'Flux of phishing mails',
    'Texas Longhorns win', 'The unbound hero', 'caddy at the golf course', 'Varnish for wood', 'nats and bees',
    'The vault of the bank',
]
TECH = {
    'Microsoft Hyper-V vulnerability allows escape': 'Microsoft Hyper-V', 'Critical Jenkins plugin flaw': 'Jenkins CI',
    'Kong Gateway RCE': 'Kong Gateway', 'Envoy Proxy request smuggling': 'Envoy Proxy',
    'Helm chart path traversal': 'Helm Chart', 'HPE iLO authentication bypass': 'HPE iLO',
    'Check Point Quantum gateway zero-day': 'Check Point Gateway', 'Docker Desktop privilege escalation': 'Docker Engine',
    'Apache Kafka Connect RCE': 'Apache Kafka', 'FortiGate SSL-VPN exploited': 'FortiOS',
    'SUSE Rancher Manager flaw': 'SUSE Rancher', 'Longhorn Storage manager flaw': 'Longhorn Storage',
}


def _reference_architecture() -> Architecture:
    import yaml

    data = validate_seed(yaml.safe_load(SEED_FILE.read_text()))
    return Architecture(
        [{k: layer[k] for k in ('id', 'label', 'exposure', 'transversal')} for layer in data['layers']],
        {layer['id']: layer['depends_on'] for layer in data['layers']},
        [{'name': c['name'], 'aliases': c['aliases'], 'layer': layer['id']}
         for layer in data['layers'] for c in layer['components']], data['sla'])


def test_reference_seed_does_not_tag_ordinary_text_and_still_finds_real_products():
    from cybernews_agent.intel.watchlist import match_text

    rules = _reference_architecture().rules
    assert [(t, match_text(t, rules)) for t in NOT_TECH if match_text(t, rules)] == []
    assert [(t, e) for t, e in TECH.items() if e not in match_text(t, rules)] == []


def test_renaming_a_seed_component_does_not_resurrect_it_on_reseed(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_component_edit('HAProxy', new_name='HAProxy CE') == 'ok'
    st.arch_seed(validate_seed(seed()))                                              # cycle suivant
    assert 'HAProxy' not in names(st) and 'HAProxy CE' in names(st)
    assert st.arch_component_edit('HAProxy CE', new_name='HAProxy') == 'ok'          # on peut revenir au nom d'origine
    st.arch_seed(validate_seed(seed()))
    assert names(st).count('HAProxy') == 1 and 'HAProxy CE' not in names(st)


def test_case_only_rename_updates_display_name(tmp_path):
    st = store_with_seed(tmp_path)
    assert st.arch_component_edit('haproxy', new_name='HAProxy Community') == 'ok'
    assert st.arch_component_edit('haproxy community', new_name='haproxy COMMUNITY') == 'ok'
    assert 'haproxy COMMUNITY' in names(st)


def test_alias_union_is_capped_so_the_export_stays_valid(tmp_path):
    st = store_with_seed(tmp_path)
    first = [f'{w} alias' for w in ('alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel')]
    assert st.arch_component_edit('HAProxy', add_aliases=first) == 'ok'
    assert st.arch_component_edit('HAProxy', add_aliases=['another one', 'and more', 'overflow']) == 'too_many_aliases'
    assert next(c for c in st.arch_components() if c['name'] == 'HAProxy')['aliases'] == first   # inchangé


def test_load_architecture_survives_invalid_yaml_and_wrongly_typed_fields(tmp_path):
    from conftest import make_settings, write_feeds

    from cybernews_agent.bootstrap import load_architecture

    st = store_with_seed(tmp_path)
    s = make_settings(tmp_path, write_feeds(tmp_path, {'a': 'https://x.test/a'}))
    for text in ('a: [unclosed', 'layers:\n  - id: x\n    depends_on: 5\n', 'layers:\n  - id: x\n    components:\n      - {name: Foo, aliases: 5}\n'):
        bad = tmp_path / 'bad.yaml'
        bad.write_text(text)
        arch = load_architecture(s.model_copy(update={'architecture_enabled': True, 'architecture_config': bad}), st)
        assert arch is not None and 'edge' in arch.layers                             # la carte du magasin reste utilisable


def test_whitelist_entry_does_not_hide_the_map_component_or_its_aliases(tmp_path):
    from cybernews_agent.bootstrap import load_watch_rules
    from cybernews_agent.intel.watchlist import match_text
    from conftest import make_settings, write_feeds

    st = Store(tmp_path / 'state.db')
    st.arch_seed(validate_seed(seed()))
    st.arch_component_edit('NGINX', add_aliases=['nginx plus'])
    st.watchlist_add('nginx', source='bot')                                          # saisi en minuscules par l'utilisateur
    arch = Architecture(st.arch_layers(), st.arch_deps(), st.arch_components())
    s = make_settings(tmp_path, write_feeds(tmp_path, {'a': 'https://x.test/a'}))
    rules = load_watch_rules(s, st, arch)
    tags = match_text('Critical NGINX Plus flaw', rules)
    assert tags == ['nginx']                                                         # un seul tag, celui de la whitelist
    comps = arch.components_for(tags)
    assert [c.name for c in comps] == ['NGINX'] and arch.dominant_layer(comps).id == 'edge'


def test_epss_for_priority_comes_from_the_catalogue_not_the_model():
    from types import SimpleNamespace

    from cybernews_agent.reporting import _trusted_epss

    v = SimpleNamespace(identifier='CVE-2026-1111', epss=0.9)                        # valeur inventée par le modèle
    assert _trusted_epss(v, {}, enrichment_enabled=True) is None
    assert _trusted_epss(v, {'CVE-2026-1111': 0.05}, enrichment_enabled=True) == 0.05
    assert _trusted_epss(v, {}, enrichment_enabled=False) == 0.9                     # sans catalogue, on ne peut rien vérifier

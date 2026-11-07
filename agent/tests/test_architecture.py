from pathlib import Path

import pytest

from cybernews_agent.architecture import (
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
    from cybernews_agent.watchlist import match_text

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
    from cybernews_agent.watchlist import match_text

    assert match_text('Critical Kubernetes kubelet flaw (CVE-2026-1)', arch.rules) == ['Kubernetes']
    assert match_text('FortiGate SSL-VPN actively exploited', arch.rules) == ['FortiOS']
    assert match_text('A new Flux of phishing mails', arch.rules) == []               # mot courant, pas Flux CD

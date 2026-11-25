"""Périmètre : le produit touché, pas les mots du récit."""
import pytest
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import FunctionModel

from cybernews_agent import perimeter
from cybernews_agent.intel.architecture import Architecture
from cybernews_agent.report_schema import Vulnerability

ARCH = Architecture(
    layers=[{'id': 'virt', 'label': 'VM & hyperviseurs', 'exposure': 'internal', 'transversal': False},
            {'id': 'cicd', 'label': 'Chaîne CI/CD & registres', 'exposure': 'internal', 'transversal': True}],
    deps={},
    components=[{'name': 'KVM', 'layer': 'virt', 'aliases': ['qemu', 'libvirt']},
                {'name': 'VMware ESXi', 'layer': 'virt', 'aliases': ['vcenter', 'esxi']},
                {'name': 'GitLab', 'layer': 'cicd', 'aliases': []}])
CISCO = Vulnerability(identifier='CVE-2026-76466', severity='critical', affected=['Cisco Expressway-C configuré en cluster'],
                      description='Après la compromission, les scripts des attaquants ciblaient SMB, SQL Server et GitLab.')
GLINET = Vulnerability(identifier='GLINET-GOODCLOUD-2026-11', severity='critical', affected=['KVM GL.iNet RM10 (firmware antérieur à 1.10.3)'])
VCENTER = Vulnerability(identifier='CVE-2026-123890', severity='critical', affected=['VMware vCenter Server 8.0 (avant 8.0 Update 3m)'])


def judge(matches: list[dict], seen: list[str] | None = None):
    def fn(messages, info):
        if seen is not None:
            seen.append((info.instructions or '') + '\n' + '\n'.join(str(getattr(p, 'content', '')) for m in messages for p in m.parts))
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {'matches': matches})])

    return FunctionModel(fn)


def test_without_a_model_words_match_the_affected_products_never_the_story():
    assert perimeter.by_words(CISCO, ARCH.rules) == []                      # GitLab n'est que dans le récit
    assert perimeter.by_words(VCENTER, ARCH.rules) == ['VMware ESXi']


async def test_the_model_decides_within_the_catalogue_only():
    seen = []
    model = judge([{'vulnerability': 1, 'components': [], 'reason': 'GitLab est une cible, pas le produit vulnérable'},
                   {'vulnerability': 2, 'components': [], 'reason': 'KVM désigne ici un boîtier clavier-écran'},
                   {'vulnerability': 3, 'components': ['vmware esxi', 'Kubernetes', 'VMware ESXi'], 'reason': 'vCenter est un alias'},
                   {'vulnerability': 9, 'components': ['GitLab'], 'reason': 'hors liste'}], seen)
    tags, _tokens = await perimeter.perimeter_tags([CISCO, GLINET, VCENTER], ARCH.rules, ARCH, model)
    assert tags == [[], [], ['VMware ESXi']]          # « KVM » écarté malgré le mot ; nom inconnu du catalogue écarté ; orthographe du catalogue
    assert '## VM & hyperviseurs' in seen[0] and '- KVM (aliases: libvirt, qemu)' in seen[0]      # le sens vient de la couche et des alias
    assert 'Cisco Expressway-C' in seen[0] and 'ciblaient SMB' in seen[0]


async def test_a_failing_model_falls_back_to_words_on_products():
    def boom(messages, info):
        raise RuntimeError('modèle indisponible')

    tags, tokens = await perimeter.perimeter_tags([CISCO, GLINET, VCENTER], ARCH.rules, ARCH, FunctionModel(boom))
    assert tags == [[], ['KVM'], ['VMware ESXi']] and tokens == 0             # dégradé (l'homonyme revient), mais l'alerte part


@pytest.mark.parametrize('model', [None])
async def test_no_model_no_call(model):
    assert (await perimeter.perimeter_tags([VCENTER], ARCH.rules, ARCH, model))[0] == [['VMware ESXi']]
    assert (await perimeter.perimeter_tags([], ARCH.rules, ARCH, judge([])))[0] == []

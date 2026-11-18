from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
CHART = ROOT / 'helm' / 'library-agent'


def test_chart_structure():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    assert values['image']['repository'] and values['image']['tag']
    assert values['persistence']['size'] == '1Gi'
    assert values['ingress']['host'] == 'library-agent.public.soulkyu.net'
    for t in ['deployment.yaml', 'pvc.yaml', 'service.yaml', 'serviceaccount.yaml', 'ingress.yaml', 'secret.yaml']:
        assert (CHART / 'templates' / t).exists(), t
    assert (CHART / 'Chart.yaml').exists()


def test_dockerfile_exists_and_nonroot():
    d = (ROOT / 'Dockerfile').read_text()
    assert 'USER 1000' in d
    assert 'library-agent' in d
    assert 'DATA_DIR=/data' in d
    assert 'serve' in d


def test_helm_template_if_available():
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    out = subprocess.run(['helm', 'template', str(CHART)], capture_output=True, text=True, check=True).stdout
    docs = [d for d in yaml.safe_load_all(out) if d]
    kinds = {d['kind'] for d in docs}
    assert {'Deployment', 'PersistentVolumeClaim', 'Service', 'ServiceAccount', 'Ingress'} <= kinds
    deploy = next(d for d in docs if d['kind'] == 'Deployment')
    env = {e['name']: e for e in deploy['spec']['template']['spec']['containers'][0]['env']}
    assert env['MISTRAL_API_KEY']['valueFrom']['secretKeyRef']['name'] == 'library-agent-secrets'
    # les secrets Messenger/*arr sont requis (fail-fast CreateContainerConfigError), pas optionnels
    assert 'optional' not in env['MESSENGER_APP_SECRET']['valueFrom']['secretKeyRef']
    # le pod ne doit pas tourner en root
    sc = deploy['spec']['template']['spec']['securityContext']
    assert sc['runAsNonRoot'] and sc['runAsUser'] == 1000
    # probes sur le port HTTP
    c = deploy['spec']['template']['spec']['containers'][0]
    assert c['livenessProbe']['httpGet']['path'] == '/healthz'
    assert c['args'] == ['serve']


def test_helm_secret_guard_fails_without_values():
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    r = subprocess.run(['helm', 'template', str(CHART), '--set', 'secret.create=true'],
                       capture_output=True, text=True)
    assert r.returncode != 0  # required sur les valeurs du secret

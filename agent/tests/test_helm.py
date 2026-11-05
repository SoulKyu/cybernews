from pathlib import Path

import yaml

CHART = Path(__file__).parents[1] / 'helm' / 'cybernews-agent'


def test_chart_structure():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    assert values['image']['repository'] and values['image']['tag']
    assert values['pollIntervalS'] == 600
    assert values['persistence']['size'] == '1Gi'
    assert values['reviewerModels'] == 'zai-glm-5-3,deepseek-v4-1-flash-1017'
    assert isinstance(values['feeds'], list) and values['feeds']
    for t in ['deployment.yaml', 'pvc.yaml', 'configmap.yaml', 'secret.yaml', 'serviceaccount.yaml']:
        assert (CHART / 'templates' / t).exists(), t
    assert (CHART / 'Chart.yaml').exists()


def test_dockerfile_exists_and_nonroot():
    d = (Path(__file__).parents[1] / 'Dockerfile').read_text()
    assert 'USER 1000' in d  # non-root
    assert 'cybernews-agent' in d
    assert 'DATA_DIR=/data' in d


def test_helm_template_if_available():
    import shutil
    import subprocess

    if not shutil.which('helm'):
        return  # helm not installed here; CI should run helm template
    out = subprocess.run(
        ['helm', 'template', str(CHART)], capture_output=True, text=True, check=True
    ).stdout
    docs = [d for d in yaml.safe_load_all(out) if d]
    kinds = {d['kind'] for d in docs}
    assert {'Deployment', 'PersistentVolumeClaim', 'ConfigMap', 'ServiceAccount'} <= kinds

    # the rendered ConfigMap feeds.yaml must parse with load_feeds (feeds: top-level key)
    from cybernews_agent.config import load_feeds

    cm = next(d for d in docs if d['kind'] == 'ConfigMap')
    import tempfile

    with tempfile.NamedTemporaryFile('w', suffix='.yaml', delete=False) as f:
        f.write(cm['data']['feeds.yaml'])
        path = Path(f.name)
    feeds = load_feeds(path)
    assert len(feeds) >= 1
    assert all(f.url.startswith('http') for f in feeds)

    # deployment must run the watcher via image ENTRYPOINT + args, with hardening
    dep = next(d for d in docs if d['kind'] == 'Deployment')
    spec = dep['spec']['template']['spec']
    c = spec['containers'][0]
    assert c.get('args') == ['watch'] and 'command' not in c  # ENTRYPOINT is cybernews-agent in the image
    assert spec['securityContext']['fsGroup'] == 1000
    assert spec['securityContext']['runAsNonRoot'] is True
    assert dep['spec']['strategy']['type'] == 'Recreate'  # RWO PVC + 1 replica
    assert spec['automountServiceAccountToken'] is False
    env_names = {e['name'] for e in c['env']}
    assert {'MISTRAL_API_KEY', 'DISCORD_WEBHOOK_URL', 'POLL_INTERVAL_S'} <= env_names

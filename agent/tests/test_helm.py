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

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')  # skip, pas un faux 'passed'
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


# --- PR-B : bot Discord (gateway sortante, aucun Ingress ni port public) ---


def test_values_have_bot_block_disabled_by_default():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    qa = values['bot'].pop('qa')
    assert values['bot'] == {'enabled': False, 'guildId': '', 'adminChannelIds': ''}
    assert qa['enabled'] is False and qa['maxTurnsPerThread'] == qa['maxTokensPerDay'] == 0  # illimité par défaut
    assert values['secret']['keys']['discordBotToken'] == 'DISCORD_BOT_TOKEN'


def test_no_ingress_template():
    assert not (CHART / 'templates' / 'ingress.yaml').exists()
    assert not (CHART / 'templates' / 'httproute.yaml').exists()


def _render(*args: str) -> list[dict]:
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    out = subprocess.run(
        ['helm', 'template', str(CHART), *args], capture_output=True, text=True, check=True
    ).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def test_bot_disabled_by_default_renders_no_bot_env():
    docs = _render()
    dep = next(d for d in docs if d['kind'] == 'Deployment')
    env = {e['name']: e for e in dep['spec']['template']['spec']['containers'][0]['env']}
    assert 'DISCORD_BOT_TOKEN' not in env  # absent = comportement actuel bit-à-bit
    assert 'Ingress' not in {d['kind'] for d in docs}
    assert not any(d['kind'] == 'Service' and 'bot' in str(d.get('metadata', {}).get('name', '')) for d in docs)


def test_bot_enabled_renders_optional_token_env():
    docs = _render('--set', 'bot.enabled=true', '--set', 'bot.guildId=123456789',
                   '--set', 'bot.adminChannelIds=111\\,222')
    dep = next(d for d in docs if d['kind'] == 'Deployment')
    container = dep['spec']['template']['spec']['containers'][0]
    env = {e['name']: e for e in container['env']}
    token = env['DISCORD_BOT_TOKEN']['valueFrom']['secretKeyRef']
    assert token['key'] == 'DISCORD_BOT_TOKEN'
    assert token['optional'] is True  # un Secret sans la clé ne bloque pas le démarrage
    assert env['DISCORD_GUILD_ID']['value'] == '123456789'
    assert env['DISCORD_ADMIN_CHANNEL_IDS']['value'] == '111,222'
    assert 'Ingress' not in {d['kind'] for d in docs}
    assert [p['containerPort'] for p in container['ports']] == [8080]  # aucun port bot


def test_secret_template_carries_bot_token_key():
    docs = _render('--set', 'secret.create=true', '--set', 'secret.mistralApiKey=k',
                   '--set', 'secret.discordBotToken=tok')
    secret = next(d for d in docs if d['kind'] == 'Secret')
    assert secret['stringData']['DISCORD_BOT_TOKEN'] == 'tok'
    assert secret['stringData']['MISTRAL_API_KEY'] == 'k'


def test_bot_enabled_without_guild_id_fails_to_render():
    """M7 : un bot activé sans guilde ne démarre jamais — échouer au déploiement, pas en silence."""
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    r = subprocess.run(
        ['helm', 'template', str(CHART), '--set', 'bot.enabled=true'], capture_output=True, text=True
    )
    assert r.returncode != 0, 'bot.enabled=true sans guildId doit échouer'
    assert 'bot.guildId' in r.stderr


def test_bot_guild_id_must_be_numeric():
    """S5 : `required` ne rejette que le vide. Un id typé float par YAML (snowflake non quoté)
    ou un typo non numérique rend proprement et le bot ne démarre jamais — échouer au déploiement."""
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    for bad in ['not-a-number', '1.2345678901234568e+18']:
        r = subprocess.run(
            ['helm', 'template', str(CHART), '--set', 'bot.enabled=true', '--set-string', f'bot.guildId={bad}'],
            capture_output=True, text=True,
        )
        assert r.returncode != 0, bad
        assert 'bot.guildId' in r.stderr, bad


def test_bot_qa_renders_env_only_when_enabled():
    base = ('--set', 'bot.enabled=true', '--set-string', 'bot.guildId=123456789')
    env = {e['name']: e.get('value') for e in next(
        d for d in _render(*base) if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]['env']}
    assert 'QA_ENABLED' not in env
    docs = _render(*base, '--set', 'bot.qa.enabled=true', '--set', 'bot.qa.maxTokensPerDay=500000')
    env = {e['name']: e.get('value') for e in next(
        d for d in docs if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]['env']}
    assert env['QA_ENABLED'] == 'true' and env['QA_MODEL'] == 'deepseek-v4-1-flash-1017'
    assert env['QA_MAX_TOKENS_PER_DAY'] == '500000' and env['QA_MAX_TURNS_PER_THREAD'] == '0'
    assert (env['QA_CONTEXT_TURNS'], env['QA_MAX_CONCURRENT'], env['QA_TIMEOUT_S']) == ('10', '3', '120')
    assert 'SEARCH_URL' not in env and 'QA_REASONING_EFFORT' not in env
    docs = _render(*base, '--set', 'bot.qa.enabled=true', '--set', 'bot.qa.searchUrl=http://searxng.searxng.svc:8080',
                   '--set', 'bot.qa.reasoningEffort=high', '--set', 'bot.qa.searchReadHosts=cert.ssi.gouv.fr\\,github.com/advisories')
    env = {e['name']: e.get('value') for e in next(
        d for d in docs if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]['env']}
    assert env['SEARCH_URL'] == 'http://searxng.searxng.svc:8080' and env['QA_REASONING_EFFORT'] == 'high'
    assert env['SEARCH_READ_HOSTS'] == 'cert.ssi.gouv.fr,github.com/advisories'


def test_delivery_values_default_to_legacy():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    d = values['delivery']
    assert d['mode'] == 'legacy'
    assert (d['digestHour'], d['digestTz'], d['escalationEpssDelta'], d['digestMaxItems']) == (8, 'Europe/Paris', 0.2, 30)


def test_delivery_env_rendered_if_helm_available():
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    out = subprocess.run(['helm', 'template', str(CHART), '--set', 'delivery.mode=split'],
                         capture_output=True, text=True, check=True).stdout
    dep = next(d for d in yaml.safe_load_all(out) if d and d['kind'] == 'Deployment')
    env = {e['name']: e.get('value') for e in dep['spec']['template']['spec']['containers'][0]['env']}
    assert env['DELIVERY_MODE'] == 'split' and env['DIGEST_HOUR'] == '8' and env['DIGEST_TZ'] == 'Europe/Paris'


def test_network_policy_disabled_by_default():
    assert 'NetworkPolicy' not in {d['kind'] for d in _render()}


def test_network_policy_blocks_internal_egress_and_limits_metrics_ingress():
    docs = _render('--set', 'networkPolicy.enabled=true')
    np = next(d for d in docs if d['kind'] == 'NetworkPolicy')
    assert set(np['spec']['policyTypes']) == {'Ingress', 'Egress'}
    assert np['spec']['podSelector']['matchLabels'] == {'app.kubernetes.io/name': 'cybernews-agent'}
    dns, web = np['spec']['egress'][:2]
    assert {p['port'] for p in dns['ports']} == {53}
    internet = web['to'][0]['ipBlock']
    assert internet['cidr'] == '0.0.0.0/0'
    # SSRF : ni réseau privé, ni CGNAT, ni métadonnées cloud, même si le code applicatif était contourné
    assert {'10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16'} <= set(internet['except'])
    assert {p['port'] for p in web['ports']} == {80, 443}
    (ingress,) = np['spec']['ingress']
    assert ingress['ports'] == [{'port': 8080, 'protocol': 'TCP'}]
    assert ingress['from'][0]['namespaceSelector']['matchLabels'] == {'kubernetes.io/metadata.name': 'monitoring'}


def test_network_policy_extra_egress_for_an_in_cluster_llm_gateway():
    docs = _render('--set', 'networkPolicy.enabled=true',
                   '--set', 'networkPolicy.extraEgress[0].to[0].namespaceSelector.matchLabels.name=ai-gateway',
                   '--set', 'networkPolicy.extraEgress[0].ports[0].port=4000')
    np = next(d for d in docs if d['kind'] == 'NetworkPolicy')
    assert np['spec']['egress'][2] == {'to': [{'namespaceSelector': {'matchLabels': {'name': 'ai-gateway'}}}],
                                       'ports': [{'port': 4000}]}


def test_network_policy_dns_only_to_kube_system_and_extra_ingress_for_probes():
    docs = _render('--set', 'networkPolicy.enabled=true',
                   '--set', 'networkPolicy.extraIngress[0].from[0].ipBlock.cidr=10.0.0.0/24')
    np = next(d for d in docs if d['kind'] == 'NetworkPolicy')
    assert np['spec']['egress'][0]['to'] == [
        {'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': 'kube-system'}}}]
    assert np['spec']['ingress'][-1] == {'from': [{'ipBlock': {'cidr': '10.0.0.0/24'}}]}


def test_network_policy_refuses_an_empty_ssrf_exception_list():
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')
    r = subprocess.run(['helm', 'template', str(CHART), '--set', 'networkPolicy.enabled=true',
                        '--set-json', 'networkPolicy.egressExceptCidrs=[]'], capture_output=True, text=True)
    assert r.returncode != 0 and 'egressExceptCidrs' in r.stderr


def test_architecture_disabled_by_default_and_seed_copy_in_sync():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    assert values['architecture']['enabled'] is False
    root = Path(__file__).parents[1]
    assert (CHART / 'files' / 'architecture.yaml').read_text() == (root / 'architecture.yaml').read_text()
    assert 'architecture.yaml' in (root / 'Dockerfile').read_text()


def test_architecture_rendered_if_helm_available():
    import shutil
    import subprocess

    import pytest

    if not shutil.which('helm'):
        pytest.skip('helm not installed')

    def render(*args):
        out = subprocess.run(['helm', 'template', str(CHART), *args], capture_output=True, text=True, check=True).stdout
        return [d for d in yaml.safe_load_all(out) if d]

    on = render('--set', 'architecture.enabled=true')
    dep = next(d for d in on if d['kind'] == 'Deployment')
    env = {e['name']: e.get('value') for e in dep['spec']['template']['spec']['containers'][0]['env']}
    assert env['ARCHITECTURE_ENABLED'] == 'true' and env['ARCHITECTURE_CONFIG'] == '/config/architecture.yaml'
    cm = next(d for d in on if d['kind'] == 'ConfigMap')
    assert 'layers' in yaml.safe_load(cm['data']['architecture.yaml'])
    off = render()
    off_env = {e['name'] for e in next(d for d in off if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]['env']}
    assert 'ARCHITECTURE_ENABLED' not in off_env
    assert 'architecture.yaml' not in next(d for d in off if d['kind'] == 'ConfigMap')['data']


def test_why_values_default():
    values = yaml.safe_load((CHART / 'values.yaml').read_text())
    assert values['why']['enabled'] is True and values['why']['model']


def test_reasoning_efforts_are_rendered_only_when_set():
    env = lambda *a: {e['name']: e.get('value') for e in next(  # noqa: E731
        d for d in _render(*a) if d['kind'] == 'Deployment')['spec']['template']['spec']['containers'][0]['env']}
    assert 'REASONING_EFFORTS' not in env()
    assert env('--set', 'reasoningEfforts=mistral-large-4=high\\,zai-glm-5-3=max')['REASONING_EFFORTS'] == 'mistral-large-4=high,zai-glm-5-3=max'

"""/analyse : recherche et explication approfondie d'un identifiant (CVE, GHSA, avis, surnom) ou d'un lien.

Aucun réseau : SearXNG par MockTransport, lecture de page et LLM simulés.
"""

import json

import httpx
import pytest
from pydantic_ai.messages import ModelResponse, TextPart
from pydantic_ai.models.function import FunctionModel

from cybernews_agent.delivery import analyse, qa
from cybernews_agent.config import Settings
from cybernews_agent.store import Store

SEARX = 'http://searxng.test:8080'
RESULTS = {'results': [
    {'title': 'Avis CERT-FR', 'url': 'https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-1/', 'content': 'RCE dans le décodeur Base64.'},
    {'title': 'Blog', 'url': 'https://blog.example/java4shell', 'content': 'Analyse.'},
]}


@pytest.fixture
def store(tmp_path):
    st = Store(tmp_path / 'state.db')
    yield st
    st.close()


@pytest.fixture
def settings(tmp_path):
    return Settings(mistral_api_key='k', search_url=SEARX, search_read_hosts=['cert.ssi.gouv.fr'], enrichment_enabled=False,
                    reports_dir=tmp_path / 'reports')


def searx(seen: list) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.params['q'])
        return httpx.Response(200, json=RESULTS)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def model(calls: list, text='**Verdict** : RCE, confirmé d\'après [1]. Détails : https://evil.example/x') -> FunctionModel:
    def fn(messages, info):
        calls.append((messages[-1].instructions, messages[-1].parts[-1].content, info.model_settings))
        return ModelResponse(parts=[TextPart(text)])

    return FunctionModel(fn)


@pytest.mark.parametrize('raw, kind, value', [
    ('CVE-2026-114938', 'id', 'CVE-2026-114938'),
    ('  ghsa-69v7-pwxv-xxr3 ', 'id', 'ghsa-69v7-pwxv-xxr3'),
    ('Java4Shell', 'id', 'Java4Shell'),
    ('CERTFR-2026-ALE-016', 'id', 'CERTFR-2026-ALE-016'),
    ('https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-016/', 'url', 'https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-016/'),
    ('<https://blog.example/a?b=1>', 'url', 'https://blog.example/a?b=1'),          # lien collé entre chevrons
    ('http://blog.example/a', None, None),                                          # https seulement
    ('regarde https://blog.example/a stp', None, None),                             # un lien seul, pas une phrase avec un lien
    ('https://a.example/1 https://b.example/2', None, None),
    ('', None, None),
    ('x' * 200, None, None),
])
def test_subject_is_an_identifier_or_one_https_link(raw, kind, value):
    assert analyse.parse_subject(raw) == ((kind, value) if kind else None)


async def test_an_identifier_is_searched_enriched_and_explained_by_the_configured_model(store, settings):
    store.kev_set({'CVE-2026-114938': {'dateAdded': '2026-11-18', 'knownRansomwareCampaignUse': 'Unknown'}})
    settings.analyse_reasoning_effort = 'high'
    seen, calls, read = [], [], []

    async def read_page(url, _settings, _client):
        read.append(url)
        return 'TEXTE DE L\'AVIS'

    async with searx(seen) as client:
        text, status, context = await analyse.analyse(settings, store, 'CVE-2026-114938', model=model(calls), client=client, read_page=read_page)
    assert status == 'ok' and seen[0] == 'CVE-2026-114938' and 1 < len(seen) <= 3
    assert read == ['https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-1/']                # seul l'éditeur listé est lu
    instructions, prompt, model_settings = calls[0]
    assert 'TEXTE DE L\'AVIS' in instructions and '2026-11-18' in instructions             # page lue + fait KEV du cache
    assert 'CVE-2026-114938' in prompt and model_settings['openai_reasoning_effort'] == 'high'
    assert 'evil.example' not in text and '[1] <https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-1/> · page lue' in text
    # le contexte gardé pour les questions en fil : l'analyse, les faits et ce qui a été lu
    saved = json.loads(context.read_text())
    assert context.parent == settings.reports_dir / 'analyse' and saved['kind'] == 'analyse' and saved['subject'] == 'CVE-2026-114938'
    assert saved['analysis'] == text and saved['facts'][0]['cisa_kev']['listed'] is True
    assert saved['sources'][0]['page'] == 'TEXTE DE L\'AVIS' and saved['sources'][0]['url'].startswith('https://www.cert.ssi.gouv.fr/')


async def test_a_link_is_read_then_its_identifiers_are_searched(store, settings):
    seen, calls = [], []

    async def read_page(url, _settings, _client):
        return 'Billet sur CVE-2026-1111 et GHSA-69v7-pwxv-xxr3, encore CVE-2026-1111.' if 'blog.example' in url else ''

    async with searx(seen) as client:
        text, status, context = await analyse.analyse(settings, store, 'https://blog.example/post', model=model(calls), client=client, read_page=read_page)
    assert status == 'ok' and seen == ['CVE-2026-1111', 'GHSA-69v7-pwxv-xxr3']             # requêtes tirées de la page, par le code
    assert 'Billet sur CVE-2026-1111' in calls[0][0] and 'https://blog.example/post' in text
    assert 'Billet sur CVE-2026-1111' in json.loads(context.read_text())['page']


async def test_an_unreadable_link_or_a_bad_subject_costs_no_model_call(store, settings):
    calls = []

    async def read_page(url, _settings, _client):
        return ''

    for subject in ('https://blog.example/post', 'http://x', ''):
        text, status, context = await analyse.analyse(settings, store, subject, model=model(calls), client=None, read_page=read_page)
        assert status == 'bad_request' and text and context is None
    assert calls == []


async def test_without_search_the_model_answers_from_the_facts_alone(store, settings):
    settings.search_url = ''
    calls = []
    text, status, _context = await analyse.analyse(settings, store, 'CVE-2026-9', model=model(calls, 'Probable (de mémoire).'), client=None)
    assert status == 'ok' and 'Sources web' not in text and 'aucune recherche web' in calls[0][0]


async def test_a_model_failure_is_reported_not_raised(store, settings):
    def boom(messages, info):
        raise RuntimeError('504')

    seen = []
    async with searx(seen) as client:
        text, status, context = await analyse.analyse(settings, store, 'CVE-2026-114938', model=FunctionModel(boom), client=client)
    assert status == 'error' and 'RuntimeError' not in text and context is None


async def test_a_thread_under_an_analysis_is_answered_with_the_analysis_as_context(store, settings):
    """Le fil ouvert sous une /analyse publique : même Q&A que sous une alerte, avec l'analyse et ses sources en contexte."""
    seen, calls = [], []
    async with searx(seen) as client:
        _text, _status, context = await analyse.analyse(settings, store, 'CVE-2026-114938', model=model(calls, 'Verdict : RCE dans le décodeur.'), client=client)
    store.discord_messages_save(['9001'], context, 'analyse')
    settings.qa_enabled, settings.discord_guild_id = True, '42'
    asked = []
    msg = qa.IncomingMessage(message_id='m', guild_id='42', channel_id='9001', is_thread=True, author_id='u', author_is_bot=False,
                             is_webhook=False, content='Et sur ARM ?', mentions_bot=True)
    reply = await qa.handle_thread_message(msg, store, settings, model(asked, 'Pas touché sur ARM.'), bot_user_id='0')
    assert reply == 'Pas touché sur ARM.'
    assert 'Verdict : RCE dans le décodeur.' in asked[0][0] and 'RCE dans le décodeur Base64.' in asked[0][0]   # analyse + extraits lus


# --- un sujet en langage courant : requêtes préparées, identifiant résolu, rapports du bot réutilisés ---

SSHOLE = {'results': [
    {'title': 'SSHole (CVE-2026-123158) : faille OpenSSH exploitée', 'url': 'https://blog.example/sshole-cve-2026-123158', 'content': 'SSHole est le surnom de la CVE-2026-123158.'},
    {'title': 'Autre sujet', 'url': 'https://blog.example/autre', 'content': 'Rien à voir, CVE-2026-5.'},
]}


def planner(seen: list, line='SSHole OpenSSH faille | ssh-hole CVE') -> FunctionModel:
    def fn(messages, info):
        seen.append(messages[-1].parts[-1].content)
        return ModelResponse(parts=[TextPart(line)])

    return FunctionModel(fn)


async def test_a_sentence_is_turned_into_queries_then_resolved_to_its_cve(store, settings, tmp_path):
    from cybernews_agent.export.report import FeedReport  # noqa: F401(le rapport passé est un simple JSON sur disque)

    past = tmp_path / 'past.json'
    past.write_text(json.dumps({'vulnerabilities': [
        {'identifier': 'CVE-2026-123158', 'severity': 'high', 'description': 'crypt() de musl renvoie « * » pour un mot de passe trop long.',
         'patch': 'OpenSSH 10.6p2', 'affected': ['Alpine 3.16 à 3.24']},
        {'identifier': 'CVE-2026-0001', 'description': 'sans rapport'}]}))
    report_id = store.save_report('pwn-watch', '2026-11-20', tmp_path / 'past.md', past, [])
    store.save_report_items(report_id, [{'kind': 'vuln', 'key': 'cve:CVE-2026-123158', 'title': 'SSHole', 'severity': 'high', 'exploited_in_wild': True}])
    store.kev_set({'CVE-2026-123158': {'dateAdded': '2026-11-07'}})
    searched, planned, calls = [], [], []

    def handler(request: httpx.Request) -> httpx.Response:
        searched.append(request.url.params['q'])
        return httpx.Response(200, json=SSHOLE)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        text, status, context = await analyse.analyse(settings, store, 'parle moi de ssh-hole', model=model(calls, 'Verdict : confirmé.'),
                                                      planner=planner(planned), client=client)
    assert status == 'ok' and 'parle moi de ssh-hole' in planned[0]
    assert searched[:2] == ['SSHole OpenSSH faille', 'ssh-hole CVE']                         # la phrase n'est pas envoyée telle quelle
    assert searched[2] == 'CVE-2026-123158'                                                # l'identifiant le plus cité relance la recherche
    facts = json.loads(context.read_text())['facts'][0]
    assert facts['cve'] == 'CVE-2026-123158' and facts['cisa_kev'] == {'listed': True, 'date_added': '2026-11-07'}
    assert facts['our_reports'][0]['patch'] == 'OpenSSH 10.6p2' and 'musl' in calls[0][0]    # ce que le bot a déjà publié est dans le prompt
    assert 'sans rapport' not in calls[0][0]


@pytest.mark.parametrize('line', ['', 'https://evil.example/?q=x', 'x'])
async def test_an_unusable_plan_falls_back_to_the_subject_itself(store, settings, line):
    assert await analyse.plan_queries('ssh-hole', settings, planner([], line)) == ['ssh-hole', 'ssh-hole security advisory', 'ssh-hole analysis']


async def test_an_identifier_needs_no_planning_call(store, settings):
    planned = []
    assert (await analyse.plan_queries('CVE-2026-114938', settings, planner(planned)))[0] == 'CVE-2026-114938' and planned == []


@pytest.mark.parametrize('line', ['Log4Shell CVE-2021-44228 | Apache Log4j security advisory', 'java4shell | GHSA-jfh8-c2jp-5v3q advisory'])
async def test_a_plan_that_brings_an_identifier_the_defender_did_not_type_is_dropped(store, settings, line):
    """Un surnom récent ressemble à une faille connue du modèle : « java4shell » devenait Log4Shell, et la recherche puis
    l'analyse portaient sur la mauvaise faille. L'identifiant vient du sujet ou des résultats, jamais du modèle."""
    assert await analyse.plan_queries('java4shell', settings, planner([], line)) == ['java4shell', 'java4shell security advisory', 'java4shell analysis']


async def test_a_plan_may_repeat_the_identifier_of_the_subject(store, settings):
    queries = await analyse.plan_queries('la CVE-2026-114938 sur nginx', settings, planner([], 'CVE-2026-114938 | nginx CVE-2026-114938 advisory'))
    assert queries == ['CVE-2026-114938', 'nginx CVE-2026-114938 advisory']

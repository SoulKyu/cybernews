import json

import pytest
from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.providers.openai import OpenAIProvider

from cybernews_agent.config import Settings
from cybernews_agent.models import MISTRAL_BASE_URL, mistral_responses


def test_factory_targets_mistral_responses_api():
    s = Settings(mistral_api_key='test-key')
    m = mistral_responses('zai-glm-5-3', s)
    assert isinstance(m, OpenAIResponsesModel)
    assert m.model_name == 'zai-glm-5-3'
    # the underlying client must hit Mistral's /v1 base (Responses API lives at /v1/responses)
    assert str(m.client.base_url) == f'{MISTRAL_BASE_URL}/'
    assert MISTRAL_BASE_URL == 'https://api.mistral.ai/v1'


def test_factory_fails_fast_without_api_key():
    with pytest.raises(ValueError, match='MISTRAL_API_KEY'):
        mistral_responses('mistral-large-latest', Settings(mistral_api_key=''))


def test_responses_api_request_shape():
    """The agent must POST to /v1/responses on api.mistral.ai (Mistral Responses API)."""
    import httpx2

    captured: dict = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured['url'] = str(request.url)
        captured['body'] = json.loads(request.content)
        return httpx2.Response(
            200,
            json={
                'id': 'resp_1',
                'object': 'response',
                'created_at': 0,
                'model': 'mistral-large-latest',
                'status': 'completed',
                'output': [
                    {
                        'type': 'message',
                        'id': 'msg_1',
                        'role': 'assistant',
                        'status': 'completed',
                        'content': [{'type': 'output_text', 'text': 'ok', 'annotations': []}],
                    }
                ],
                'usage': {'input_tokens': 5, 'output_tokens': 2, 'total_tokens': 7},
            },
        )

    provider = OpenAIProvider(
        base_url=MISTRAL_BASE_URL,
        api_key='test-key',
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    model = OpenAIResponsesModel('mistral-large-latest', provider=provider)
    agent = Agent(model)  # text output
    result = agent.run_sync('hello')
    assert result.output == 'ok'
    assert captured['url'] == 'https://api.mistral.ai/v1/responses'
    assert captured['body']['model'] == 'mistral-large-latest'
    assert 'input' in captured['body']


def test_base_url_is_configurable():
    s = Settings(mistral_api_key='gw-key', llm_base_url='http://gateway.example:4000/v1')
    m = mistral_responses('cyber/zai-glm-5-3', s)
    assert str(m.client.base_url) == 'http://gateway.example:4000/v1/'


def test_each_model_gets_its_own_reasoning_effort():
    """Les échelles diffèrent d'un modèle à l'autre (deepseek ne raisonne pas sans réglage, `high` est bas pour glm) :
    l'effort se règle par modèle, là où les modèles sont créés, donc pour tous les usages."""
    s = Settings(mistral_api_key='k', reasoning_efforts='cyber/mistral-large-4=high, cyber/deepseek-v4-1-flash-1017=max')
    assert s.reasoning_efforts == {'cyber/mistral-large-4': 'high', 'cyber/deepseek-v4-1-flash-1017': 'max'}
    assert mistral_responses('cyber/deepseek-v4-1-flash-1017', s).settings == {'openai_reasoning_effort': 'max'}
    assert mistral_responses('cyber/mistral-large-4', s).settings == {'openai_reasoning_effort': 'high'}
    assert not mistral_responses('cyber/zai-glm-5-3', s).settings                         # pas listé : défaut du modèle
    assert Settings(mistral_api_key='k').reasoning_efforts == {}


def test_reviewers_can_have_their_own_effort():
    from cybernews_agent.pipeline import build_models

    s = Settings(mistral_api_key='k', analyst_model='a', reviewer_models='r1,r2', reasoning_efforts='a=high,r1=max,r2=max',
                 review_reasoning_efforts='r1=high')
    models = build_models(s)
    assert [models[n].settings['openai_reasoning_effort'] for n in ('analyst', 'r1', 'r2')] == ['high', 'high', 'max']
    assert mistral_responses('r1', s).settings == {'openai_reasoning_effort': 'max'}     # hors relecture : le réglage du modèle

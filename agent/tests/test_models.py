from pydantic_ai.models.openai import OpenAIResponsesModel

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

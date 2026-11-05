from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.providers.openai import OpenAIProvider

from .config import Settings

MISTRAL_BASE_URL = 'https://api.mistral.ai/v1'


def mistral_responses(model_name: str, settings: Settings) -> OpenAIResponsesModel:
    """Mistral's Responses API (POST /v1/responses, OpenAI-compatible format) through pydantic-ai.

    The bundled MistralModel uses chat completions; this factory targets /v1/responses as required.
    """
    if not settings.mistral_api_key:
        raise ValueError('MISTRAL_API_KEY is required (env or .env) — refusing to call Mistral without it')
    provider = OpenAIProvider(base_url=MISTRAL_BASE_URL, api_key=settings.mistral_api_key)
    return OpenAIResponsesModel(model_name, provider=provider)

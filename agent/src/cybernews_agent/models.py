from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.providers.openai import OpenAIProvider

from .config import MISTRAL_BASE_URL, Settings  # noqa: F401  (MISTRAL_BASE_URL re-exporté)


def mistral_responses(model_name: str, settings: Settings) -> OpenAIResponsesModel:
    """Mistral's Responses API (POST /v1/responses, OpenAI-compatible format) through pydantic-ai.

    The bundled MistralModel uses chat completions; this factory targets /v1/responses as required.
    """
    if not settings.mistral_api_key:
        raise ValueError('MISTRAL_API_KEY is required (env or .env) — refusing to call Mistral without it')
    provider = OpenAIProvider(base_url=settings.llm_base_url, api_key=settings.mistral_api_key)
    effort = settings.reasoning_efforts.get(model_name)  # réglage du modèle : un usage peut encore le surcharger
    return OpenAIResponsesModel(model_name, provider=provider, settings={'openai_reasoning_effort': effort} if effort else None)

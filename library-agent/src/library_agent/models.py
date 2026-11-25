from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.providers.openai import OpenAIProvider

from .config import MISTRAL_BASE_URL, Settings  # noqa: F401  (MISTRAL_BASE_URL re-exporté)


def mistral_responses(model_name: str, settings: Settings) -> OpenAIResponsesModel:
    """Mistral's Responses API (POST /v1/responses, OpenAI-compatible format) through pydantic-ai.

    Dupliqué dans agent/src/cybernews_agent/models.py (déployable séparé, même convention que
    RateLimiter) : les deux copies ont déjà divergé (reasoning effort) — tout changement de
    protocole doit être porté dans les deux fichiers.

    En prod, llm_base_url pointe sur la passerelle IA du cluster (agentgateway) et la clé
    est celle du client ai-gateway ; en local, api.mistral.ai + MISTRAL_API_KEY direct.
    """
    if not settings.mistral_api_key:
        raise ValueError('MISTRAL_API_KEY is required (env or .env) — refusing to call Mistral without it')
    provider = OpenAIProvider(base_url=settings.llm_base_url, api_key=settings.mistral_api_key)
    return OpenAIResponsesModel(model_name, provider=provider)

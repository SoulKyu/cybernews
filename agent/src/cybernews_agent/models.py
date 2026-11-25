from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.providers.openai import OpenAIProvider

from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel

from .config import MISTRAL_BASE_URL, Settings  # noqa: F401  (MISTRAL_BASE_URL re-exporté)


def mistral_responses(model_name: str, settings: Settings) -> OpenAIResponsesModel:
    """Mistral's Responses API (POST /v1/responses, OpenAI-compatible format) through pydantic-ai.

    Dupliqué dans library-agent/src/library_agent/models.py (déployable séparé, même convention
    que RateLimiter) : les deux copies ont déjà divergé (reasoning effort) — tout changement de
    protocole doit être porté dans les deux fichiers.

    The bundled MistralModel uses chat completions; this factory targets /v1/responses as required.
    """
    if not settings.mistral_api_key:
        raise ValueError('MISTRAL_API_KEY est requise (env ou .env) — appel à Mistral refusé sans elle')
    provider = OpenAIProvider(base_url=settings.llm_base_url, api_key=settings.mistral_api_key)
    effort = settings.reasoning_efforts.get(model_name)  # réglage du modèle : un usage peut encore le surcharger
    return OpenAIResponsesModel(model_name, provider=provider, settings={'openai_reasoning_effort': effort} if effort else None)


def build_models(settings: Settings) -> dict[str, Model]:
    """Real models via Mistral Responses API. Analyst first, then reviewers in order."""
    analyst: Model = mistral_responses(settings.analyst_model, settings)
    if settings.fallback_model:
        analyst = FallbackModel(analyst, mistral_responses(settings.fallback_model, settings))
    models: dict[str, Model] = {'analyst': analyst}
    reviewing = settings.model_copy(update={'reasoning_efforts': {**settings.reasoning_efforts, **settings.review_reasoning_efforts}})
    for name in settings.reviewer_models:
        models[name] = mistral_responses(name, reviewing)
    if settings.perimeter_model:
        models['perimeter'] = mistral_responses(settings.perimeter_model, settings)
    return models

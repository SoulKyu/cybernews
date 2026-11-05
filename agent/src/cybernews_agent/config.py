from pathlib import Path
from typing import Annotated

import yaml
from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

MISTRAL_BASE_URL = 'https://api.mistral.ai/v1'
DEFAULT_REVIEWER_MODELS = ['zai-glm-5-3', 'deepseek-v4-1-flash-1017']


class FeedConfig(BaseModel):
    name: str
    url: str
    category: str = 'news'


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore')

    mistral_api_key: str = ''  # clé Mistral, ou clé d'un client de la passerelle IA quand llm_base_url pointe dessus
    llm_base_url: str = MISTRAL_BASE_URL  # LLM_BASE_URL: ex. http://agentgateway.ai-gateway.svc:4000/v1 (Responses API relayée)
    discord_webhook_url: str | None = None
    feeds_config: Path = Path('feeds.yaml')
    data_dir: Path = Path('data')
    reports_dir: Path = Path('reports')
    analyst_model: str = 'mistral-large-latest'
    reviewer_models: Annotated[list[str], NoDecode] = Field(default_factory=lambda: list(DEFAULT_REVIEWER_MODELS))
    fallback_model: str | None = None
    poll_interval_s: int = 600
    max_items_per_feed: int = 20
    fetch_timeout_s: float = 30.0
    fetch_max_bytes: int = 2_000_000
    review_max_iterations: int = Field(default=3, ge=1)  # >=1: never publish unreviewed

    @field_validator('reviewer_models', mode='before')
    @classmethod
    def _split_csv(cls, v: object) -> object:
        if isinstance(v, str):
            return [m.strip() for m in v.split(',') if m.strip()]
        return v

    @property
    def db_path(self) -> Path:
        return self.data_dir / 'state.db'

    @property
    def discord_enabled(self) -> bool:
        return bool(self.discord_webhook_url)


def load_settings() -> Settings:
    return Settings()


def load_feeds(path: Path) -> list[FeedConfig]:
    data = yaml.safe_load(path.read_text()) or {}
    return [FeedConfig(**f) for f in data.get('feeds', [])]

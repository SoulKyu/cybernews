from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

MISTRAL_BASE_URL = 'https://api.mistral.ai/v1'


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore')

    # LLM (Responses API Mistral, en prod via la passerelle IA du cluster)
    mistral_api_key: str = ''  # clé du client ai-gateway (ou clé Mistral directe si llm_base_url pointe sur api.mistral.ai)
    llm_base_url: str = MISTRAL_BASE_URL
    agent_model: str = 'mistral-large-latest'  # ex. cyber/mistral-large-4 via la passerelle

    # Messenger (webhook + Send API)
    messenger_page_access_token: str = ''  # secret — jamais loggué
    messenger_app_secret: str = ''  # secret — vérifie X-Hub-Signature-256
    messenger_verify_token: str = ''  # secret — handshake GET /webhook
    messenger_page_id: str = ''  # permet de distinguer conversation 1:1 (répondre au sender) et groupe (répondre au thread)
    messenger_graph_base_url: str = 'https://graph.facebook.com/v21.0'
    messenger_allowed_sender_ids: Annotated[list[str], NoDecode] = Field(default_factory=list)  # CSV PSID ; vide = tous les membres du groupe
    webhook_path: str = '/webhook'

    # Chat web : identité vérifiée par Jellyfin, session propre à l'agent (aucun secret à configurer)
    jellyfin_url: str = 'http://jellyfin.jellyfin.svc.cluster.local:8096'
    public_origin: str = 'http://localhost:8080'  # origine exacte attendue sur les POST ; https => cookie Secure
    allowed_users: Annotated[list[str], NoDecode] = Field(default_factory=list)  # CSV d'identifiants Jellyfin ; vide = tout compte actif
    session_ttl_days: int = 30
    login_max_failures: int = 5  # par identifiant ; le seuil par IP est 4 fois plus large
    login_window_s: float = 900.0
    http_port: int = 8080

    # *arr / Jellyseerr (URLs internes cluster en défaut)
    sonarr_url: str = 'http://sonarr.sonarr.svc.cluster.local:8989'
    sonarr_api_key: str = ''
    radarr_url: str = 'http://radarr.radarr.svc.cluster.local:7878'
    radarr_api_key: str = ''
    prowlarr_url: str = 'http://prowlarr.prowlarr.svc.cluster.local:9696'
    prowlarr_api_key: str = ''
    jellyseerr_url: str = 'http://jellyseerr.jellyseerr.svc.cluster.local:5055'
    jellyseerr_api_key: str = ''

    # Runtime
    data_dir: Path = Path('data')
    fetch_timeout_s: float = 15.0
    agent_timeout_s: float = 120.0
    max_concurrent: int = 2  # appels LLM simultanés (1 replica)
    context_turns: int = 10  # échanges renvoyés au modèle (taille du contexte, pas un quota)
    max_tokens_per_day: int = 0  # budget tokens/jour tous threads (0 = illimité) ; métrique libraryagent_llm_tokens_total
    history_retention_days: int = 30  # 0 = conservé indéfiniment
    audit_retention_days: int = 90  # 0 = conservé indéfiniment (durée de vie distincte de l'historique)
    user_cooldown_s: float = 3.0  # rate-limit par sender
    global_per_minute: int = 20  # plafond global (mémoire, 1 replica)
    max_reply_chars: int = 1900  # Messenger tronque à 2000 (unités UTF-16) ; marge pour le découpage

    @field_validator('messenger_allowed_sender_ids', mode='before')
    @classmethod
    def _split_ids(cls, v: object) -> object:
        if isinstance(v, str):
            return [i.strip() for i in v.split(',') if i.strip()]
        return v

    @field_validator('allowed_users', mode='before')
    @classmethod
    def _split_users(cls, v: object) -> object:
        """CSV -> liste en minuscules (Jellyfin compare les identifiants sans tenir compte de la casse)."""
        if isinstance(v, str):
            v = v.split(',')
        if isinstance(v, list):
            return [str(i).strip().lower() for i in v if str(i).strip()]
        return v

    @field_validator('public_origin')
    @classmethod
    def _no_trailing_slash(cls, v: str) -> str:
        return v.rstrip('/')

    @property
    def db_path(self) -> Path:
        return self.data_dir / 'state.db'

    @property
    def messenger_enabled(self) -> bool:
        """Les trois secrets Messenger sont requis : sans l'un d'eux, pas de webhook."""
        return bool(self.messenger_page_access_token and self.messenger_app_secret and self.messenger_verify_token)

    @property
    def arr_ready(self) -> bool:
        return all([self.sonarr_api_key, self.radarr_api_key, self.prowlarr_api_key, self.jellyseerr_api_key])


def load_settings() -> Settings:
    return Settings()

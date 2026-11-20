import re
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

    # Chat web servi à la même adresse que Jellyfin web : identité reprise de la session Jellyfin du navigateur,
    # session propre à l'agent (aucun secret à configurer)
    jellyfin_url: str = 'http://jellyfin.jellyfin.svc.cluster.local:8096'
    public_origin: str = 'http://localhost:8080'  # origine exacte attendue sur les POST ; https => cookie Secure
    allowed_users: Annotated[list[str], NoDecode] = Field(default_factory=list)  # CSV d'identifiants Jellyfin ; vide = tout compte actif
    session_ttl_days: int = 30
    base_path: str = ''  # préfixe public, ex. /assistant (sondes et /metrics restent à la racine)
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
    # Facultatifs : sans clé, les outils correspondants répondent « non configuré »
    bazarr_url: str = 'http://bazarr.bazarr.svc.cluster.local:6767'
    bazarr_api_key: str = ''
    qbittorrent_url: str = ''  # adresse complète de l'interface, ex. https://hote/qbittorrent (qBittorrent >= 5.2)
    qbittorrent_api_key: str = ''  # clé d'API de l'interface web (Préférences > WebUI), envoyée en Bearer

    # Runtime
    data_dir: Path = Path('data')
    fetch_timeout_s: float = 15.0
    agent_timeout_s: float = 180.0  # une recherche manuelle de versions prend à elle seule jusqu'à 75 s
    max_concurrent: int = 2  # appels LLM simultanés (1 replica)
    context_turns: int = 10  # échanges renvoyés au modèle (taille du contexte, pas un quota)
    max_tokens_per_day: int = 0  # budget tokens/jour tous threads (0 = illimité) ; métrique libraryagent_llm_tokens_total
    history_retention_days: int = 30  # 0 = conservé indéfiniment
    audit_retention_days: int = 90  # 0 = conservé indéfiniment (durée de vie distincte de l'historique)
    user_cooldown_s: float = 3.0  # rate-limit par utilisateur
    global_per_minute: int = 20  # plafond global (mémoire, 1 replica)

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

    @field_validator('base_path')
    @classmethod
    def _plain_base_path(cls, v: str) -> str:
        v = v.rstrip('/')
        # la valeur finit dans Set-Cookie (Path=) et Location : segments simples uniquement
        if v and not re.fullmatch(r'(/[A-Za-z0-9_-]+)+', v):
            raise ValueError('base_path doit ressembler à /assistant')
        return v

    @property
    def db_path(self) -> Path:
        return self.data_dir / 'state.db'

    @property
    def arr_ready(self) -> bool:
        return all([self.sonarr_api_key, self.radarr_api_key, self.prowlarr_api_key, self.jellyseerr_api_key])


def load_settings() -> Settings:
    return Settings()

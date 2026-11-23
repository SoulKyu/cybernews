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
    weight: float = 1.0  # poids du flux dans le scoring de triage (FR-B)
    poll_interval_s: int | None = None  # cadence spécifique, sinon Settings.poll_interval_s
    managed: bool = False  # ajouté depuis Discord (/feed add) : URL non fiable, relevée sur une adresse publique seulement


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
    # effort de raisonnement par modèle, « modèle=effort,modèle=effort », appliqué à tous ses usages. Les échelles
    # diffèrent : deepseek-v4-1-flash ne raisonne pas sans réglage (none, low, high, xhigh, max), zai-glm-5-3 accepte
    # low, high, max, mistral-large-4 low, medium, high. Modèle absent = défaut du fournisseur.
    reasoning_efforts: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)
    # même format, pour les relecteurs seulement : relire coûte plusieurs passes par rapport, et sur un même brouillon
    # deepseek-v4-1-flash trouve les mêmes points bloquants à `high` (4-8k tokens, 15-30 s) qu'à `max` (40-50k, 130-150 s)
    review_reasoning_efforts: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)
    poll_interval_s: int = 600
    max_items_per_feed: int = 20
    # lecture des articles : un client qui se nomme (le défaut de la bibliothèque est refusé en 403 par certains sites)
    http_user_agent: str = 'cybernews-agent/1.0 (+https://github.com/SoulKyu/cybernews)'
    feeds_max: int = 20  # flux au total (configuration + ajoutés par /feed add) : chaque flux ajoute des appels LLM
    fetch_timeout_s: float = 30.0
    fetch_max_bytes: int = 2_000_000
    review_max_iterations: int = Field(default=3, ge=1)  # >=1: never publish unreviewed
    review_timeout_s: float = 300.0  # par relecteur et par passe ; au-delà son avis est ignoré (les autres suffisent)
    # FR-A: enrichissement déterministe CVE (KEV CISA + EPSS)
    enrichment_enabled: bool = True
    kev_url: str = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    epss_api_url: str = 'https://api.first.org/data/v1/epss'
    enrichment_refresh_s: int = 86400
    # FR-B: triage pré-LLM
    digest_score_threshold: float = 30.0  # items sous ce score → section digest, pas d'analyse LLM individuelle
    candidate_pool_size: int = 50  # nb max d'items candidats par flux avant triage (>= max_items_per_feed)
    # FR-D: observabilité + santé des feeds
    metrics_enabled: bool = True
    metrics_port: int = 8080
    feed_failure_alert_after: int = 2  # une panne de flux est annoncée une fois, au N-ième échec consécutif
    discord_fail_mark_seen_after: int = 3  # après N cycles en échec de livraison Discord, on marque vu (dead-letter)
    # FR-E: mémoire / delta entre rapports
    memory_days: int = 7
    # FR-J: export STIX 2.1
    stix_export: bool = True
    # Format Discord : 'components' (fiches par CVE + digest tableau de bord), 'text' (DS-C) ou 'embed' (legacy)
    discord_format: str = 'components'
    # PR-A: whitelist technos (périmètre surveillé)
    whitelist_enabled: bool = True
    whitelist_mode: str = 'boost'  # 'boost' (+score) | 'strict' (non-matchés → digest, KEV toujours livré)
    whitelist_score_bonus: float = 80.0  # ajouté APRÈS la multiplication par le poids du flux
    whitelist_max_entries: int = 200
    whitelist_strict_exempt_kev: bool = True  # plancher non négociable : KEV/exploitée toujours livrée
    whitelist_seed: Annotated[list[str], NoDecode] = Field(default_factory=list)  # WHITELIST_SEED CSV ou liste yaml

    # Livraison scindée : 'legacy' (rapport par flux et par cycle) | 'split' (alerte critique + digest quotidien)
    delivery_mode: str = 'legacy'
    digest_hour: int = 8  # heure locale (digest_tz) à partir de laquelle le digest du jour part
    digest_tz: str = 'Europe/Paris'
    alert_criterion: str = 'exploited'  # seul critère implémenté : KEV ou exploitation dans la nature
    escalation_epss_delta: float = 0.2  # palier d'EPSS au-delà duquel une mise à jour est « matérielle »
    digest_max_items: int = 30  # éléments analysés en détail dans le digest ; le reste = lignes
    # digest de plusieurs messages : la suite part dans un fil ouvert sous le premier (token du bot + « Créer des fils publics »)
    digest_thread: bool = True

    # Carte d'architecture par couches : pré-filtrage et priorité orientés platform engineer (désactivée par défaut)
    # périmètre décidé sur le produit touché par ce modèle (perimeter.py) ; vide = correspondance par mots sur les produits
    perimeter_model: str = ''
    perimeter_timeout_s: float = 120.0
    architecture_enabled: bool = False
    architecture_config: Path | None = None  # graine YAML ; la carte vivante (SQLite) est modifiée par le bot (/arch)
    architecture_max_components: int = 300

    # /why : explications des décisions de tri, rédigées par un LLM à partir du journal (item_decisions)
    why_enabled: bool = True
    why_model: str = 'deepseek-v4-1-flash-1017'  # via la passerelle : préfixe cyber/ (ex. cyber/deepseek-v4-1-flash-1017)
    why_timeout_s: float = 60.0
    why_cooldown_s: float = 20.0  # par utilisateur : chaque question coûte un appel LLM

    # /analyse : recherche et explication approfondie d'un identifiant ou d'un lien, par le modèle le plus capable
    analyse_enabled: bool = True
    analyse_model: str = 'mistral-large-4'  # via la passerelle : préfixe cyber/
    analyse_reasoning_effort: str = ''  # pour cet usage seulement ; vide = celui du modèle (REASONING_EFFORTS)
    analyse_timeout_s: float = 600.0  # l'interaction Discord expire à 15 min
    analyse_cooldown_s: float = 300.0  # par utilisateur : une analyse coûte des dizaines de milliers de tokens
    analyse_read_pages: int = 5
    analyse_page_chars: int = 8000

    # Bot Discord (slash commands, gateway intents=0) : token + guilde obligatoires pour l'activer
    discord_bot_token: str = ''  # secret — jamais loggué ni renvoyé dans une réponse
    discord_guild_id: str = ''  # guilde unique : les commandes sont enregistrées guild-scoped
    discord_admin_channel_ids: Annotated[list[str], NoDecode] = Field(default_factory=list)  # CSV ; vide = écritures off
    discord_admin_channel_open: bool = False  # vrai : écrire dans un salon admin suffit, sans « Gérer le serveur »
    bot_command_cooldown_s: float = 3.0  # cooldown par utilisateur
    bot_max_commands_per_min: int = 20  # plafond global (mémoire, 1 replica)
    # Q&A en thread : exige l'intent privilégié Message Content (portail Discord) ; 0 = illimité pour les quotas
    qa_enabled: bool = False
    qa_model: str = 'deepseek-v4-1-flash-1017'
    qa_max_turns_per_thread: int = 0
    qa_thread_cooldown_s: float = 0.0
    qa_max_tokens_per_day: int = 0  # tous threads confondus ; voir cybernews_qa_tokens_total
    qa_context_turns: int = 10  # échanges renvoyés au modèle (taille du contexte), pas un quota
    qa_history_retention_days: int = 30  # 0 = historique conservé indéfiniment (ancres comprises)
    qa_max_concurrent: int = 3  # appels LLM simultanés tous threads confondus (débit, pas volume)
    qa_timeout_s: float = 120.0
    # effort de raisonnement du modèle du Q&A ; valeurs propres au modèle (deepseek-v4-1-flash : none, low, high, xhigh, max).
    # Sans raisonnement, ce modèle affirme des faits faux sur les produits (« Talos a un serveur SSH ») ; vide = défaut du modèle
    qa_reasoning_effort: str = ''  # pour cet usage seulement ; vide = celui du modèle (REASONING_EFFORTS)
    # Recherche web du Q&A, proposée par le modèle et lancée par l'auteur de la question : URL d'un SearXNG interne
    search_url: str = ''  # SEARCH_URL, ex. http://searxng.searxng.svc:8080 ; vide = jamais proposée
    search_max_results: int = 5  # par requête ; une proposition porte jusqu'à trois requêtes
    search_timeout_s: float = 20.0
    # Éditeurs dont la page est lue après la recherche (CSV : domaine, sous-domaines compris, préfixe de chemin facultatif,
    # ex. cert.ssi.gouv.fr,github.com/advisories). Vide = extraits du moteur seulement, aucune page lue
    search_read_hosts: Annotated[list[str], NoDecode] = Field(default_factory=list)
    search_read_pages: int = 3  # pages lues au plus par recherche
    search_page_chars: int = 6000  # texte gardé par page

    @field_validator('whitelist_mode')
    @classmethod
    def _check_whitelist_mode(cls, v: str) -> str:
        if v not in ('boost', 'strict'):
            raise ValueError("whitelist_mode doit être 'boost' ou 'strict'")
        return v

    @field_validator('delivery_mode')
    @classmethod
    def _check_delivery_mode(cls, v: str) -> str:
        if v not in ('legacy', 'split'):
            raise ValueError("delivery_mode doit être 'legacy' ou 'split'")
        return v

    @field_validator('digest_hour')
    @classmethod
    def _check_digest_hour(cls, v: int) -> int:
        if not 0 <= v <= 23:
            raise ValueError('digest_hour doit être entre 0 et 23')
        return v

    @field_validator('digest_tz')
    @classmethod
    def _check_digest_tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as e:
            raise ValueError(f'digest_tz inconnu : {v!r}') from e
        return v

    @field_validator('alert_criterion')
    @classmethod
    def _check_alert_criterion(cls, v: str) -> str:
        if v != 'exploited':
            raise ValueError("alert_criterion doit être 'exploited'")
        return v

    @field_validator('discord_format')
    @classmethod
    def _check_format(cls, v: str) -> str:
        if v not in ('components', 'text', 'embed'):
            raise ValueError("discord_format doit être 'components', 'text' ou 'embed'")
        return v

    @field_validator('reviewer_models', mode='before')
    @classmethod
    def _split_csv(cls, v: object) -> object:
        if isinstance(v, str):
            return [m.strip() for m in v.split(',') if m.strip()]
        return v

    @field_validator('whitelist_seed', mode='before')
    @classmethod
    def _split_seed(cls, v: object) -> object:
        if isinstance(v, str):
            return [m.strip() for m in v.split(',') if m.strip()]
        return v

    @field_validator('discord_admin_channel_ids', 'search_read_hosts', mode='before')
    @classmethod
    def _split_ids(cls, v: object) -> object:
        if isinstance(v, str):
            return [i.strip() for i in v.split(',') if i.strip()]
        return v

    @field_validator('reasoning_efforts', 'review_reasoning_efforts', mode='before')
    @classmethod
    def _split_efforts(cls, v: object) -> object:
        if isinstance(v, str):
            return {m.strip(): e.strip() for m, _, e in (pair.partition('=') for pair in v.split(',')) if m.strip() and e.strip()}
        return v

    @property
    def db_path(self) -> Path:
        return self.data_dir / 'state.db'

    @property
    def discord_enabled(self) -> bool:
        return bool(self.discord_webhook_url)

    @property
    def bot_enabled(self) -> bool:
        """Token + guilde numérique : sans l'un des deux, le bot ne démarre pas (comportement actuel intact)."""
        return bool(self.discord_bot_token and self.discord_guild_id.isdigit())


def load_settings() -> Settings:
    return Settings()


def load_feeds(path: Path) -> list[FeedConfig]:
    data = yaml.safe_load(path.read_text()) or {}
    return [FeedConfig(**f) for f in data.get('feeds', [])]

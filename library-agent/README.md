# library-agent

Agent **Messenger** pour le debug et l'acquisition de la médiathèque (séries, films, bientôt ebooks), avec **pydantic-ai** et la **Responses API de Mistral** (`POST /v1/responses`, via la passerelle IA du cluster en prod — même config LLM que cybernews) :

- écoute un **groupe Messenger** via webhook signé (`GET /webhook` handshake + `POST` vérifié `X-Hub-Signature-256`) et répond dans le fil ;
- dialogue en langage naturel avec les membres du groupe : *pourquoi cette série n'est pas téléchargée*, *demande ce film*, *ce média n'est pas dans la bonne langue*, etc. ;
- a un accès API **lecture + commandes** à **Sonarr, Radarr, Prowlarr, Jellyseerr** (clés en env, injectées par le Vault agent injector depuis `secret/library-agent/*`) ;
- expose `/metrics` (Prometheus), `/healthz`, `/livez` sur le même port que le webhook ;
- état (idempotence webhook, historique de conversation, audit, budget tokens/jour persisté) en **SQLite** sur PVC, 1 replica.

## Ce que l'agent sait faire (tools)

| Tool | Rôle |
|---|---|
| `status_systemes` | versions/santé de Sonarr, Radarr, Prowlarr, Jellyseerr |
| `statut_serie` | épisodes manquants, profil qualité/langue, file d'attente, historique d'une série |
| `statut_film` | idem pour un film Radarr |
| `file_attente` | queues Sonarr + Radarr (items bloqués, messages d'erreur) |
| `historique_recent` | derniers grabs/imports/échecs |
| `sante_indexeurs` | indexeurs Prowlarr + échecs récents |
| `recherche_jellyseerr` | recherche TMDB sans rien demander |
| `demande_media` | pose une demande Jellyseerr (idempotent : détecte les doublons) |
| `relancer_recherche` | commande `SeriesSearch`/`MoviesSearch` (relance manuelle) |

Règles de sécurité : le texte des utilisateurs est traité comme de la **donnée non fiable** (anti prompt-injection dans le system prompt) ; les tools ne lèvent jamais (erreur rendue en texte) ; les actions mutantes (`demande_media`, `relancer_recherche`) sont **audit-loguées** dans SQLite ; aucune suppression/renommage possible (aucun tool pour ça) ; allowlist optionnelle de PSID (`MESSENGER_ALLOWED_SENDER_IDS`) ; rate-limit par sender + plafond global ; budget de tokens/jour optionnel (`MAX_TOKENS_PER_DAY`, métrique `libraryagent_llm_tokens_total`).

## Layout

```
library-agent/
├── pyproject.toml            # deps PyPI uniquement (pydantic-ai-slim[openai], httpx, typer, prometheus-client…)
├── requirements.txt          # lock hashé (--require-hashes dans le Dockerfile) ; régénérer = commande en en-tête
├── Dockerfile                # multi-stage, bases épinglées par digest, UID 1000, sans pip au runtime
├── src/library_agent/
│   ├── config.py             # settings (env) pydantic-settings
│   ├── models.py             # mistral_responses() -> OpenAIResponsesModel (identique à cybernews)
│   ├── arr.py                # client httpx Sonarr/Radarr/Prowlarr/Jellyseerr (X-Api-Key)
│   ├── agent.py              # fonctions métier pures + Agent pydantic-ai (tools)
│   ├── messenger.py          # verify handshake/signature, parsing événements, Send API, rate-limit
│   ├── server.py             # HTTP stdlib : webhook + /metrics + /healthz + boucle asyncio LLM
│   ├── store.py              # SQLite : seen_mids, conversations (JSON), audit
│   ├── metrics.py            # compteurs Prometheus + heartbeat
│   └── cli.py                # library-agent serve | canary
├── helm/library-agent/       # chart K8s (Deployment, Service, Ingress, PVC, SA, Secret guard)
└── tests/                    # pytest + respx (aucun appel réseau réel) + tests Helm
```

## Usage local

```bash
cd library-agent
uv sync --group dev
cp .env.example .env   # MISTRAL_API_KEY + secrets Messenger + clés *arr (ou LLM_BASE_URL vers la passerelle)
uv run pytest -q
library-agent serve     # webhook local sur :8080
library-agent canary --to <PSID> --text "test"
```

## Mise en place Messenger

Guide détaillé (HTML, avec captures d'étapes et dépannage) : **`docs/messenger-setup.html`**.

Résumé :
1. App Facebook (developers.facebook.com) → **Messenger** activé sur une **Page** ; copier *Page Access Token*, *App Secret* ; définir un *Verify Token* arbitraire.
2. Webhook : URL `https://library-agent.public.soulkyu.net/webhook`, verify token identique, abonnement `messages`.
3. Ajouter le bot à la **conversation de groupe** : il recevra les messages du groupe (`recipient.id` = id du fil) et y répondra.
4. Secrets dans Vault (`secret/library-agent/messenger`: `page_access_token`, `app_secret`, `verify_token`, `page_id`) — voir `kubernetes-applications/library-agent/vault-setup.sh`.

## Kubernetes

```bash
docker build -t <REGISTRY>/library-agent:0.1.0 library-agent/
docker push <REGISTRY>/library-agent:0.1.0
# manifests GitOps (namespace, SA, PVC, Deployment avec annotations Vault, Service, Ingress) :
kubectl apply -f ../kubernetes-applications/library-agent/
```

Le chart Helm (`helm/library-agent`) déploie via un **Secret K8s** (`library-agent-secrets`, clés requises — fail-fast) pour les environnements sans Vault.
Le déploiement réel du cluster passe par les **manifests GitOps** (`kubernetes-applications/library-agent/`) avec le **Vault agent injector** (`vault.security.banzaicloud.io/vault-role: library-agent`, valeurs `vault:secret/data/library-agent/<app>#<key>`) — aucun Secret K8s en clair. Le webhook est exposé uniquement via l'Ingress `library-agent.public.soulkyu.net` (chemin `/webhook`, TLS cert-manager `scaleway`, body ≤ 1 Mo) ; `/metrics` est scrapable depuis les namespaces `openobserve`/`monitoring` (NetworkPolicy). État (`state.db`) sur le PVC `/data`. LLM via la passerelle `agentgateway.ai-gateway.svc.cluster.local:4000/v1` (client `library-agent`, modèles `cyber/*`).

## Sécurité

- Webhook : `X-Hub-Signature-256` vérifié en `hmac.compare_digest` sur le body brut (403 sinon, IP loguée), body capé à 1 Mo, ACK 200 immédiat puis traitement async (503 si la boucle n'est pas prête — Messenger retente) ; dédup par `mid` (idempotence) ; allowlist PSID optionnelle ; rate-limit 3 s/sender + 20/min global ; le serveur HTTP ne démarre qu'après la boucle asyncio.
- Réponses Messenger découpées sous 2000 **unités UTF-16** (`max_reply_chars`) ; les erreurs d'envoi lèvent `SendError` **sans l'URL** (qui porte le page access token) — jamais de fuite de secret dans les logs ; aucune fuite des secrets (jamais loggués ; `httpx` en WARNING).
- Le pod tourne en UID 1000, `readOnlyRootFilesystem`, toutes capabilities droppées, `automountServiceAccountToken: false`.
- CI (`library-agent-image.yml`) : pytest + helm lint/template + garde-fou secret, build image, **Trivy bloquant** CRITICAL/HIGH corrigeables, smoke test, push ghcr avec provenance SLSA + SBOM. `security.yml` (gitleaks/zizmor) couvre tout le dépôt.

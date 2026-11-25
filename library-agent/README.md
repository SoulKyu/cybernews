# library-agent

Assistant **web** pour le debug et l'acquisition de la médiathèque (séries, films, bientôt ebooks), avec **pydantic-ai** et la **Responses API de Mistral** (`POST /v1/responses`, via la passerelle IA du cluster en prod — même config LLM que cybernews) :

- sert une **page de chat** à la même adresse que Jellyfin web ; elle reprend la **session Jellyfin** du navigateur, sans mot de passe à saisir ;
- dialogue en langage naturel avec les utilisateurs du serveur : *pourquoi cette série n'est pas téléchargée*, *demande ce film*, *ce média n'est pas dans la bonne langue*, etc. ;
- a un accès API **lecture + commandes** à **Sonarr, Radarr, Prowlarr, Jellyseerr** (clés en env, injectées par le Vault agent injector depuis `secret/library-agent/*`) ;
- expose `/metrics` (Prometheus), `/healthz`, `/livez` sur le même port que la page (non routés par l'Ingress) ;
- état (sessions, historique de conversation, audit, budget tokens/jour persisté) en **SQLite** sur PVC, 1 replica.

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
| `infos_fichiers` | langue(s), pistes audio, sous-titres, qualité, format et taille des fichiers présents |
| `profils_qualite` | profils de qualité existants et profil actuel d'un titre |
| `recherche_manuelle` | recherche interactive : versions disponibles pour un film, une saison ou un épisode |
| `telecharger_resultat` | télécharge une version choisie dans la dernière recherche manuelle |
| `proposer_remplacement` | prépare le remplacement d'un film, d'un épisode ou d'une saison (suppression + autre version) |
| `proposer_changement_profil` | prépare le changement de profil de qualité d'un film ou d'une série |
| `confirmer_action` | exécute l'action préparée, uniquement au message suivant de l'utilisateur |
| `telechargements` | état réel des téléchargements sur qBittorrent : avancement, vitesse, temps restant, blocage (lecture seule) |
| `sous_titres` | sous-titres présents (Bazarr) : langue, fichier séparé ou intégré |
| `chercher_sous_titres` | cherche et ajoute les sous-titres manquants d'un film, d'un épisode ou d'une saison |
| `recaler_sous_titres` | recale sur la vidéo un fichier de sous-titres décalé |

**Personnalité** : `src/library_agent/soul.md` est le prompt de l'assistant (ton, vocabulaire sans jargon, questions de
clarification, règles de confirmation). C'est le fichier à retoucher pour changer sa façon de parler ; il part dans l'image.

**Remplacement** : pour qu'une autre version arrive vraiment, l'ancienne est marquée en échec dans l'historique
(liste de blocage), les fichiers sont supprimés, puis une recherche est relancée ; ou bien une version choisie à la
main est téléchargée à la place. Aucun outil ne retire un titre de la médiathèque.

**Confirmation en deux tours, imposée par le code** : `confirmer_action` refuse d'agir dans le message où l'action a été
préparée, et la proposition ne vaut que pour le message suivant. De même, une version ne se télécharge pas dans le
message où elle vient d'être listée. Un texte piégé lu par le modèle ne peut donc pas faire proposer et exécuter d'un coup.

Règles de sécurité : le texte des utilisateurs est traité comme de la **donnée non fiable** (anti prompt-injection dans le system prompt) ; les tools ne lèvent jamais (erreur rendue en texte) ; les actions mutantes (demande, relance, téléchargement d'une version, remplacement, changement de profil) sont **audit-loguées** dans SQLite ; un fichier ne peut être supprimé que pour être remplacé, après confirmation ; aucun retrait de titre ni renommage (aucun tool pour ça) ; liste optionnelle d'identifiants Jellyfin autorisés (`ALLOWED_USERS`) ; rate-limit par utilisateur + plafond global ; budget de tokens/jour optionnel (`MAX_TOKENS_PER_DAY`, métrique `libraryagent_llm_tokens_total`).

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
│   ├── agent.py              # Agent pydantic-ai (tools, garde-fou de confirmation) + AgentDeps/ConversationState
│   ├── media.py              # lookup (norm_title, find_*, best_match), fichiers/versions, remplacement, profils
│   ├── subtitles.py          # sous-titres Bazarr via l'identifiant média résolu dans media.py
│   ├── torrents.py           # état réel des téléchargements qBittorrent
│   ├── followup.py           # suivi des demandes jusqu'à leur arrivée
│   ├── soul.md               # prompt de l'assistant : ton, vocabulaire, règles
│   ├── jellyfin.py           # verify_token() : demande à Jellyfin à qui appartient un jeton de session
│   ├── limits.py             # rate-limit des messages (jumeau de bot.py côté cybernews)
│   ├── server.py             # HTTP stdlib : page + /api/* + /metrics + /healthz + boucle asyncio LLM
│   ├── static/               # index.html, app.css, app.js, Open Props et polices (aucun CDN)
│   ├── store.py              # SQLite : sessions (empreinte du jeton), conversations (JSON), audit
│   ├── metrics.py            # compteurs Prometheus + heartbeat
│   └── cli.py                # library-agent serve | revoke --user <identifiant>
├── helm/library-agent/       # chart K8s (Deployment, Service, Ingress, PVC, SA, Secret guard)
└── tests/                    # pytest + respx (aucun appel réseau réel) + tests Helm
```

## Usage local

```bash
cd library-agent
uv sync --group dev
cp .env.example .env   # MISTRAL_API_KEY + JELLYFIN_URL + clés *arr (ou LLM_BASE_URL vers la passerelle)
uv run pytest -q
library-agent serve     # page de chat sur http://localhost:8080
```

## Chat web et connexion Jellyfin

Conception : `docs/superpowers/specs/2026-11-18-web-chat-jellyfin-auth-design.md` (§12 pour la connexion automatique) · visuel : `DESIGN.md`.

La page est servie **à la même adresse que Jellyfin web**, sous `/assistant/` (`BASE_PATH`). Personne n'y saisit de mot de passe.

1. L'utilisateur ouvre le lien « Assistant » du menu de Jellyfin.
2. La page lit le jeton de la session Jellyfin dans le stockage du navigateur (`jellyfin_credentials`) et l'envoie à `api/sso`.
3. L'agent demande à Jellyfin à qui il appartient (`GET /Users/Me`), ouvre sa propre session (cookie `__Secure-la`, `Path=/assistant`, 30 jours) et oublie le jeton.
4. Pas de session Jellyfin dans ce navigateur : la page invite à se connecter à Jellyfin d'abord.

- `ALLOWED_USERS` (CSV d'identifiants) restreint l'accès ; vide = tout compte Jellyfin actif.
- « Effacer la conversation » (`POST api/reset`, deux appuis) supprime l'historique de l'utilisateur et toute action en attente ; l'audit est conservé.
- « Tes demandes » (`GET api/followups`) : ce que l'utilisateur a demandé ou fait remplacer, et où ça en est (arrivé, en cours, toujours en recherche). Lu dans Sonarr, Radarr et Jellyseerr sans passer par le modèle ; une demande arrivée est annoncée une fois, une demande sans suite disparaît après 14 jours.
- Pendant l'attente, la page demande toutes les 2 s ce que fait l'agent (`GET api/status`) et affiche la phrase de l'outil en cours.
- « Suivi de l'assistant » (`POST api/admin`) : réservé aux administrateurs de Jellyfin, revérifié auprès de Jellyfin à chaque ouverture. Qui utilise l'assistant, signalements et actions, demandes en attente, tokens par jour. Le texte des messages ordinaires n'y figure pas.
- Bazarr et qBittorrent sont facultatifs (`BAZARR_API_KEY`, `QBITTORRENT_URL` + `QBITTORRENT_API_KEY`) : sans eux les outils correspondants répondent « non configuré ».
- Fermer les sessions d'un utilisateur : `kubectl -n library-agent exec deploy/library-agent -- library-agent revoke --user <identifiant>`.
- Applications mobiles Jellyfin : le lien du menu porte `target="_blank"`, que Jellyfin web confie au navigateur du téléphone (sans session). `static/jellyfin.js`, chargé par Jellyfin web (balise ajoutée à son `index.html` au démarrage du pod, voir `kubernetes-applications/jellyfin/`), ouvre le lien sur place ; la touche « retour » d'Android revient à Jellyfin.
- Signalement : `static/jellyfin.js` ajoute aussi un bouton « Signaler » sur la fiche d'un film, d'une série, d'une saison ou d'un épisode. Il ouvre `/assistant/#signaler=<identifiant Jellyfin>` ; la page lit la fiche (`GET /Items/{id}` avec la session Jellyfin du navigateur), demande le souci, puis envoie un message ordinaire commençant par « Signalement : » (audité `signalement`). Absent des applications natives (Android TV, Swiftfin…), qui n'affichent pas Jellyfin web.
- Deux autres portes posées par `static/jellyfin.js` : un bouton drapeau dans le lecteur vidéo de Jellyfin web (`#signaler=<id>&t=<moment>`, le moment de la lecture est joint au signalement), et « Demander ce titre à l'Assistant » sous une recherche sans résultat (`#demander=<titre>` : la demande est pré-remplie, jamais envoyée par la page).
- Même adresse que Jellyfin = même zone de confiance : le script de la page lit le jeton Jellyfin. D'où la CSP stricte et l'absence de tout HTML injecté.

## Kubernetes

```bash
docker build -t <REGISTRY>/library-agent:0.1.0 library-agent/
docker push <REGISTRY>/library-agent:0.1.0
# manifests GitOps (namespace, SA, PVC, Deployment avec annotations Vault, Service, Ingress) :
kubectl apply -f ../kubernetes-applications/library-agent/
```

Le chart Helm (`helm/library-agent`) déploie via un **Secret K8s** (`library-agent-secrets`, clés requises — fail-fast) pour les environnements sans Vault.
Le déploiement réel du cluster passe par les **manifests GitOps** (`kubernetes-applications/library-agent/`) avec le **Vault agent injector** (`vault.security.banzaicloud.io/vault-role: library-agent`, valeurs `vault:secret/data/library-agent/<app>#<key>`) — aucun Secret K8s en clair. Un Ingress dédié route `jellyfin.public.soulkyu.net/assistant` vers le pod (corps ≤ 64 Ko, 120 requêtes/min par IP) ; le reste de l'hôte, certificat compris, appartient à Jellyfin ; `/metrics` est scrapable depuis les namespaces `openobserve`/`monitoring` (NetworkPolicy). État (`state.db`) sur le PVC `/data`. LLM via la passerelle `agentgateway.ai-gateway.svc.cluster.local:4000/v1` (client `library-agent`, modèles `cyber/*`).

## Sécurité

- Connexion : aucun mot de passe ne passe par l'agent ; le jeton Jellyfin est vérifié à chaque ouverture de la page, jamais stocké ni loggué.
- Session : jeton aléatoire de 256 bits, seule son empreinte SHA-256 est en base ; cookie `__Secure-la` `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/assistant` (jamais envoyé à Jellyfin) ; une session par navigateur.
- Anti-CSRF : tout POST exige `Origin` égal à `PUBLIC_ORIGIN` et `Content-Type: application/json` ; corps ≤ 16 Ko.
- Page : CSP `default-src 'none'` sans `unsafe-inline`, aucun CDN, réponses de l'agent affichées en texte brut (`textContent`).
- Rate-limit 3 s/utilisateur + 20/min global ; le serveur HTTP ne démarre qu'après la boucle asyncio ; `httpx` en WARNING.
- Le pod tourne en UID 1000, `readOnlyRootFilesystem`, toutes capabilities droppées, `automountServiceAccountToken: false`.
- CI (`library-agent-image.yml`) : pytest + helm lint/template + garde-fou secret, build image, **Trivy bloquant** CRITICAL/HIGH corrigeables, smoke test, push ghcr avec provenance SLSA + SBOM. `security.yml` (gitleaks/zizmor) couvre tout le dépôt.

# cybernews-agent

Veille CTI automatisée avec **pydantic-ai** et la **Responses API de Mistral** (`POST https://api.mistral.ai/v1/responses`) :

- s'abonne à plusieurs flux RSS/Atom (`feeds.yaml`, poids par flux) ;
- détecte les nouveaux items automatiquement (watcher, dédup SQLite + GET conditionnel ETag/Last-Modified, backoff auto des flux en panne) ;
- trie les items par score déterministe (KEV > EPSS > mots-clés > récence × poids du flux), dédup cross-feeds, section digest pour le score faible (FR-B) ;
- enrichit les CVE depuis CISA KEV + EPSS (cache SQLite) — `exploited_in_wild`/sévérité viennent des sources, pas du LLM (FR-A) ;
- calcule le delta vs le rapport précédent (new / updated / escalated / resolved) et tague l'embed Discord (⬆️ ESCALADE…) (FR-E) ;
- exporte chaque rapport en STIX 2.1 (`*.stix.json`, IoC typés ip/domain/url/hash) (FR-J) ;
- expose `/metrics` (Prometheus) et `/healthz` (heartbeat, probes K8s) (FR-D) ;
- produit **un rapport par flux** avec une section **perspective attaquant** (chaîne d'attaque, TTP MITRE ATT&CK, IoC — niveau TTP, orienté défense, sans payload opérationnel), rédigé comme un Senior Cybersecurity Engineer ;
- chaque rapport est **revu par GLM 5.3 (`zai-glm-5-3`) puis Deepseek (`deepseek-v4-1-flash-1017`)**, via Mistral, avec boucle de correction ;
- envoie les rapports sur **Discord** quand il y a du nouveau, en **Components V2** (`DISCORD_FORMAT=components`, défaut) : une **fiche par CVE** (cadre coloré selon la sévérité, rouge si exploitée ou au KEV ; produit, phrase de résumé, CVSS/EPSS, correctif, priorité, lien NVD), au-delà de 15 CVE une ligne par CVE, boutons vers les sources ; le **digest quotidien** est un tableau de bord (compteurs, puis périmètre, critiques, élevées…, autres sujets) envoyé **sans notification**. Découpage automatique sous les limites Discord (40 composants, 4000 caractères par message). Retour arrière : `DISCORD_FORMAT=text` (format DS-C) ou `embed` (legacy) ; `allowed_mentions` désactivé ; alerte embed rouge en cas d'échec. Note ops : un échec partiel en mode text renvoie tout le rapport au cycle suivant (doublons possibles, dead-letter après 3 échecs) ;
- se déploie sur **Kubernetes** (chart Helm) en mode watcher (poll toutes les `POLL_INTERVAL_S` secondes, 1 replica, état sur PVC).

## Layout

```
agent/
├── pyproject.toml            # dep path: ../pydantic-ai/pydantic_ai_slim
├── feeds.yaml                # flux par défaut
├── Dockerfile                # build depuis agent/: docker build -t <REGISTRY>/cybernews-agent:0.1.0 agent/
│                             #   (l'image utilise pydantic-ai-slim épinglé depuis PyPI via --no-sources ;
│                             #    le checkout local ../pydantic-ai n'est utilisé qu'en dev local,
│                             #    actuellement au commit e2e6a0be8 — re-vérifier la compatibilité API à chaque bump de ce checkout)
├── helm/cybernews-agent/     # chart K8s (Deployment watcher, PVC, ConfigMap, Secret)
├── src/cybernews_agent/
│   ├── config.py             # settings (env) + feeds.yaml
│   ├── models.py             # mistral_responses() + build_models() -> OpenAIResponsesModel (Mistral /v1/responses)
│   ├── errors.py             # UserInputError, URLRefused : erreurs à sémantique déclarée
│   ├── report_schema.py      # schéma domaine partagé (FeedReport, Vulnerability, Change, SEVERITY_ORDER…) — feuille
│   ├── bootstrap.py          # load_architecture/load_watch_rules/anchor_messages (partagé pipeline/delivery)
│   ├── reporting.py          # finalize_report + RunCtx/RunEnv/FeedResult (construction des rapports)
│   ├── feeds.py              # fetch/parse RSS, dédup
│   ├── store.py              # Store (facade) + FeedState ; store_arch/store_subjects = mixins domaine
│   ├── agent.py              # Agent analyste (tools RSS, output_type=FeedReport)
│   ├── enrich.py             # KEV/EPSS, faits structurés
│   ├── triage.py             # score/dédup pré-LLM
│   ├── perimeter.py          # périmètre LLM : quels composants une vulnérabilité touche
│   ├── pipeline.py           # run_once / process_feed / _route_split (orchestration)
│   ├── metrics.py            # compteurs Prometheus + serveur /metrics
│   ├── watcher.py            # boucle de poll
│   ├── cli.py                # cybernews-agent run|watch|whitelist|canary|bot
│   ├── delivery/             # tout ce qui touche Discord
│   │   ├── bot.py            # bot gateway : slash commands, guards, audit
│   │   ├── discord.py        # webhook Discord (livraison) + DeliveryResult
│   │   ├── discord_text.py   # helpers texte UTF-16 partagés (module feuille)
│   │   ├── discord_components.py # format Components V2 (fiches CVE, boutons-liens)
│   │   ├── digest.py         # rapport quotidien agrégé
│   │   ├── qa.py             # Q&A en fil sous une alerte
│   │   ├── why.py            # /why : pourquoi une CVE a été alertée/mise en file
│   │   └── analyse.py        # /analyse : recherche approfondie d'une CVE ou d'un lien
│   ├── intel/                # connaissance pure (sans I/O)
│   │   ├── subjects.py       # sujets (CVE/avis) : résolution, décision alert/digest/ignore
│   │   ├── watchlist.py      # whitelist techno compilée en règles matchables
│   │   ├── architecture.py   # carte des couches/composants, priorités, graines YAML
│   └── export/               # formats de sortie uniquement
│       ├── report.py         # render_markdown, md_escape, safe_url (schéma importé depuis report_schema)
│       ├── review.py         # relecture sur pièces, révision sur point bloquant seulement
│       └── stix.py           # export STIX 2.1
└── tests/
```

## Usage local

```bash
cd agent
# depuis ce repo seul (sans le checkout pydantic-ai à côté) : deps depuis PyPI
uv sync --no-sources --group dev
# avec le checkout local ../pydantic-ai/pydantic_ai_slim à côté : uv sync --group dev (path dep)
cp .env.example .env   # renseigner MISTRAL_API_KEY, DISCORD_WEBHOOK_URL
uv run pytest -v        # tests (aucun appel réseau réel)
cybernews-agent run                      # one-shot, tous les flux
cybernews-agent run --feed cert-fr       # un seul flux
cybernews-agent watch                    # boucle (mode pod K8s)
cybernews-agent watch --max-cycles 1     # test
cybernews-agent canary                   # message de test sur le webhook Discord (valide la config)
cybernews-agent bot                      # bot Discord seul (debug / enregistrement des commandes)
cybernews-agent bot --unregister         # supprime les commandes de la guilde (rollback)
```

Rapports : `reports/<flux>/<YYYY-MM-DD>-<HHMMSS>.md` + `.json` (inclut les avis des reviewers et le coût en tokens).

## Whitelist techno

Périmètre de technos surveillées (`WHITELIST_*`, stocké dans `state.db`, table `tech_whitelist`, schéma v3) :

- **Matching** (`watchlist.py`, pur) : normalisation NFKD/lower/ponctuation **+ retrait des versions** ("FortiOS 7.4" matche "FortiOS 7.6.1"), kinds `term` (frontières des deux côtés) et `prefix` (vendeur, ex. `forti` → FortiGate/FortiOS), alias OR-ed (`k8s` → `kubernetes`). Jamais de regex utilisateur (ReDoS). Longueur min 3, cap 200 entrées, warning sur termes ambigus (`java`, `windows`…).
- **Pré-LLM** : match sur titre+summary → bonus `WHITELIST_SCORE_BONUS` (80) ajouté **après** la multiplication par le poids du flux.
- **Post-review** : périmètre décidé sur le produit touché (voir « Périmètre ») → tag 🎯 sur la CVE, section `## 🎯 Périmètre surveillé` dans le .md, compteur `hits` bumpé dans le store.
- **Modes** : `boost` (défaut, rien n'est supprimé) | `strict` (opt-in) — les items hors périmètre partent en digest, **aucun rapport** si rien ne matche (pas de fallback), plancher non négociable : une CVE KEV/exploitée est toujours livrée (`WHITELIST_STRICT_EXEMPT_KEV=true`).
- **Whitelist vide = invisible** : sortie Discord byte-identical (golden test).
- Métriques : `cybernews_whitelist_hits_total{tech}`, `cybernews_whitelist_strict_empty_total{feed}`.

```bash
cybernews-agent whitelist add Kubernetes --alias k8s --by ops   # kind: term (défaut) | prefix
cybernews-agent whitelist list
cybernews-agent whitelist test "RCE in k8s cluster"
cybernews-agent whitelist remove kubernetes
```

Seed GitOps : `WHITELIST_SEED` (CSV) dans `values.yaml` (bloc `whitelist:`) — complète le store sans jamais supprimer les entrées ajoutées via le bot/CLI ; le wiring ConfigMap arrive avec le bot (PR-B).

## Kubernetes (Helm)

```bash
docker build -t <REGISTRY>/cybernews-agent:0.1.0 agent/
docker push <REGISTRY>/cybernews-agent:0.1.0

kubectl create secret generic cybernews-agent-secrets \
  --from-literal=MISTRAL_API_KEY=... --from-literal=DISCORD_WEBHOOK_URL=...

helm upgrade --install cybernews agent/helm/cybernews-agent \
  --set image.repository=<REGISTRY>/cybernews-agent   # tag par défaut: 0.1.0 (values.yaml)
```

Le Deployment tourne `cybernews-agent watch` : poll des flux toutes les 600s, rapport + Discord uniquement quand un flux a publié du nouveau. État (`state.db`) et rapports sur le PVC `/data`.

## Supply chain et sécurité

- **Dépendances de l'image** : `requirements.txt`, verrouillé avec hashes (`--require-hashes`), pydantic-ai-slim
  depuis PyPI. Après toute modification de `pyproject.toml`, régénérer (commande dans l'en-tête du fichier) ;
  la CI échoue si les versions ne correspondent plus. `uv.lock` reste le lock de dev (checkout local de pydantic-ai).
- **Image** : multi-stage, bases épinglées par digest, correctifs de sécurité Debian appliqués au build
  (`apt-get upgrade`, sans attendre la reconstruction de l'image officielle), sans pip ni uv à l'exécution, UID 1000.
- **CI** : `security.yml` (chaque PR, sans filtre de chemins) lance `gitleaks` sur tout l'historique et `zizmor` sur
  les workflows ; `image.yml` : actions épinglées par SHA, smoke test de l'image, Trivy bloquant sur les CVE CRITICAL/HIGH **corrigeables** avant tout push, provenance SLSA
  et SBOM attachées à l'image dans ghcr. Dependabot met à jour actions et images de base chaque semaine.
- **NetworkPolicy** (`networkPolicy.enabled`, désactivée par défaut) : sortie DNS + HTTP(S) vers Internet sauf
  plages privées, CGNAT et métadonnées cloud ; entrée limitée au scrape du port metrics depuis `monitoring`.
  Avec une passerelle LLM dans le cluster (`llmBaseUrl`), l'autoriser via `networkPolicy.extraEgress`.
  Prérequis avant activation (CNI, DNS, sondes sous Calico) : voir les commentaires du bloc `networkPolicy` dans `values.yaml`.

Vérifier la provenance d'une image : `docker buildx imagetools inspect ghcr.io/soulkyu/cybernews-agent:sha-<SHA> --format '{{ json .Provenance }}'`.

## Bot Discord (slash commands)

Bot **gateway** (`discord.py`, `intents=0`) dans le **même pod** que le watcher : aucune commande
n'est exposée sur Internet (pas d'Ingress, pas de port, pas d'endpoint d'interactions, pas de
vérification Ed25519). Une panne de la gateway ne tue jamais la veille RSS : le superviseur
redémarre le bot avec un backoff exponentiel, et la liveness reste portée par `/healthz`
(heartbeat du poll loop).

Commandes (réponse visible par toi seul par défaut ; `public:True` sur `/cve` et `/whitelist list` pour la
partager au salon ; `allowed_mentions` désactivé, entrées échappées). Les groupes sont visibles de tous :
Discord ne sait pas restreindre une sous-commande, les écritures sont donc vérifiées par le bot.

| Commande | Rôle | Droits |
|---|---|---|
| `/stats` | runs 24 h, tokens, santé des flux, whitelist, taille de la base | tous |
| `/cve <id> [public]` | KEV + EPSS + rapports passés, avec l'âge des données | tous |
| `/feed list` | flux de `feeds.yaml` et flux ajoutés par `/feed add` + état (ok / backoff / pause) | tous |
| `/feed add <name> <url> [category] [weight]` | ajoute un flux RSS/Atom après l'avoir relevé une fois | MANAGE_GUILD + salon admin |
| `/feed remove <name>` | retire un flux ajouté par `/feed add` (pas ceux de `feeds.yaml`) | MANAGE_GUILD + salon admin |
| `/feed pause <name> <duration>` | pause humaine (`paused_until`, distincte du backoff auto) | MANAGE_GUILD + salon admin |
| `/feed resume <name>` | lève la pause | MANAGE_GUILD + salon admin |
| `/whitelist list [public]` | whitelist techno (« non activée » si la table n'existe pas) | tous |
| `/whitelist add <pattern> [kind] [aliases]` | ajoute une techno (mêmes règles que la CLI, cap `WHITELIST_MAX_ENTRIES`) | MANAGE_GUILD + salon admin |
| `/whitelist remove <pattern>` | retire une techno | MANAGE_GUILD + salon admin |
| `/analyse <sujet> [public]` | recherche et explication approfondie d'une CVE, d'un avis, d'un surnom ou d'un lien ; publique par défaut, questions en fil | tous |

**`/feed add`** — les flux ajoutés vivent dans la base (`feeds`), pas dans `feeds.yaml` : ils survivent aux redéploiements
et sont propres à l'instance. Avant l'ajout, le flux est relevé une fois :

- `https` seulement, nom résolu en adresses publiques, connexion épinglée sur l'adresse validée, redirections vers des
  adresses publiques seulement — les mêmes règles à chaque relevé ensuite (`FeedConfig.managed`) ;
- la réponse doit être un flux RSS ou Atom avec au moins un article ; pour une page web, le flux qu'elle annonce
  (`<link rel="alternate">`) est suggéré ;
- les articles déjà publiés sont marqués vus : seuls les suivants sont analysés (pas d'avalanche au premier relevé) ;
- nom `[a-z0-9-]{2,32}` unique, adresse unique, `FEEDS_MAX` flux au total (20 par défaut — chaque flux coûte des appels LLM).

Le contenu d'un flux ajouté est traité comme celui des autres : texte non fiable, liens d'articles lus sur leur hôte
public seulement.


### Mise en place

1. **Créer l'application** : <https://discord.com/developers/applications> → *New Application* →
   onglet *Bot* → *Reset Token* → copier le token (c'est `DISCORD_BOT_TOKEN`, **séparé** du webhook).
2. **Guild id** : Discord → *Paramètres du serveur* → *Widget*/*Avancé* → activer le mode développeur,
   clic droit sur le serveur → *Copier l'identifiant du serveur* (`DISCORD_GUILD_ID`).
   Les commandes sont enregistrées **guild-scoped** (sync instantané), jamais en global.
3. **Inviter le bot** : `https://discord.com/oauth2/authorize?client_id=<APP_ID>&scope=bot+applications.commands&permissions=0`
   — `permissions=0` : le bot n'a besoin d'aucune permission Discord, il ne répond qu'en éphémère.
4. **Config** : `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID`, `DISCORD_ADMIN_CHANNEL_IDS` (CSV des salons
   autorisés pour les mutations ; **vide = écritures désactivées**).
   `DISCORD_ADMIN_CHANNEL_OPEN=true` : écrire dans un salon admin suffit pour les mutations, sans la permission
   *Gérer le serveur* (colonne « MANAGE_GUILD » du tableau). Qui peut modifier la config du bot se règle alors dans
   Discord, par l'accès au salon : à n'activer que si ce salon est privé.
5. **Enregistrer / vérifier** : `cybernews-agent bot` (les commandes sont synchronisées à la connexion) ;
   rollback : `cybernews-agent bot --unregister` (PUT d'une liste vide sur la guilde).

Helm : `--set bot.enabled=true --set bot.guildId=<id> --set 'bot.adminChannelIds=<id1>\,<id2>'` et la clé
`DISCORD_BOT_TOKEN` dans le Secret (`secretKeyRef optional: true` → sans la clé, le pod démarre et le bot
reste simplement inactif : rollback bit-à-bit).

**Plusieurs serveurs, un seul bot** : une instance par serveur (même `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID` et webhook
propres). Chaque instance reçoit les commandes de tous les serveurs du bot et n'acquitte que celles de sa guilde.

**Intents** : aucun intent n'est requis pour les slash commands (`Intents.none()`). Le Q&A en thread
ajoute `guilds`, `guild_messages` et `message_content` (privilégié), seulement si `QA_ENABLED=true`.

### Q&A en thread

Ouvre un thread sous une alerte cybernews (clic droit sur le message → *Créer un fil*) et pose ta
question en mentionnant le bot : il répond dans le thread, avec le rapport de l'alerte comme seul contexte et la mémoire
des échanges **de ce thread uniquement**. Forme des réponses : le verdict d'abord avec son niveau de confiance (« confirmé » par le rapport ou une source citée,
« probable », « inconnu »), puis deux ou trois actions, puis une ligne d'incertitude ; une hypothèse probable est
traitée comme hypothèse de travail. « Mon produit X est-il exposé ? » : le bot raisonne sur les conditions d'exploitation du rapport (composant présent,
version, configuration, accessibilité) au lieu de s'arrêter à « X n'est pas dans le rapport » ; une condition absente
par conception donne « non exploitable tant que cela tient », avec la vérification à faire, et n'est présentée comme
établie que si le rapport ou un résultat de recherche cité l'appuie. Sans raisonnement, les modèles rapides inventent
des faits sur les produits : voir « Raisonnement des modèles » plus bas.
Le bot ne répond qu'aux messages qui s'adressent à lui : `@bot` dans le message, réponse à l'un de ses messages avec
notification, ou mention de son rôle. Le reste du fil peut se discuter entre membres sans qu'il intervienne. Ce que le rapport
ne dit pas peut être complété par la connaissance générale du modèle, signalée « (de mémoire) ».
Les questions d'exploitation reçoivent une réponse niveau TTP
(chaîne d'attaque, ATT&CK, IoC, détection, mitigation), jamais de PoC ni de payload. L'agent n'a aucun outil.

Comment le bot reconnaît ses threads : un thread ouvert sur un message porte le même id que ce message ;
les ids des messages postés par le webhook sont enregistrés (`discord_messages`, schéma v5) après chaque
livraison (même Q&A désactivé). Seules les alertes postées avant cette version ne sont pas éligibles.
Au démarrage, le bot rejoint aussi les threads actifs ouverts pendant une coupure (pas ceux archivés
entre-temps : poster un nouveau message ne suffit pas, il faut ouvrir un nouveau thread).

**Recherche web sur confirmation** (`SEARCH_URL`, vide = désactivée) : le bot propose sous sa réponse jusqu'à trois
requêtes, avec deux boutons. Seul l'auteur de la question peut les lancer, pendant 5 minutes ; les requêtes exécutées
sont celles affichées. Elles partent vers un SearXNG interne (hôte fixé par l'opérateur) et le modèle ne fournit
jamais d'URL. Les fiches Wikipédia et Wikidata renvoyées par SearXNG passent en tête. Une demande explicite
(« fais une recherche sur X ») est proposée telle quelle.

**Lecture des pages** (`SEARCH_READ_HOSTS`, vide = extraits du moteur seulement) : après la recherche, le code lit
le texte d'au plus `SEARCH_READ_PAGES` (3) résultats publiés par un éditeur listé — domaine, sous-domaines compris,
avec un préfixe de chemin facultatif (`cert.ssi.gouv.fr,github.com/advisories`). Même lecture durcie que pour les
articles des flux : https, adresse publique épinglée, aucune redirection suivie, taille bornée, `SEARCH_PAGE_CHARS`
(6000) caractères gardés. Le modèle ne choisit pas ce qui est lu.

La réponse est ensuite rédigée sans outil ; les liens du modèle sont retirés et les sources citées ajoutées par le
code, avec « page lue » quand le texte de la page a été consulté. Un fait lu dans une page peut être « confirmé »,
un fait vu dans un extrait seulement est « probable ». Limites : pages et extraits restent du contenu non fiable,
les moteurs et les éditeurs lus voient l'IP du cluster, et un redémarrage du pod rend inertes les boutons en
attente. Chaque recherche est journalisée (`recherche web : fil=… auteur=… requête=… sources=… pages lues=…`).

Mise en place :
1. Portail Discord → *Bot* → *Privileged Gateway Intents* → activer **Message Content Intent**.
   Sans lui, le bot loggue une erreur et repasse en slash commands seules (il ne boucle pas).
2. Réinviter le bot avec les permissions de lecture et de réponse dans les threads
   (*View Channel*, *Read Message History*, *Send Messages in Threads*) :
   `https://discord.com/oauth2/authorize?client_id=<APP_ID>&scope=bot+applications.commands&permissions=274877973504`
3. `--set bot.qa.enabled=true` (ou `QA_ENABLED=true`).

| Variable | Défaut | Rôle |
|---|---|---|
| `QA_MODEL` | `deepseek-v4-1-flash-1017` | modèle Mistral Responses API |
| `QA_MAX_TURNS_PER_THREAD` | `0` | questions max par thread (0 = illimité) |
| `QA_THREAD_COOLDOWN_S` | `0` | délai entre deux questions d'un thread |
| `QA_MAX_TOKENS_PER_DAY` | `0` | budget tokens/jour tous threads (0 = illimité) |
| `QA_CONTEXT_TURNS` | `10` | échanges renvoyés au modèle (taille du contexte, pas un quota) |
| `QA_HISTORY_RETENTION_DAYS` | `30` | au-delà, session **et** ancre de l'alerte sont purgées : le thread n'est plus éligible (0 = jamais) |
| `QA_MAX_CONCURRENT` | `3` | appels LLM simultanés tous threads confondus (débit, pas volume) |
| `QA_TIMEOUT_S` | `120` | délai max d'une réponse |
| `QA_REASONING_EFFORT` | vide | effort pour le Q&A seulement ; vide = celui du modèle (`REASONING_EFFORTS`) |

Sans quota, rien ne plafonne la facture : alerter sur `cybernews_qa_tokens_total`
(et `cybernews_qa_questions_total{status}`) ; ces tokens ne sont pas comptés dans `cybernews_llm_tokens_total`
(veille). Le rapport et les messages du thread sont traités comme des données : un flux RSS piégé peut
au pire orienter le texte de la réponse (aucun outil, aucune mention).

**Sécurité** : garde d'ordre guilde → salon admin → MANAGE_GUILD (vérifié côté Discord, jamais un
filtre client) → rate-limit (3 s/utilisateur, 20/min global, en mémoire) → idempotence
(`bot_commands.interaction_id UNIQUE`, purge > 90 j). Chaque interaction est auditée dans
`bot_commands` (jamais de token ni d'URL de webhook ; le sujet de `/analyse`, lien compris, y figure). Aucune commande n'accepte de regex utilisateur ; seule `/analyse` accepte un lien (voir sa section).

Métriques : `cybernews_bot_connected`, `cybernews_bot_commands_total{command,status}`,
`cybernews_gateway_disconnects_total`. Egress requis (future NetworkPolicy) :
`gateway.discord.gg:443` + `discord.com:443`.

## Livraison scindée (alerte critique + digest quotidien)

`DELIVERY_MODE=legacy` (défaut) : un rapport par flux et par cycle, comportement historique. `DELIVERY_MODE=split` :

- **Alerte immédiate** uniquement pour un sujet exploité activement (CISA KEV ou « exploité dans la nature »), dans le périmètre ou non (en-tête `· 🎯 N sur votre périmètre` ou `· hors périmètre`). Un sujet n'est alerté qu'une fois.
- **Alerte non confirmée** : un article sans CVE retenu sur le mot « exploited », dont l'analyse ne trouve ni identifiant d'avis, ni exploitation, ni composant du périmètre (rumeur, démonstration en laboratoire), part au digest au lieu d'alerter (`alerte_non_confirmée` dans le journal).
- **Escalade** : un sujet déjà publié au digest qui devient critique déclenche une seule alerte `ESCALADE`.
- **Digest en fil** (`DIGEST_THREAD=true`, défaut) : quand le digest tient en plusieurs messages, le premier (tableau de bord) reste dans le salon et la suite part dans un fil « Digest du <jour> » ouvert dessous, archivé après 24 h d'inactivité. Le fil porte l'id du premier message : le Q&A y fonctionne. Il faut le token du bot et la permission *Créer des fils publics* ; sans elle, la suite reste dans le salon comme avant.
- **Digest** : tout le reste (nouveautés non critiques, mises à jour matérielles, hors périmètre) est mis en file puis analysé **une fois par jour** à `DIGEST_HOUR` (heure locale `DIGEST_TZ`, défaut 08:00 Europe/Paris) et posté en un message. Aucun message si la file est vide. Un digest manqué (pod arrêté) part au premier cycle suivant.
- **Dédup par sujet** : une CVE (ou, sans CVE, un titre normalisé) = un sujet, quel que soit le flux. Une mise à jour n'est republiée que si elle est matérielle (passage en KEV, palier d'EPSS `ESCALATION_EPSS_DELTA`, correctif annoncé).
- `WHITELIST_MODE` n'est pas un filtre en `split` : le périmètre sert au tag 🎯 et à l'ordre du digest.
- Réglages : `DIGEST_HOUR`, `DIGEST_TZ`, `ESCALATION_EPSS_DELTA`, `DIGEST_MAX_ITEMS` (éléments analysés en détail dans le digest, le reste en lignes). Métriques : `cybernews_alerts_total{kind}`, `cybernews_digest_last_success_timestamp`, `cybernews_digest_items`.
- Limites connues : une escalade n'est déclenchée que par un **article** (une CVE ajoutée à la KEV sans aucun flux qui en parle n'est pas détectée) ; au-delà de `DIGEST_MAX_ITEMS` + 100 sujets, le surplus du digest attend le lendemain ; un article citant plus de 5 CVE (récapitulatif) forme son propre sujet ; les sujets sans CVE sont dédupliqués sur 7 jours.
- Retour arrière : `DELIVERY_MODE=legacy` (les tables du schéma v6 restent, inertes).

## Carte d'architecture par couches

Pré-filtrage et priorité orientés platform engineer (`ARCHITECTURE_ENABLED=true`, graine `ARCHITECTURE_CONFIG`, ex. `architecture.yaml`).

- **Carte** : couches (réseau et front, première couche applicative, plateforme Kubernetes, applicatif interne, données, VM, système et matériel) plus des couches transversales (identité, PKI et secrets, DNS et temps, CI/CD, bibliothèques communes). Chaque couche a une exposition (`internet`, `internal`, `restricted`) et des dépendances ; chaque composant a un nom et des alias.
- **Pré-filtrage** : les composants s'ajoutent à la whitelist (tag 🎯, bonus de score, tête du digest). Hors carte : bas du digest. Une exploitation active est toujours alertée.
- **Priorité** : exploitée = P2, CVSS ≥ 9 ou EPSS ≥ 0,5 = P3, sinon P4 ; −1 niveau si la couche est exposée à internet, −1 si elle est transversale ou si au moins 3 couches en dépendent. Délais : P1 24 h, P2 72 h, P3 14 j, P4 30 j (`sla:` dans le fichier).
- **Modifiable par le bot** : `/arch list|show|test|export` (lecture) et `/arch add|edit|remove|layer` (salon admin et « Gérer le serveur », comme `/whitelist`). La graine ne remplace jamais une modification ; retirer un composant de la graine le désactive. `/arch export` renvoie la carte en YAML à versionner dans Git (elle vit sur le volume, sans sauvegarde Longhorn à ce jour).
- Retour arrière : `ARCHITECTURE_ENABLED=false`.

## Relecture des rapports

Chaque rapport d'alerte ou de digest est relu avant publication (`REVIEWER_MODELS`, en parallèle).

- **Sur pièces** : le relecteur reçoit les champs écrits par l'analyste (JSON), les éléments du flux, le texte des
  articles que l'analyste a lus, et les faits du système (entrée CISA KEV, EPSS). Il ne voit ni le gabarit Markdown ni
  les champs que le système remplit ensuite.
- **Bloquant ou non** : seuls une affirmation contredite ou non étayée par la source, des champs qui se contredisent,
  une note de rédaction dans le rapport ou un contenu d'exploitation opérationnel rejettent le brouillon. Le reste est
  une suggestion et ne relance pas de révision.
- **Révision** : l'analyste corrige ces points seulement, sans mentionner la relecture. `REVIEW_MAX_ITERATIONS` passes
  au plus (3) ; le rapport part ensuite avec les avis de sa dernière version.
- **Délai** : un relecteur muet au-delà de `REVIEW_TIMEOUT_S` (300) est écarté pour ce rapport. Sans aucun avis, le
  rapport n'est pas publié et le flux est retenté au cycle suivant.

Avant ce cadrage, sur 92 rapports : trois passes à chaque fois, aucun rapport approuvé par les deux relecteurs,
environ 170 000 tokens par alerte.

## Périmètre

« Dans votre périmètre » (🎯, couche, priorité) est décidé **sur le produit touché**, pas sur les mots du texte :
`PERIMETER_MODEL` reçoit chaque vulnérabilité et le catalogue (whitelist + composants de la carte, par couche, avec
leurs alias) et choisit les composants qui *sont* le produit vulnérable. Ensemble fermé : un nom hors catalogue est
écarté par le code. Un produit seulement cité (ce que l'attaquant visait ensuite), un homonyme (« KVM », le boîtier
clavier-écran) ou la plateforme sous-jacente ne comptent pas. La raison de chaque décision est dans les logs
(`cybernews.perimeter`).

Sans `PERIMETER_MODEL`, ou si l'appel échoue : correspondance par mots sur l'identifiant et les produits touchés
seulement, jamais sur la description. La correspondance par mots sert toujours au score avant analyse.

Rejoué sur 188 vulnérabilités de 30 rapports publiés : 53 étiquettes retirées (mentions, homonymes), 4 ajoutées.

## Raisonnement des modèles

`REASONING_EFFORTS="modèle=effort,modèle=effort"` règle l'effort de raisonnement **par modèle**, pour tous ses usages
(analyste, relecteurs, Q&A, `/why`, `/analyse`). Le nom est celui des réglages de modèle, préfixe de passerelle compris.
Les échelles ne sont pas comparables, d'où un réglage par modèle et non un niveau commun (mesuré en novembre 2026,
tokens de raisonnement médians sur une même question) :

| Modèle | Valeurs acceptées | Sans réglage | Le plus haut |
|---|---|---|---|
| `mistral-large-4` | `low`, `medium`, `high` | ≈ `high` (1 200) | `high` (1 100) |
| `zai-glm-5-3` | `low`, `high`, `max` | ≈ `max` (2 500) | `max` (3 600) ; `high` : 230 |
| `deepseek-v4-1-flash-1017` | `none`, `low`, `high`, `xhigh`, `max` | **aucun raisonnement** | `max` (2 600) ; `high` : 800 |

`REVIEW_REASONING_EFFORTS` (même format) règle l'effort des relecteurs seulement. Mesuré sur un même brouillon :
deepseek-v4-1-flash relève les mêmes points bloquants à `high` (4 000 à 8 000 tokens, 15 à 30 s) qu'à `max`
(40 000 à 50 000 tokens, 130 à 150 s) ; sans raisonnement il en relève deux fois plus, dont des détails.

Une valeur refusée par le modèle fait échouer ses appels (HTTP 400). Un modèle absent de la liste garde le défaut du
fournisseur. Au plus haut niveau, une réponse du Q&A prend 5 à 7 s.

## `/analyse`

`/analyse <sujet>` : une analyse approfondie en quelques minutes (`ANALYSE_MODEL`, défaut `mistral-large-4`, à l'effort
de raisonnement de ce modèle ; `ANALYSE_REASONING_EFFORT` le règle pour cet usage seulement). Le sujet est un identifiant (`CVE-2026-1234`,
`GHSA-…`, `CERTFR-2026-AVI-…`, un surnom comme `Java4Shell`) ou **un seul lien `https`**.

- **Identifiant** : trois recherches sur le SearXNG interne (l'identifiant, son avis, son analyse), pages des éditeurs
  listés lues (`SEARCH_READ_HOSTS`, jusqu'à `ANALYSE_READ_PAGES`), faits KEV / EPSS / rapports passés pour les CVE.
- **Surnom ou phrase** (« parle-moi de ssh-hole ») : un appel court au modèle du Q&A en tire jusqu'à trois requêtes ;
  la CVE la plus citée par les résultats relance ensuite la recherche et ouvre les faits. Ce que le bot a déjà publié
  sur cette CVE (description, versions, correctif de ses deux derniers rapports) entre dans les faits.
- **Lien** : la page est lue par le code, les CVE et GHSA qu'elle cite deviennent les requêtes. Lecture durcie, la
  même que pour les articles des flux : https, adresse publique épinglée (les adresses internes sont refusées),
  aucune redirection suivie, taille bornée. C'est la seule commande qui lit une URL fournie par un membre.
- Le modèle n'a aucun outil et ne choisit rien de ce qui est lu ; il rédige une fois : verdict, mécanisme, produits
  touchés, exploitation (niveau TTP, jamais de code d'attaque), détection, correctifs, trois actions, incertitudes.
  Ses liens sont retirés, les sources citées ajoutées par le code. La réponse part en plusieurs messages.
- **Réponse en fil** : l'analyse est publique par défaut (`public:False` pour la garder pour soi). Le verdict reste
  dans le salon ; le bot ouvre dessous un fil « Analyse · <sujet> » et y poste la suite. Les questions posées dans ce
  fil sont servies par le Q&A, comme sous une alerte, avec pour contexte l'analyse, ses faits et ce qui a été lu
  (`reports/analyse/*.json`). Sans la permission *Créer des fils publics*, ou si la commande est lancée dans un fil,
  toute l'analyse reste dans le salon. Un message visible de soi seul ne peut pas porter de fil.
- Coût et débit : une analyse à la fois, `ANALYSE_COOLDOWN_S` (300 s) par utilisateur, `ANALYSE_TIMEOUT_S` (600 s).
  Mesuré : 1 à 2,5 minutes et 11 000 à 13 000 tokens par analyse. Sans `SEARCH_URL`, elle répond avec les faits et la
  mémoire du modèle, en le disant. `ANALYSE_ENABLED=false` pour la retirer.

## Journal des décisions et `/why`

Chaque élément traité en mode `split` est journalisé (`item_decisions`, 30 jours) avec une action (`alerte`, `escalade`, `digest`, `ignoré`, `reporté`, `digest_publié`) et un **code de motif produit par le code** (jamais par un modèle ni depuis le texte d'un flux).

`/why <question libre>` (lecture, éphémère par défaut, `public:` possible ; `WHY_ENABLED`, `WHY_MODEL`) : « pourquoi pas d'alerte sur CVE-2026-1234 ? », « liste ce que tu as ignoré hier ». Un LLM répond à partir du journal, via un seul outil en lecture seule à paramètres typés (3 appels max, 50 lignes max, pas de SQL libre). Anti-injection : les titres de flux sont nettoyés et transmis comme donnée, le modèle n'a aucun outil d'écriture, toute CVE citée doit provenir de l'outil ou de la question, liens et mentions sont retirés. Sans modèle (429, délai), la commande renvoie les lignes brutes du journal. Le mode `legacy` n'est pas journalisé.

## Notes

- Tous les appels LLM passent par la Responses API de Mistral via `OpenAIResponsesModel` + `OpenAIProvider(base_url='https://api.mistral.ai/v1')` (le `MistralModel` bundlé utilise chat completions).
- Le contenu des flux est traité comme donnée non fiable (anti prompt-injection dans le system prompt ; aucun outil n'exécute le contenu des articles).
- Secrets uniquement via env/Secret K8s (`.env` gitignoré).

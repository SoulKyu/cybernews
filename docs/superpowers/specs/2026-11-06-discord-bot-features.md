# Validation — Features bot Discord (whitelist tech + commandes) — 2026-11-06

État de départ : `main` @ `512f47c`, 135 tests. Webhook **write-only**, format DS-C texte, 1 replica,
`state.db` SQLite sur PVC RWO, `/metrics` + `/healthz` en interne. Aucun bot, aucun token bot.

Documents liés : `2026-11-06-thread-qa-roadmap.md` (Q&A en thread, parké), `2026-11-06-cybernews-feature-requests.md`
(FR-C budget, FR-F delivery, FR-G sécu, FR-I ops encore ouverts).

---

## 0. La décision technique qui conditionne tout

Trois faits à poser avant de parler features, parce qu'ils changent l'architecture :

1. **Enregistrer** une slash command = REST, `PUT /applications/{app_id}/guilds/{guild_id}/commands`
   avec `Authorization: Bot <token>`. Guild-scoped = propagation immédiate ; global = cache jusqu'à ~1 h.
   Pas besoin de gateway pour enregistrer.
2. **Recevoir** une invocation = `INTERACTION_CREATE`. Deux chemins **mutuellement exclusifs** :
   - *Interactions Endpoint URL* renseignée dans le Developer Portal → Discord POSTe en HTTPS sur cette URL
     et **n'envoie plus rien par la gateway** ;
   - URL non renseignée → les interactions arrivent **par la gateway**, si le bot a une connexion WSS active.
3. **Les application commands ne nécessitent aucun intent.** Un bot peut IDENTIFY avec `intents = 0`
   (`discord.Intents.none()`) et recevoir quand même `INTERACTION_CREATE`. L'intent privilégié
   **Message Content** n'est requis que pour lire du texte libre — c'est-à-dire *uniquement* pour le Q&A en thread (P2).

**Conséquence : gateway, `intents=0`.** Pas d'ingress, pas de TLS, pas de certificat, pas de vérification
Ed25519, **zéro surface entrante** sur un pod qui aujourd'hui n'a que du sortant. Le `DISCORD_PUBLIC_KEY`
mentionné dans la demande **n'est pas nécessaire** dans cette variante — il ne sert qu'au chemin HTTP.
Le webhook reste le poster (chemin critique `delivery → mark_seen → dead-letter` intact).

Détail de la comparaison en §3.

---

## 1. Candidats features (10)

Convention commune à tous les candidats : réponse **ephemeral** (`flags: 64`) par défaut,
`allowed_mentions: {parse: []}`, tout texte issu du LLM/flux/utilisateur passe par `md_escape`,
une ligne d'audit dans `bot_commands` pour chaque interaction (y compris les refus).

### F1 — `/watch` : whitelist technologique ⭐ (la demande)

| | |
|---|---|
| **Commandes** | `/watch add tech:<str> [kind:term\|prefix] [aliases:<csv>]`<br>`/watch remove tech:<str>`<br>`/watch list`<br>`/watch test text:<str>` (dry-run du matcher sur un titre collé) |
| **Comportement** | `add` : normalise, valide (3-64 car., pas de regex, pas de caractère de contrôle), refuse les doublons `(scope, norm, kind)`, cap `WHITELIST_MAX_ENTRIES`, avertit si le terme est ambigu (`go`, `node`, `rust`, `bash`…), suggère des alias connus. `list` : table monospace `pattern \| kind \| alias \| hits \| last_hit`. `test` : renvoie les tags qui matcheraient — **indispensable** pour diagnostiquer les faux négatifs sans attendre un cycle. |
| **Valeur CTI** | Centrale. Transforme une veille généraliste en veille *de périmètre* : « est-ce que ça me concerne » devient une donnée, pas une lecture humaine. Et elle sert deux fois : économie de tokens en amont (triage), priorisation de l'alerte en aval. |
| **Effort** | **M** (~110 LoC matcher + ~140 store + wiring triage/report/discord + tests) |
| **Risques** | Faux négatifs (le texte RSS ne nomme pas toujours le produit : « Multiples vulnérabilités dans les produits Fortinet » ≠ « FortiOS ») ; faux positifs sur termes courts ; **risque majeur : étouffer un KEV parce que la techno n'est pas dans une liste tenue à la main** → voir §4, le mode strict est opt-in avec plancher KEV. |
| **Fichiers** | **nouveau** `watchlist.py` ; `store.py` (table + CRUD + compteur de hits) ; `triage.py` (`score_item`, `ScoredItem.watch_tags`) ; `pipeline.py` (charge les règles, mode strict, bump des hits) ; `report.py` (`Vulnerability.watch_tags`, section markdown) ; `discord.py` (marqueur 🎯, `_is_hot`) ; `config.py` ; goldens |
| **Schéma** | table `tech_whitelist` (§3.4) |

### F2 — `/feed list` + `/feed pause|resume`

| | |
|---|---|
| **Commandes** | `/feed list` · `/feed pause name:<feed> duration:<1h\|6h\|24h\|7d>` · `/feed resume name:<feed>` |
| **Comportement** | `list` : nom, dernier succès, échecs consécutifs, en pause jusqu'à, backoff actif, nb d'items vus. `pause` : écrit `feed_state.paused_until` (colonne **nouvelle**, voir risques) ; `process_feed` saute le flux. |
| **Valeur CTI** | Levier opérationnel réel : un flux qui déraille (changement de format, spam éditorial) se coupe en 5 s sans redéploiement, et le pod ne brûle plus de tokens dessus. `list` rend visible un flux mort à quelqu'un qui n'a pas Grafana. |
| **Effort** | **S** (lecture `feed_state` existante) |
| **Risques** | Ne **pas** réutiliser `disabled_until` : c'est le backoff automatique, les confondre fait qu'un flux en panne apparaît « mis en pause par un humain » et qu'une pause humaine ressemble à une panne (faux négatif d'alerte flux mort). Second piège : `store.feed_state_update()` utilise le sentinel « None = garder la valeur courante », **il est donc incapable d'écrire un NULL** → `resume` exige un `store.feed_resume(feed)` dédié (`SET paused_until = NULL`). Pause sans expiration = veille arrêtée et oubliée → `duration` obligatoire. |
| **Fichiers** | `store.py`, `pipeline.py` (garde avant fetch), `bot/handlers.py` |
| **Schéma** | `ALTER TABLE feed_state ADD COLUMN paused_until TEXT` (additif, garde `PRAGMA table_info`) |

### F3 — `/cve <id>` : lookup déterministe, **0 token**

| | |
|---|---|
| **Commandes** | `/cve id:<CVE-YYYY-NNNN>` |
| **Comportement** | Lit `kev_cache` + `epss_cache` + `report_items` : KEV oui/non (+ date d'échéance, action requise), score EPSS, match whitelist, et la liste des rapports qui l'ont mentionnée (flux, date, chemin). Aucun appel LLM, aucun appel réseau. |
| **Valeur CTI** | Le réflexe quotidien d'un analyste (« cette CVE, elle est KEV ? on l'a déjà vue ? »), instantané, gratuit. Meilleur ratio valeur/coût du lot avec F8. |
| **Effort** | **S** (~50 LoC de SQL + rendu) |
| **Risques** | Un cache EPSS expiré (TTL 24 h) renvoie « inconnu » alors que le score existe → afficher explicitement l'âge de la donnée plutôt que de déclencher un fetch dans l'interaction (sinon il faut defer + gérer le timeout). |
| **Fichiers** | `store.py` (2 getters), `bot/handlers.py` |
| **Schéma** | aucun |

### F4 — `/report latest|search`

| | |
|---|---|
| **Commandes** | `/report latest [feed:<str>] [n:<1-5>]` · `/report search query:<CVE ou mot-clé>` |
| **Comportement** | `latest` : les N derniers rapports (flux, période, nb de CVE, verdicts reviewers, tokens). `search` : `report_items` sur `key LIKE 'cve:…'` ou `title LIKE`, groupé par rapport. Rendu inline compact, **sans pièce jointe** en MVP. |
| **Valeur CTI** | Les rapports `.md`/`.json`/`.stix.json` vivent sur un PVC que personne ne peut lire ; l'historique Discord est aujourd'hui la seule UI et elle n'est pas requêtable. Rend l'archive accessible. |
| **Effort** | **S** sans pièce jointe (le squelette lecture est partagé avec F3/F8), **M** avec upload du `.md` |
| **Risques** | Upload du rapport complet dans un salon = exposition de tout le contenu (y compris IoC et avis reviewers) à tous les membres du salon → reporté, à arbitrer (§7). Pas de FTS5 : `LIKE` suffit à cette volumétrie, ne pas construire d'index. |
| **Fichiers** | `store.py`, `bot/handlers.py` |
| **Schéma** | aucun |

### F5 — `/stats`

| | |
|---|---|
| **Commandes** | `/stats [days:<1-30>]` |
| **Comportement** | Agrège `runs` (cycles, taux d'échec, **tokens → coût estimé**), `reports`, `feed_state`, `meta.kev_count`/`kev_fetched_at`, `meta.discord_fail_streak`, nb d'entrées whitelist + entrées à 0 hit. |
| **Valeur CTI / FinOps** | Toute la donnée existe déjà en base et n'est exposée nulle part de lisible. Met le coût LLM sous les yeux de la personne qui décide — c'est le levier FinOps le moins cher du backlog. Valide aussi la plomberie du bot sans aucun risque d'écriture. |
| **Effort** | **S** (~40 LoC, requêtes d'agrégat) |
| **Risques** | Le coût € suppose un prix par modèle en config → le mettre en `values.yaml` (`pricing.<model>.perMTok`) et afficher « tokens » seuls si absent, plutôt qu'un chiffre faux. |
| **Fichiers** | `store.py`, `bot/handlers.py`, `config.py` |
| **Schéma** | aucun |

### F6 — `/snooze` (ex-`/ack`)

| | |
|---|---|
| **Commandes** | `/snooze cve:<id> days:<1-90> [reason:<str>]` · `/snooze list` · `/snooze clear cve:<id>` |
| **Comportement** | Table `muted_cves` consultée dans `compute_changes()` et dans le rendu DS-C : la CVE sort des alertes mais **reste dans le rapport** (section « mises en sourdine »). **Auto-réveil** si la CVE passe KEV ou `exploited_in_wild` après la mise en sourdine. |
| **Valeur CTI** | Le bruit réel n'est pas la redite d'un même article (déjà dédupliqué par `item_hash` + dédup cross-feeds) mais la **même CVE réapparaissant via un autre article/flux à un cycle ultérieur**. C'est exactement le trou que ça bouche. |
| **Effort** | **S-M** |
| **Risques** | Une CVE étouffée dont la criticité monte = incident. L'auto-réveil n'est pas optionnel, c'est la condition pour que la feature soit acceptable. |
| **Fichiers** | `store.py`, `pipeline.py` (`compute_changes`), `discord.py`, `bot/handlers.py` |
| **Schéma** | `muted_cves(cve PK, until, reason, muted_by, muted_at, woke_at)` |

### F7 — `/config show` (et **pas** `/threshold set`)

| | |
|---|---|
| **Commandes** | `/config show` |
| **Comportement** | Affiche les réglages effectifs non secrets (seuil digest, intervalle de poll, modèles, format, mode whitelist, quotas), avec l'origine (défaut / env / Helm). |
| **Valeur CTI** | Faible mais quasi gratuit, et supprime le « c'est quoi la config déployée ? » |
| **Effort** | **S** |
| **Risques** | Ne jamais rendre un champ secret — construire une allowlist explicite de champs, pas un `model_dump()` filtré par heuristique. |
| **Fichiers** | `bot/handlers.py` |
| **Schéma** | aucun |

### F8 — `/ask <cve> <question>` (P2, avec le Q&A thread)

| | |
|---|---|
| **Commandes** | `/ask cve:<id> question:<str>` |
| **Comportement** | `defer()` puis `qa.py` (agent pydantic-ai **sans outil**), contexte = le rapport JSON correspondant, réponse en followup chunkée ≤ 2000 unités UTF-16, politique défensive niveau TTP (identique au Q&A thread). |
| **Valeur CTI** | Haute, et c'est la **couverture de risque** du Q&A thread : `/ask` n'exige **aucun intent privilégié**. Si Message Content est refusé (politique, ou refus d'activer un intent privilégié), `/ask` livre 80 % de la valeur. |
| **Effort** | **M** (mais ~70 % partagé avec P2 : `qa.py`, prompt, quotas, anti-injection) |
| **Risques** | Chaque invocation = un appel LLM facturé, déclenchable par tout membre autorisé → quotas durs obligatoires (`QA_MAX_QUESTIONS_PER_MIN`, budget tokens/jour) ; **à livrer après FR-C** (budget de coût, toujours ouvert). Latence 2-20 s → defer immédiat impératif. |
| **Fichiers** | **nouveau** `qa.py` ; `bot/handlers.py`, `config.py`, `store.py` (quotas) |
| **Schéma** | `qa_usage(day, tokens, questions)` |

### F9 — `/run now` / `/digest now` — **à ne pas construire maintenant**

Forcer un cycle. Deux blocages dirimants : (a) `run_once()` **n'est pas réentrant** — il partage `store`,
`pending`, la logique `mark_seen`/dead-letter ; deux exécutions concurrentes = double post et état incohérent ;
(b) aucun garde-fou de coût (FR-C ouvert) → `/run` spammé = facture LLM ouverte. Exigerait un verrou
process + cooldown + budget. **Reporté après FR-C.**

### F10 — Q&A auto en thread — P2, voir roadmap parkée

Inchangé par rapport à `2026-11-06-thread-qa-roadmap.md`. Seul ajustement : la plomberie gateway
(connexion, reconnexion, cycle de vie dans `watch()`, métriques) est construite par le MVP et réutilisée telle quelle.

---

## 2. Validation : le premier PR bot

### Classement valeur/effort

| Rang | Feature | Valeur | Effort | Pourquoi là |
|---|---|---|---|---|
| 1 | **F5 `/stats`** | 4/5 | S | Donnée déjà en base, lecture seule, valide la gateway sans risque |
| 2 | **F3 `/cve`** | 4/5 | S | 0 token, réflexe quotidien, réutilise les caches KEV/EPSS |
| 3 | **F1 `/watch`** | 5/5 | M | La demande ; seule feature qui touche le pipeline |
| 4 | **F2 `/feed list\|pause`** | 3/5 | S | Levier ops, réutilise `feed_state` |
| 5 | **F4 `/report latest\|search`** | 4/5 | S* | *S une fois le squelette lecture de F3/F5 en place, sans pièce jointe |

**MVP retenu = F1 + F2 + F3 + F4 + F5.** Cinq groupes de commandes, un seul module métier nouveau
(`watchlist.py`), trois tables nouvelles, une colonne ajoutée, **aucun appel LLM déclenchable depuis Discord**.
Ce dernier point est le critère de cohérence du PR : le MVP est *lecture + configuration*, le coût LLM
reste piloté par le pipeline. Tout ce qui dépense des tokens sur commande (F8, F9) attend FR-C.

Hors MVP : **F6 `/snooze`** (valeur réelle mais l'auto-réveil est du code pipeline supplémentaire — PR suivant),
**F7 `/config show`** (gratuit, à glisser si le PR reste sous ~1300 LoC).

### Découpage recommandé (2 PR, pas 1)

Le MVP tel quel fait ~1300 LoC avec les tests et mélange deux risques indépendants : *modifier le scoring du
pipeline* et *ouvrir une connexion gateway*. À découper :

- **PR-A — moteur whitelist, sans Discord.** `watchlist.py` + table + wiring `triage`/`pipeline`/`report`/`discord`
  + goldens, alimenté par `values.yaml` (`whitelist:`) et une commande CLI `cybernews-agent watch add|list|test`.
  Testable à fond, déployable seul, valeur immédiate.
- **PR-B — bot gateway + les 5 groupes de commandes.** Aucune modification du pipeline.

Chacun est indépendamment utile et revertable. PR-A est de toute façon un prérequis de `/watch`.

### Rejets explicites

| Rejeté | Raison |
|---|---|
| **`/feed add url:…`** | Casse le GitOps : les flux viennent de la ConfigMap (`values.yaml`), source de vérité versionnée. Un flux ajouté en SQLite est un drift invisible, perdu au prochain redéploiement d'un cluster neuf, et non revu. Ajouter un flux est un acte rare et relecturable → une PR. Second motif, indépendant : **on n'accepte jamais une URL en option de commande** (une personne y collera un webhook ou une URL à credentials, dans un salon, en clair). La frontière retenue : **config en Git, état opérationnel en SQLite** — d'où `/feed pause` accepté et `/feed add` refusé. |
| **`/threshold set`, `/severity set`** | Même motif : `digest_score_threshold` pilote l'économie du pipeline. Modifiable depuis Discord = comportement non reproductible, non audité en Git, et divergence entre clusters. `/config show` couvre le besoin réel (« c'est quoi la valeur déployée »). |
| **`/source list`** | Doublon de `/feed list`. |
| **`/pause` / `/resume` globaux** | Chevauchent `/feed pause` à 90 %. Un arrêt global se fait par `kubectl scale --replicas=0` ou `POLL_INTERVAL_S`, et une veille CTI mise en pause et oubliée est un risque pire que le bruit qu'elle évite. |
| **`/run now`** | Non réentrant + pas de budget (F9). |
| **Endpoint HTTP d'interactions** | Ingress public, TLS, Ed25519, surface entrante — pour zéro gain à ce stade (§3.1). |
| **`kind:regex` dans la whitelist** | Regex fournie par un utilisateur = ReDoS dans la boucle de triage, et `re` Python n'a pas de timeout. `term` + `prefix` + alias couvrent le besoin. À reconsidérer seulement avec `google-re2`. |
| **Autocomplétion Discord sur les options** | Chaque frappe = une interaction à ACK en < 3 s depuis le pod. Coût de complexité réel pour du confort. Plus tard, et seulement sur `/feed name:` (liste statique courte). |
| **Boutons / select menus sur les alertes** | Le webhook n'appartient pas à l'application : les composants interactifs d'un webhook tiers ne routent pas vers notre app (seuls les boutons-liens, style 5, fonctionnent — déjà présents). Faire cliquable un bouton « ack » impose de **migrer le poster du webhook vers le bot** (option B de la roadmap), donc de réécrire le chemin critique de livraison. Pas dans ce lot. |

---

## 3. Architecture du MVP

### 3.1 Gateway vs endpoint HTTP d'interactions

| Critère | **Gateway bot, `intents=0`** ⭐ | Endpoint HTTP d'interactions |
|---|---|---|
| Réseau | **Sortant seul** : `wss://gateway.discord.gg:443` + `https://discord.com/api/v10` | **Entrant** : ingress public + TLS + DNS |
| Auth entrante | Néant (session WSS authentifiée par le token) | Ed25519 obligatoire sur `X-Signature-Ed25519` / `X-Signature-Timestamp` (signature de `timestamp + raw_body`), dep PyNaCl, + `DISCORD_PUBLIC_KEY` |
| Intent privilégié | Aucun | Aucun |
| ACK < 3 s | Oui (process déjà chaud) | Oui, mais le pod doit être joignable depuis Internet 24/7 — même contrainte de disponibilité, surface en plus |
| Surface d'attaque | Inchangée | Nouvelle, exposée Internet, sur le pod qui détient `MISTRAL_API_KEY` et le webhook |
| Réutilisable pour le Q&A thread (P2) | **Oui, c'est la même connexion** | Non — un endpoint HTTP ne reçoit pas `MESSAGE_CREATE`, il faudrait *aussi* la gateway |
| Quand il gagne | — | Si la veille passait en CronJob (pas de process long), ou si le sortant WSS est interdit par politique |

**Décision : gateway.** L'argument décisif n'est pas la sécurité (les deux sont sécurisables) mais le
non-doublon : la roadmap Q&A thread **exige déjà** une connexion gateway. Construire un serveur
d'interactions HTTP, c'est écrire du code à jeter dans deux milestones.

Piège à connaître si la variante HTTP revient un jour : à l'enregistrement de l'URL, Discord envoie un
PING (type 1) **et** une requête à signature volontairement invalide ; l'endpoint doit répondre `{"type":1}`
au premier et **401** au second, sinon l'URL est refusée.

### 3.2 Où ça tourne

Même pod, même process, même boucle asyncio (PVC RWO ⇒ 1 replica, non négociable).

```
watcher.watch(settings)
└─ asyncio.gather(
     _poll_loop(settings),                       # existant, inchangé
     _bot_loop(settings) if settings.discord_bot_token else _noop(),
     return_exceptions=True,                     # une panne gateway ne tue pas la veille
   )
```

- `_bot_loop` : `discord.Client(intents=discord.Intents.none())` + `app_commands.CommandTree`,
  `await client.start(token)` (**pas** `client.run()`, qui s'approprie la boucle), reconnexion déléguée
  à discord.py, et enveloppe `try/except` + backoff qui **log et relance** sans jamais propager.
- Enregistrement des commandes au `on_ready` : `tree.sync(guild=Object(id=DISCORD_GUILD_ID))`
  (= bulk `PUT` guild-scoped, propagation immédiate, idempotent). **Aucune commande globale.**
- `livenessProbe` reste sur `/healthz` (heartbeat du poll) : **une panne Discord ne doit pas redémarrer
  le pod** et interrompre la veille RSS. Santé gateway = métrique + alerte, pas probe.
- CLI `cybernews-agent bot` pour debug local (bot seul, sans poll).
- Dépendance : `discord.py>=2.4` (tire `aiohttp`). Réécrire IDENTIFY/heartbeat/RESUME/détection de
  connexion zombie à la main est un piège classique pour ~200 LoC d'économie apparente — non.
- `/metrics` reste strictement interne (Service ClusterIP, pas d'ingress).

**Latence et ACK.** Les handlers du MVP sont du SQL (< 100 ms) → réponse directe (type 4), pas de defer :
un defer coûte un aller-retour et affiche « réfléchit… » pour rien. Règle : **defer (type 5) seulement si
appel LLM ou réseau** — donc à partir de F8. Corollaire : aucun handler MVP ne doit faire d'I/O réseau.

**SQLite.** `PRAGMA journal_mode=WAL` + `busy_timeout=5000` à l'ouverture. Même process et même thread,
donc pas de contention aujourd'hui ; c'est la préparation du cas réel suivant (un `kubectl exec` qui lit
`state.db` pendant que le pod écrit) et c'est gratuit. Les appels `sqlite3` restent bloquants pour la boucle :
acceptable à l'échelle ms, mais c'est précisément pour ça qu'aucun handler ne doit scanner le PVC.

### 3.3 Sécurité

Gardes **dans cet ordre**, et toute sortie non-`ok` est auditée :

1. `interaction.guild_id == DISCORD_GUILD_ID` (sinon refus) — un DM ou une autre guilde est rejeté sans traitement.
2. Commandes en écriture (`/watch add|remove`, `/feed pause|resume`) : `channel_id ∈ DISCORD_ADMIN_CHANNEL_IDS`
   (**vide = écritures désactivées**, défaut sûr, cohérent avec `DISCORD_QA_CHANNEL_IDS` de la roadmap).
3. Autorisation **double** :
   - côté Discord, `default_member_permissions = "32"` (MANAGE_GUILD) posé à l'enregistrement — filtre
     l'UI et bloque l'appel ;
   - côté serveur, re-vérification `interaction.user.guild_permissions.manage_guild`, **parce qu'un
     admin de guilde peut surcharger les permissions d'une commande** depuis l'UI Intégrations. Ne jamais
     faire confiance au filtre client.
   - optionnel et cumulatif : `DISCORD_ADMIN_USER_IDS` / `DISCORD_ADMIN_ROLE_IDS`.
4. Anti-abus : cooldown par utilisateur (`BOT_COMMAND_COOLDOWN_S=3`) + plafond global
   (`BOT_MAX_COMMANDS_PER_MIN=20`), en mémoire (suffisant : 1 replica).
5. Idempotence : `bot_commands.interaction_id UNIQUE` — un retry Discord ne rejoue pas une écriture.
6. Validation d'entrée : `pattern` 3-64 caractères imprimables, pas de caractère de contrôle, pas de regex,
   cap `WHITELIST_MAX_ENTRIES=200` (borne aussi le coût du matching), `days`/`duration` en choix énumérés.
7. **Aucune option de commande n'accepte une URL, un token ou un secret.** Règle dure (cf. rejet de `/feed add`).
8. Sortie : `md_escape` systématique, `AllowedMentions.none()`, ephemeral par défaut.
9. Secrets : `DISCORD_BOT_TOKEN` **séparé** du webhook, `optional: true` sur le `secretKeyRef`
   (absent = comportement actuel à l'identique). `DISCORD_PUBLIC_KEY` : **inutile** (gateway).
10. Invitation avec **`permissions=0`** : répondre à une interaction ne requiert aucune permission de salon.
    `https://discord.com/oauth2/authorize?client_id=<APP_ID>&scope=bot+applications.commands&permissions=0`
    Les permissions d'écriture (Send Messages in Threads, Read Message History) ne seront nécessaires qu'en P2.
11. Logs : `logging.getLogger('discord').setLevel(WARNING)` (comme `httpx`, dont les logs INFO fuitent
    l'URL du webhook). Ne jamais logger le contenu des messages d'autres personnes.

### 3.4 Schéma `state.db` (v3, additif)

Introduire `meta.schema_version` et un `_migrate()` versionné — le `_migrate()` actuel est un hack qui
`DROP TABLE report_items`. Les nouvelles tables sont créées par `CREATE TABLE IF NOT EXISTS`, la seule
modification d'une table existante est un `ALTER … ADD COLUMN` protégé par `PRAGMA table_info`.

```sql
CREATE TABLE IF NOT EXISTS tech_whitelist (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL DEFAULT 'global',  -- 'global' | guild_id (multi-guilde plus tard)
    pattern     TEXT NOT NULL,                   -- saisie brute, affichée telle quelle
    norm        TEXT NOT NULL,                   -- normalisée : clé de match et d'unicité
    kind        TEXT NOT NULL DEFAULT 'term',    -- 'term' | 'prefix'
    aliases     TEXT NOT NULL DEFAULT '',        -- CSV normalisé
    source      TEXT NOT NULL DEFAULT 'bot',     -- 'bot' | 'values' (seed GitOps, cf. §7 Q8)
    added_by    TEXT NOT NULL,                   -- discord user id, ou 'helm'
    added_at    TEXT NOT NULL,
    hits        INTEGER NOT NULL DEFAULT 0,      -- purge des entrées mortes
    last_hit    TEXT,
    UNIQUE (scope, norm, kind)
);

CREATE TABLE IF NOT EXISTS bot_commands (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    interaction_id TEXT NOT NULL UNIQUE,         -- idempotence sur retry Discord
    command        TEXT NOT NULL,
    options        TEXT NOT NULL DEFAULT '{}',   -- JSON, jamais de secret (garanti par la garde 7)
    guild_id       TEXT, channel_id TEXT, user_id TEXT,
    status         TEXT NOT NULL,                -- ok | denied | error
    error          TEXT,
    created_at     TEXT NOT NULL
);

-- F6, PR suivant
CREATE TABLE IF NOT EXISTS muted_cves (
    cve TEXT PRIMARY KEY, until TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
    muted_by TEXT NOT NULL, muted_at TEXT NOT NULL, woke_at TEXT
);

ALTER TABLE feed_state ADD COLUMN paused_until TEXT;  -- F2, distinct de disabled_until (backoff)
```

Rétention : purge `bot_commands` > 90 j à l'ouverture (sinon l'audit grossit indéfiniment sur un PVC de 1 Gi).

### 3.5 Clés de configuration

```
DISCORD_BOT_TOKEN            (secret, optionnel — absent = aucun bot, comportement actuel)
DISCORD_GUILD_ID             (str, requis si token présent)
DISCORD_ADMIN_CHANNEL_IDS    (csv, défaut vide = écritures désactivées)
DISCORD_ADMIN_USER_IDS       (csv, optionnel)
DISCORD_ADMIN_ROLE_IDS       (csv, optionnel)
BOT_COMMAND_COOLDOWN_S       (int, 3)
BOT_MAX_COMMANDS_PER_MIN     (int, 20)

WHITELIST_ENABLED            (bool, true)
WHITELIST_MODE               ('boost' | 'strict', défaut 'boost')
WHITELIST_SCORE_BONUS        (float, 80.0)
WHITELIST_MAX_ENTRIES        (int, 200)
WHITELIST_STRICT_EXEMPT_KEV  (bool, true)      -- plancher de sécurité du mode strict
DISCORD_WATCH_WEBHOOK_URL    (secret, optionnel — salon « périmètre » dédié)
```

Même style que l'existant : champs `pydantic-settings` snake_case, `NoDecode` + validateur `_split_csv`
pour les listes (réutiliser celui de `reviewer_models`), validateur d'énumération pour `whitelist_mode`
(sur le modèle de `_check_format`).

### 3.6 Helm

**Pas d'Ingress, pas de port nouveau, pas de Service nouveau** — c'est le bénéfice direct du choix gateway.

- `deployment.yaml` : env `DISCORD_BOT_TOKEN` via `secretKeyRef` + `optional: true` ; `DISCORD_GUILD_ID`,
  `DISCORD_ADMIN_CHANNEL_IDS`, `WHITELIST_*` depuis `values.yaml`.
- `secret.yaml` : `keys.discordBotToken: DISCORD_BOT_TOKEN`, rendu conditionnel comme le webhook.
- `values.yaml` : bloc `bot: { guildId, adminChannelIds, adminUserIds }` + bloc
  `whitelist: { enabled, mode, scoreBonus, maxEntries, strictExemptKev, seed: [] }`.
- `configmap.yaml` : inchangé (les flux restent en Git — cf. rejet de `/feed add`).
- Métriques : `cybernews_bot_connected` (Gauge 0/1), `cybernews_bot_commands_total{command,status}`,
  `cybernews_gateway_disconnects_total`, `cybernews_whitelist_hits_total{tech}`,
  `cybernews_whitelist_filtered_total` (items écartés en mode strict).
- NetworkPolicy egress (FR-G, ouvert) : il faudra autoriser 443 vers `discord.com` **et**
  `gateway.discord.gg`. Les IP Discord ne sont pas stables → CNI DNS-aware (Cilium `toFQDNs`) ou
  autorisation 443 large. À trancher quand FR-G sera traité.
- `tests/test_helm.py` : assertions sur `optional: true` du token, absence d'Ingress, env whitelist présents,
  et toujours `args: ["watch"]` / `replicas: 1` / `strategy: Recreate`.

---

## 4. Intégration de la whitelist dans le pipeline

### 4.1 Principe : amplificateur et routeur, pas bouton mute

La demande dit « n'alerter que sur les CVE touchant les technos whitelistées ». C'est livrable, mais la
version naïve est un piège : une whitelist tenue à la main **ratera** des produits (nom commercial absent
du titre RSS, dépendance transitive, composant renommé), et un KEV exploité dans la nature étouffé parce
que « Fortinet » n'était pas dans la liste est un incident, pas un gain de signal.

D'où deux modes et un plancher :

| Mode | Comportement | Défaut |
|---|---|---|
| **`boost`** | Un match ajoute `WHITELIST_SCORE_BONUS` au score de triage → l'item passe au-dessus de `digest_score_threshold` et est **toujours** analysé. Rien n'est supprimé. Le rapport et le message marquent les CVE du périmètre. | ✅ |
| **`strict`** | Seuls les items matchés sont analysés par le LLM. Les autres **basculent en digest** (visibles, non analysés — jamais supprimés silencieusement). Si `WHITELIST_STRICT_EXEMPT_KEV=true` (défaut), un item KEV / `exploited_in_wild` passe quand même : **plancher non négociable par défaut**. Si aucun item ne matche → `process_feed` retourne `None` (aucun rapport, aucun token dépensé). | opt-in |

Commencer en `boost`, laisser tourner une semaine, lire `/watch list` (colonne `hits`) et
`cybernews_whitelist_filtered_total` *avant* de basculer en `strict`. C'est la seule façon de mesurer
ce que `strict` aurait fait taire.

### 4.2 Deux points de match, deux qualités de donnée

| Étage | Donnée disponible | Usage | Limite |
|---|---|---|---|
| **Pré-LLM** — `triage.score_item()` | `item.title + item.summary` (texte RSS brut) | Bonus de score / filtre strict. Décide la dépense de tokens. | Aucun produit structuré, pas de CPE → faux négatifs |
| **Post-LLM** — après `review_and_fix` + `enrich_report` | `Vulnerability.affected` + `description` + `identifier` | Marquage `watch_tags`, routage, rendu, compteur `hits` | `affected` est une **affirmation du LLM**, pas un fait — même critique que `exploited_in_wild` dans FR-A : utile pour l'affichage et la priorisation, **jamais** pour supprimer une alerte |

Conséquence directe : le post-LLM **n'enlève jamais rien**, il ne fait qu'ajouter du signal. Toute décision
de non-dépense est prise au pré-LLM, sur du texte de source.

### 4.3 Points de code précis

**`triage.py`**

```python
@dataclass
class ScoredItem:
    ...
    watch_tags: list[str] = field(default_factory=list)

def score_item(item, feed, kev_set, epss, cves, *, rules: list[CompiledRule] = ()) -> ScoredItem:
    ...
    score *= feed.weight
    tags = match_text(f'{item.title} {item.summary}', rules)
    if tags:
        score += bonus          # APRÈS la multiplication par feed.weight
        reasons.append('périmètre: ' + ', '.join(tags[:3]))
```

⚠️ Le bonus s'applique **après** `score *= feed.weight`, sinon un match sur un flux à faible poids est
dégradé — or l'appartenance au périmètre ne dépend pas de la qualité du flux. Avec `bonus=80` et
`digest_score_threshold=30`, un match franchit le seuil quel que soit le poids.

**`pipeline.py` (`process_feed`)**

1. Charger les règles une fois par run (`run_ctx['watch_rules'] = compile_rules(store.watchlist())`) —
   pas une fois par item.
2. Passer `rules=` à `score_item`.
3. Mode `strict`, après `rank()` :
   ```python
   if settings.whitelist_mode == 'strict' and rules:
       keep = [s for s in ranked if s.watch_tags
               or (settings.whitelist_strict_exempt_kev and _kev_or_itw(s, kev_set))]
       digest = [s for s in ranked if s not in keep]
       if not keep:
           M.WHITELIST_FILTERED.inc(len(ranked))
           return None            # aucun rapport, aucun token : c'est le but du mode strict
       top = keep[: settings.max_items_per_feed]
   ```
   Note : le repli existant « si `top` est vide, analyser quand même le meilleur item » doit être
   **désactivé en strict** — sinon on paie un LLM sur un item hors périmètre, exactement ce qu'on voulait éviter.
4. Après `enrich_report` : `tags_by_cve = match_report(report, rules)` → `v.watch_tags`,
   `report.watch_tags = sorted(union)`, puis `store.watchlist_bump(rule_ids)` (hits + `last_hit`).

**`report.py`** — `Vulnerability.watch_tags: list[str] = Field(default_factory=list)` et
`FeedReport.watch_tags` (défaut vide ⇒ les JSON existants se relisent sans migration). Section markdown
« ## 🎯 Périmètre surveillé » listant CVE → tags, rendue uniquement si non vide.

**`discord.py` (DS-C)**

- `_is_hot(v)` ⟵ `or bool(v.watch_tags)` : une CVE du périmètre obtient un bloc détaillé même en `medium`.
  C'est la traduction concrète du « n'alerte-moi que sur ma stack » dans le format de message.
- Tri des blocs chauds : **périmètre d'abord**, puis sévérité. Le cap de 3 blocs reste (lisibilité).
- Marqueur `🎯` + tags dans la première ligne du bloc chaud : `🆕 🔴 **CVE-2026-1234** · 🎯 kubernetes`.
- En-tête : `· 🎯 N sur votre périmètre` quand `report.watch_tags` est non vide.
- Routage optionnel `DISCORD_WATCH_WEBHOOK_URL` : si défini **et** `report.watch_tags` non vide, repost
  dans le salon « périmètre ». ⚠️ Cette seconde livraison est **best-effort et ne doit pas peser dans le
  `delivery`** qui pilote `mark_seen` — sinon un salon secondaire cassé fait re-brûler des tokens LLM à
  chaque cycle. Contrat : `notify_reports` garde une valeur de retour par rapport, fondée sur le salon principal seul.
- Impact goldens : `tests/golden/report.discord.txt` et `report.md` à régénérer. **Exigence de test :
  whitelist vide ⇒ sortie identique à l'octet près à aujourd'hui.**

### 4.4 Spécification du matcher (`watchlist.py`)

```python
def normalize(s: str) -> str
# NFKD → suppression des diacritiques → lower → [^a-z0-9]+ → ' ' → strip
# 'Kube-APIServer' → 'kube apiserver' ; 'Fortinet FortiOS 7.4' → 'fortinet fortios 7 4'

@dataclass(frozen=True)
class CompiledRule:
    id: int; tag: str; kind: str; regex: re.Pattern

def compile_rules(rows: Iterable[dict]) -> list[CompiledRule]
def match_text(text: str, rules: Iterable[CompiledRule]) -> list[str]        # tags dédupliqués, ordre stable
def match_report(report: FeedReport, rules) -> dict[str, list[str]]          # identifier -> tags
```

Construction du regex, sur texte **normalisé** des deux côtés :

| `kind` | Motif | Sémantique | Exemple |
|---|---|---|---|
| `term` | `(?<![a-z0-9])<norm>(?![a-z0-9])` | frontière de token des deux côtés | `kubernetes` ✅ `Kubernetes 1.31` · ❌ `kubernetesx` |
| `prefix` | `(?<![a-z0-9])<norm>` | frontière à gauche seulement — le cas vendeur | `forti` ✅ `FortiOS`, `FortiGate`, `FortiManager` |

- Les espaces internes du motif deviennent `[\s]+` (robuste à `kube apiserver` / `kube-apiserver`).
- Les alias sont OR-és dans le même regex, avec la même sémantique de `kind`.
- Pas de `kind='regex'` (ReDoS, cf. rejets).
- Coût : ≤ 200 règles × ~40 items/run = ~8 000 `search()` sur des chaînes courtes, sous la milliseconde cumulée.
  Pas d'index, pas de cache à construire.
- **Alias : fournis par la personne, pas devinés.** Un dictionnaire `SUGGESTED_ALIASES` d'une quinzaine
  d'entrées (`kubernetes → k8s, kube-apiserver, kubelet, containerd` ; `vmware → esxi, vcenter, vsphere` ;
  `fortinet → fortios, fortigate, fortiproxy`…) sert **uniquement à proposer** des alias dans la réponse
  de `/watch add` (« 💡 ajoute aussi : k8s, kubelet »). Maintenir une base d'alias vendeurs complète est
  un projet à part — ne pas le commencer ici.
- **Garde faux positifs** : longueur normalisée ≥ 3, et avertissement explicite dans la réponse pour un
  ensemble `AMBIGUOUS_TERMS` (`go`, `node`, `rust`, `bash`, `curl`, `git`, `ruby`…) qui matchent de la prose.
- Normalisation ASCII : perte volontaire sur les alphabets non latins. Les flux CTI visés (CERT-FR,
  BleepingComputer, HackerNews) sont latins. Limite assumée, à documenter.

### 4.5 Rendu `/watch list`

Bloc code monospace via `_md_table` (déjà dans `discord.py`), ephemeral :

```
| TECHNO           | KIND   | ALIAS                  | HITS | DERNIER    |
|------------------|--------|------------------------|------|------------|
| kubernetes       | term   | k8s, kube-apiserver    |   12 | 2026-11-05 |
| forti            | prefix | -                      |    3 | 2026-10-28 |
| grafana          | term   | -                      |    0 | -          |
```

`hits = 0` depuis l'ajout est l'information utile : soit la techno est tranquille, soit le motif est mauvais
→ `/watch test` pour trancher.

---

## 5. Articulation avec la roadmap Q&A thread

Un seul `DISCORD_BOT_TOKEN`, une seule application Discord, **une seule connexion gateway**, un seul
`discord.Client`. Le MVP construit le socle ; P2 ajoute des gestionnaires d'événements dessus.

| Élément | MVP (ce lot) | P2 (Q&A thread) |
|---|---|---|
| App Discord / token | créée, invitée `permissions=0` | mêmes ; permissions à élargir (Send Messages in Threads, Read Message History, Create Public Threads) |
| Intents | `0` — **aucun réglage privilégié** | `guilds + guild_messages + message_content` (privilégié, à activer au Portal) |
| `bot/client.py` | client, CommandTree, sync guild, reconnexion, métriques | `+ on_message`, `+ on_thread_create`, réconciliation des threads actifs |
| Store | v3 : `tech_whitelist`, `bot_commands`, `feed_state.paused_until` | v4 : `thread_sessions` (+ `qa_usage`) |
| `discord_messages` (P1 roadmap) | **à livrer ici** : `_post_with_retry` renvoie déjà `?wait=true`, exposer le `message_id` ≈ 10 LoC (`DeliveryResult` avec `__bool__` pour garder `pipeline` intact) | prérequis consommé tel quel (`thread.id == message.id` → whitelist de thread par simple SELECT) |
| Agent Q&A `qa.py` | absent | créé, partagé par `/ask` (F8) et le Q&A thread |
| Quotas | cooldown/plafond de commandes | `QA_MAX_TURNS_PER_THREAD`, cooldown, budget tokens/jour |

**Ordre et raisons.**

1. **MVP d'abord**, parce qu'il ne dépend d'aucun intent privilégié : aucun blocage sur un réglage de
   Developer Portal ni sur l'arbitrage « acceptons-nous un intent privilégié ».
2. Le MVP **valide la plomberie gateway en production** (connexion, reconnexion, cycle de vie dans
   `watch()`, non-régression du poll) sur des commandes en lecture, donc sans risque. Le Q&A arrive sur
   une base déjà éprouvée.
3. Capturer `message_id` dans le MVP a un bénéfice immédiat (`/report latest` peut lier le message Discord)
   et supprime le P1 de la roadmap du chemin critique de P2.
4. **F8 `/ask` est la couverture de risque** du Q&A thread : s'il s'avère qu'on ne veut pas activer
   Message Content, `/ask` livre l'essentiel de la valeur sans intent privilégié. À livrer avec `qa.py`,
   après FR-C.
5. Non modifié par ce lot : le webhook reste le poster. Deux identités visibles (webhook qui poste, bot qui
   répond) — assumé, migration vers l'option B toujours possible plus tard sans toucher aux features.

---

## 6. Tests, migration, rollback

### 6.1 Règle de testabilité (décision d'architecture, pas de confort)

`bot/client.py` est un **adaptateur mince** ; toute la logique vit dans des fonctions pures testables sans
réseau ni gateway — même approche que `IncomingMessage` / `is_answerable()` de la roadmap :

```python
@dataclass(frozen=True)
class CmdContext:
    command: str; options: dict; interaction_id: str
    guild_id: str | None; channel_id: str | None; user_id: str
    user_roles: frozenset[str]; is_manager: bool

@dataclass(frozen=True)
class CmdReply:
    content: str; ephemeral: bool = True; status: str = 'ok'

async def handle(ctx: CmdContext, store: Store, settings: Settings) -> CmdReply
```

Les tests appellent `handle()` avec des `CmdContext` fabriqués. `discord.py` n'est importé que par
`client.py`, qui n'a aucune branche métier. Aucun test n'ouvre de socket.

### 6.2 Plan de test

| Cible | Test |
|---|---|
| `watchlist.normalize` / `match_text` | table-driven : accents (`Déni`), casse, `kube-apiserver` ↔ `kube apiserver`, frontières (`kubernetes` ∌ `kubernetesx`), `prefix` (`forti` ∈ `FortiOS`), alias, longueur < 3 refusée, termes ambigus signalés, 200 règles × 40 items sous un budget de temps |
| `match_report` | CVE matchée via `affected`, via `description`, aucune via `identifier` seul ; tags dédupliqués et ordre stable |
| Migration store | fixture d'une base **v2 réelle** (tables actuelles + données) → ouverture avec le nouveau `Store` → nouvelles tables présentes, `report_items`/`seen_items`/`kev_cache` **intacts**, `schema_version=3`, deuxième ouverture idempotente, `ALTER` de `feed_state` non rejouée |
| Gardes d'autorisation | table-driven : mauvaise guilde, DM, salon non allowlisté, `is_manager=False`, rate-limit, `interaction_id` dupliqué → `status='denied'` et **aucune écriture** en base |
| Handlers | `/watch add` (ok, doublon, cap atteint, motif invalide, suggestion d'alias), `/watch remove` (absent), `/watch list` (vide / peuplée), `/watch test`, `/cve` (KEV / non-KEV / EPSS périmé / inconnue), `/feed pause` + `resume` (vérifier que `paused_until` repasse bien à NULL — le sentinel de `feed_state_update` ne sait pas écrire NULL), `/stats`, `/report search` |
| Pipeline (intégration) | `TestModel` en analyste + fixture `feed.xml` + 2 règles : mode `boost` → ordre de `ranked` modifié et item matché analysé ; mode `strict` → non-matchés en digest, aucun rapport si zéro match, **item KEV passant malgré l'absence de match** (exemption) ; `watch_tags` présents sur le rapport |
| Non-régression format | **whitelist vide ⇒ `report.discord.txt` et `report.md` identiques à l'octet près** (goldens actuels conservés tels quels) ; nouveaux goldens dédiés au cas « avec périmètre » |
| REST | `respx` : exactement **un** `PUT /applications/{id}/guilds/{gid}/commands`, payload de commandes conforme (noms, options, `default_member_permissions="32"`), **aucun** appel aux commandes globales |
| Helm | token `optional: true`, **absence d'`Ingress`**, env whitelist rendus, invariants existants (`args: ["watch"]`, `replicas: 1`, `Recreate`) |
| *(uniquement si variante HTTP)* | paire Ed25519 à graine fixe (`nacl.signing.SigningKey(seed)`) : PING valide → `{"type":1}` ; corps altéré → 401 ; horodatage périmé (> 5 min) → 401 ; en-têtes absents → 401 ; signature valide d'une **autre** clé → 401 |

### 6.3 Migration

- DDL purement additif + `meta.schema_version` ; un seul `ALTER … ADD COLUMN` protégé par `PRAGMA table_info`.
- Nouveaux champs pydantic avec défaut vide ⇒ les rapports JSON existants se relisent sans conversion.
- Sans `DISCORD_BOT_TOKEN`, **comportement rigoureusement identique à aujourd'hui** (bot non démarré),
  et avec une whitelist vide, sortie Discord inchangée. C'est le filet de sécurité du déploiement.
- Déploiement : image → `helm upgrade` sans token (vérifier la non-régression de la veille sur un cycle)
  → ajouter le token au Secret → `rollout restart` → `/stats` comme canary du bot.

### 6.4 Rollback

- **Retirer `DISCORD_BOT_TOKEN`** du Secret + redémarrer : le bot ne démarre pas, le pipeline est intact.
- ⚠️ **Piège** : les commandes **restent enregistrées dans la guilde** et répondront « L'application
  n'a pas répondu » (timeout 3 s) à qui les invoque. Prévoir `cybernews-agent bot --unregister`
  (`PUT` guild commands avec un tableau vide) dès le MVP, et le documenter dans la procédure de rollback.
- Rollback d'image vers le tag précédent : les nouvelles tables sont ignorées par l'ancien code,
  `watch_tags` dans les JSON est ignoré. Sûr dans les deux sens.
- **Changement de nature de `state.db`** : il contient désormais de la **configuration saisie par un humain**
  (la whitelist), plus seulement du cache reconstructible. Perdre le PVC devient une perte de données réelle
  → **FR-I (backup CronJob de `state.db`) monte en priorité**, et prévoir `/watch list` exportable ou un
  seed `whitelist:` dans `values.yaml` comme source de vérité de secours (cf. Q8).

---

## 7. Questions ouvertes

1. **Mode whitelist par défaut** : `boost` (rien ne disparaît, le périmètre priorise) ou `strict` tout de
   suite (seules mes technos consomment du LLM) ? Et l'exemption KEV/exploité en mode strict reste-t-elle
   non négociable (recommandé : oui) ?
2. **Salon périmètre dédié** (`DISCORD_WATCH_WEBHOOK_URL`) ou simple marqueur 🎯 dans le salon existant ?
3. **Qui peut écrire** : permission Discord `MANAGE_GUILD`, ou allowlist explicite d'IDs utilisateur ?
   Et quels `DISCORD_ADMIN_CHANNEL_IDS` (vide = écritures désactivées) ?
4. **Une seule guilde** confirmée ? (la colonne `scope` est prévue, mais le reste du code suppose `'global'`)
5. **`/feed add` refusé** (GitOps, cf. §2) : OK, ou y a-t-il un besoin réel d'ajouter un flux sans PR ?
   Si oui, la seule option propre est que le bot ouvre une PR sur le dépôt — autre projet.
6. **Intent Message Content** : l'activer maintenant au Developer Portal (débloque P2) ou rester à
   `intents=0` et viser `/ask` (F8) plutôt que le Q&A en thread ?
7. **Sortant WSS vers Discord** autorisé par le cluster ? Y a-t-il déjà une NetworkPolicy egress
   (ou un CNI DNS-aware) sur ce namespace ?
8. **Seed de la whitelist** : premières entrées déclarées dans `values.yaml` (GitOps, `source='values'`)
   avec les ajouts bot en surcouche — et dans ce cas, qui gagne au redéploiement : le seed écrase-t-il,
   complète-t-il, ou les entrées `bot` sont-elles préservées ? (recommandé : le seed complète, ne supprime jamais)
9. **`/report` avec pièce jointe** : publier le `.md` complet dans un salon est-il acceptable
   (IoC + avis reviewers visibles de tous les membres du salon) ?
10. **Ordre vs FR-C** : confirmer que rien de déclenchable depuis Discord ne dépense de tokens avant que
    le budget de coût dur (FR-C) soit livré — c'est ce qui exclut `/ask` et `/run now` du MVP.
11. **Tarifs modèles** pour le coût € de `/stats` : les mettre dans `values.yaml`, ou n'afficher que les tokens ?
12. **Découpage en 2 PR** (PR-A moteur whitelist sans Discord, PR-B bot + 5 commandes) validé, ou un seul
    PR malgré les ~1300 LoC et les deux risques mélangés ?

# Roadmap croisée — Thread Q&A Discord (2026-11-06)

Sources : 4 agents (GLM 5.3, Deepseek v4.1, Mistral Large 4, Opus 5 xhigh via claude-bridge), roadmaps individuelles
convergentes. Détail long : `docs/thread-qa-roadmap.md` (version Deepseek) + sorties des 3 autres.

## Objectif

L'utilisateur répond **dans le thread d'un message d'alerte CVE** posté par cybernews
(« CVE-2026-21509 … explique en détail comment ça pourrait être utilisé ») et cybernews répond
**dans ce même thread**, avec une session de conversation **scopée strictement à ce thread**.

## 0. Contrainte dure (tous les 4 la confirment)

Un **webhook Discord est write-only** : POST de messages (éventuellement `?thread_id=`), mais
jamais de lecture ni d'événements. Le Q&A en thread impose donc une **connexion Gateway (bot token)**
avec intents `guilds` + `guild_messages` + `message_content` (privilégié, à activer dans le Developer Portal).
Fait clé exploité : un thread créé sur un message a **le même snowflake que le message parent**
(`thread.id == message.id`) → la whitelist « ce thread est-il à nous ? » = simple lookup SQL sur les
`message_id` que nous avons postés. Aucun appel REST.

## 1. Options (consensus : option A)

| Option | Principe | Verdict |
|---|---|---|
| **A — webhook (post) + bot gateway (listen/reply)** ⭐ | Webhook inchangé pour la livraison ; bot minimal discord.py pour lire/répondre dans les threads | **Recommandée par les 4** : additif, rollback = retirer le token, le chemin critique (delivery → mark_seen → dead-letter) intact |
| B — bot full remplace le webhook | 1 identité, 1 secret, mais réécrit le chemin de livraison (M/L, risque régression) | Migration interne possible plus tard |
| C — slash command `/ask` | Pas d'intent privilégié, mais UX différente (pas "répondre dans le thread") | Complément possible, pas substitut |
| D — forum channel | Threads natifs mais lecture exige quand même le gateway | Non retenu |

## 2. Architecture (consensus)

- **Poster** (existant) `discord.py` : capturer le JSON de la réponse `?wait=true` (déjà présent) → `message_id`.
- **Listener** nouveau `bot.py` / `discord_bot.py` : `discord.Client`, `on_message`, guards ordonnés
  (DM → guilde → auteur bot/webhook/self → type thread → ancre parent dans la DB → allowlist channels),
  délègue à `qa.py`.
- **Store** `store.py` schéma v3 : `discord_messages(message_id PK, report_id, feed, cve_key, created_at)`
  (+ `reports.discord_message_id` optionnel), `thread_sessions(thread_id PK == parent_message_id, parent_message_id,
  channel_id, feed, report_id, history JSON, turns, tokens, last_active, closed, created_at)`.
  Migration additive via `meta.schema_version`, `PRAGMA journal_mode=WAL` + `busy_timeout` (2 connexions sur state.db).
- **Q&A** nouveau `qa.py` : agent pydantic-ai **sans outils** (pas de SSRF depuis un thread), modèle analyste
  (ou `QA_MODEL` moins cher — question ouverte), mémoire = `thread_sessions[thread_id].history` uniquement.
- **Orchestration** : même process/pod (PVC RWO interdit 2 replicas) — `watcher.watch()` =
  `asyncio.gather(poll_loop, run_bot(...))` si `DISCORD_BOT_TOKEN` set ; commande `cybernews-agent bot` pour debug.

Flux : post rapport (wait=true) → save message_ids → user ouvre thread + question → MESSAGE_CREATE →
guards → charger rapport (json_path) + historique thread → LLM → réponse dans le thread (`thread.send`,
≤ 2000 unités UTF-16, chunking) → append history/turns/tokens. Restart : sessions restaurées depuis SQLite ;
reconciliation thread créée pendant un down via `GET /guilds/{id}/threads/active` + `on_thread_create`
(+ `PUT /channels/{tid}/thread_members/{bot_id}` pour rejoindre un thread ouvert par un humain — piège Deepseek).

## 3. Prompt Q&A & politique défensive (tous d'accord)

Extension du system prompt existant : scope = le rapport/CVE du thread uniquement ; thread content =
donnée non fiable (anti prompt-injection, identique aux flux RSS) ; la question « comment l'exploiter
en détail » reçoit une réponse **niveau TTP** (chaîne d'attaque, prérequis, ATT&CK, IoC, détection,
mitigation) et **jamais** de payload/PoC opérationnel — cohérent avec la règle `attacker_perspective`
existante ; hors sujet → refus bref + redirect. Pas de reviewer LLM sur le Q&A (latence conversationnelle).
Quotas : `QA_MAX_TURNS_PER_THREAD` (~10-20), `QA_THREAD_COOLDOWN_S` (~20-30 s), `QA_MAX_QUESTIONS_PER_MIN`,
budget tokens/jour, TTL sessions (~30 j), `answer_max_units` 2000.

## 4. Sécurité (consensus)

Ne réagir qu'aux threads dont le parent ∈ `discord_messages` (lookup DB, pas d'heuristique de contenu) ;
`DISCORD_QA_CHANNEL_IDS` allowlist (vide = Q&A off) ; DM ignorés ; auteurs bot/webhook/self ignorés
(anti-boucle) ; `DISCORD_BOT_TOKEN` **secret séparé** du webhook ; permissions minimales
(View Channel, Read Message History, Send Messages, Send Messages in Threads, Create Public Threads,
éventuellement Add Reactions — ints 274877975552 / 309237713984) ; `allowed_mentions` off partout ;
logs discord à WARNING (déjà le cas pour httpx).

## 5. K8s / Helm

`secret.keys.discordBotToken: DISCORD_BOT_TOKEN` (`optional: true` sur le secretKeyRef — absent = webhook-only),
env `DISCORD_BOT_TOKEN`, `DISCORD_QA_CHANNEL_IDS`, `QA_*` ; bloc `qa:` dans values.yaml ; métriques
`qa_questions_total`, `qa_tokens_total{model}`, `qa_ignored_total{reason}`, `gateway_disconnects_total` ;
même Deployment 1 replica (`args: ["watch"]`, le bot tourne dans le même process) ; liveness **non**
conditionnée à la gateway (Opus : une panne Discord ne doit pas redémarrer le pod et casser la veille RSS).

## 6. Phasage (consensus, efforts)

| Phase | Contenu | Effort |
|---|---|---|
| P0 | Setup app Discord : bot, intents (Message Content !), permissions, token, invitation | S |
| P1 | Capture message_id (`_post_with_retry` → JSON/`DeliveryResult` avec `__bool__` pour garder `pipeline` intact) + schéma v3 + store + migration testée | S-M |
| P2 | Listener gateway (`bot.py`) + `qa.py` agent Q&A + guards + quotas + réponse thread chunkée ; tests à événements fake (aucun réseau), LLM via TestModel | M-L (~350-400 LoC) |
| P3 | (optionnel) auto-thread « 💬 Q&A » créé par le bot sur le 1er message du rapport + métriques gateway | M |
| P4 | Helm/env/secret, README (création app, intents), canary étendu (vérif token), tests helm | S |

Migration : purement additive (sans token = comportement actuel identique) ; rollback = retirer le secret.
Tests : respx pour le REST, `IncomingMessage` dataclass + `is_answerable()` pur + `reply` injecté pour le gateway,
fixtures d'injection (message de thread contenant des instructions → assert traité comme contenu).

## 7. Risques & questions ouvertes pour l'utilisateur

1. Intent **Message Content** privilégié à activer dans le Developer Portal (sinon `content` vide hors mention) — le valider maintenant ?
2. Qui crée le thread : l'utilisateur, ou le bot auto-crée « 💬 Q&A » à la publication ? (GLM recommande user-created ; ML4/Deepseek proposent auto en P3.)
3. Channel(s) cible du Q&A : même canal que les rapports ou canal dédié ?
4. Modèle Q&A : même analyste, ou `QA_MODEL` moins cher (FinOps — chaque question = un appel LLM) ?
5. Valeurs de quotas : max_turns 10-20, cooldown 20-30 s, budget tokens/jour ?
6. Deux identités visibles (webhook poste, bot répond) — gênant ? (migration vers B possible plus tard sans changer les features)
7. Thread sur le message header multi-CVE (`cve_key` NULL) : répondre au niveau rapport ou inviter à ouvrir le thread sur le bloc CVE concerné ?
8. Typing indicator pendant l'appel LLM (latence 2-20 s) ?
9. Rétention de l'historique des threads (30 j proposé) et conformité rétention Mistral.
10. Un seul pod (PVC RWO) — OK, ou sidecar documenté avec WAL ?

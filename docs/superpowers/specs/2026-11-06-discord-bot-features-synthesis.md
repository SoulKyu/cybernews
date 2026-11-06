# Spec croisée — Features bot Discord (2026-11-06)

Sources : 4 agents (GLM 5.3, Deepseek v4.1, Mistral Large 4, Opus 5 xhigh via claude-bridge).
Détail long d'Opus : `docs/superpowers/specs/2026-11-06-discord-bot-features.md` (638 lignes, même nom de fichier — ce doc en est la synthèse validée).

## 0. Décision technique (unanime des 4)

- Slash commands = application commands. **Enregistrement** : REST `PUT /applications/{app}/guilds/{guild}/commands` (guild-scoped = instantané), bot token.
- **Livraison** : gateway (INTERACTION_CREATE sur WSS) **ou** endpoint HTTP public — mutuellement exclusifs. → **Choix : gateway bot, `intents=0`** (aucun intent nécessaire pour les commandes ; `message_content` privilégié réservé au Q&A thread P2). Aucun Ingress, aucun port public, aucune vérif Ed25519, `DISCORD_PUBLIC_KEY` inutile. Le webhook reste le poster des alertes (chemin critique delivery→mark_seen→dead-letter intact).
- Bot dans le **même pod/process** (`watcher.watch()` = `asyncio.gather(poll_loop, bot_loop)` si `DISCORD_BOT_TOKEN` set ; PVC RWO ⇒ 1 replica). Une panne gateway ne doit jamais tuer la veille RSS ni déclencher la liveness. CLI `cybernews-agent bot` pour debug + `--unregister` (rollback : commandes laissées enregistrées sinon).
- Invitation du bot avec `permissions=0` + `scope=bot applications.commands`.

## 1. MVP validé (les 4 convergent)

| Rang | Commande | Effort | Pourquoi |
|---|---|---|---|
| 1 | Socle bot (gateway, guards, audit, registration guild-scoped) | M | prérequis de tout, réutilisé par le Q&A thread P2 |
| 2 | **`/watch add|remove|list|test tech:"..."`** — whitelist technos (la demande) | M | filtrage/priorisation de la veille sur la stack réelle |
| 3 | `/stats` — runs, tokens, santé feeds, whitelist | S | read-only, valide la gateway sans risque, FinOps |
| 4 | `/cve <id>` ou `/report search` — lookup rapports passés (KEV/EPSS/report_items), 0 token LLM | S | mémoire interrogable depuis Discord |
| 5 | `/feed list` (+ `/feed pause|resume` avec `paused_until` distinct du backoff auto) | S | ops sans redéploiement |

**Rejetés explicitement** (avec raisons, consensus) : `/feed add url` (casse le GitOps + SSRF via URL saisie ; jamais d'URL/token en option de commande), `/run now` ou `/digest now` (run_once non réentrant + pas de budget — FR-C d'abord), `/ask` slash (doublon du Q&A thread P2 ; le thread gagne), `/ack`/`/snooze` (pas de re-notification aujourd'hui ; à faire après capture message_id, avec auto-réveil KEV), `/threshold set`/`/severity set` (double source de vérité vs env), endpoint HTTP d'interactions, boutons sur messages webhook, regex utilisateur (ReDoS), autocomplétion.

## 2. Whitelist techno — intégration pipeline (détail validé)

- **Matching** (`watchlist.py` neuf, pur) : normalisation NFKD/lower/ponctuation (style `triage.normalize_title`), kinds `term` (frontières des deux côtés) et `prefix` (vendeur), alias curatés proposés (k8s→kubernetes…), jamais de regex utilisateur, longueur ≥ 3, cap ~200 entrées. Sources de matching : pré-LLM sur `title+summary` (décide la dépense de tokens), post-LLM sur `affected`/`description` (tag 🎯, jamais de retrait).
- **Deux modes** : `boost` (défaut) = +bonus au score de triage (après ×poids du flux), rien supprimé ; `strict` (opt-in) = non-matchés → digest, zéro rapport si aucun match, **plancher non négociable : CVE KEV/exploitée toujours livrée**.
- **Rendu** : tag `🎯 techno` dans le message DS-C (bloc chaud si match même en medium), section `## 🎯 Périmètre` dans le .md, `/watch list` en tableau code. Canal dédié optionnel plus tard (`DISCORD_WATCH_WEBHOOK_URL`, best-effort hors du chemin `mark_seen`).
- **Invisible si vide** : whitelist vide ⇒ sortie Discord identique à l'octet près (test golden).

## 3. Sécurité (consensus)

- Guards ordonnés : DM/autre guilde ignorés → channel allowlist (`DISCORD_ADMIN_CHANNEL_IDS`, vide = écritures off) → mutations exigent MANAGE_GUILD vérifié serveur (`interaction.user.guild_permissions`, jamais le filtre client) → rate-limit (cooldown/user + /min global, mémoire) → idempotence `interaction_id UNIQUE` (retry Discord).
- Réponses éphémères par défaut, `allowed_mentions` none, `md_escape` partout, **aucun secret/URL dans les réponses ni les options**, audit `bot_commands` (jamais de token), `logging discord` à WARNING.
- Secret `DISCORD_BOT_TOKEN` séparé du webhook, `secretKeyRef optional: true` → absent = comportement actuel bit-à-bit (rollback).

## 4. Data model (schéma v3 additif + `meta.schema_version`, WAL + busy_timeout)

```sql
tech_whitelist(id, scope='global', pattern, norm UNIQUE, kind, aliases, source='bot'|'values', added_by, added_at, hits, last_hit)
bot_commands(id, interaction_id UNIQUE, command, options, guild_id, channel_id, user_id, status, error, created_at)  -- purge > 90 j
feed_state.paused_until TEXT  -- ALTER additif, distinct de disabled_until (backoff)
```
⚠️ v3 = bot/whitelist ; le Q&A thread passe en **v4** (`discord_messages`, `thread_sessions`) — à corriger dans la roadmap thread.
⚠️ `state.db` devient porteur de config humaine → **FR-I (backup CronJob) monte en priorité** ; seed `whitelist:` dans values.yaml (source GitOps) qui complète sans jamais supprimer les entrées `bot`.

## 5. Helm / config / métriques

Pas d'Ingress, pas de nouveau port/Service. Env : `DISCORD_BOT_TOKEN` (optional), `DISCORD_GUILD_ID`, `DISCORD_ADMIN_CHANNEL_IDS`, `WHITELIST_*`. Blocs `bot:`/`whitelist:` dans values.yaml. Métriques : `cybernews_bot_connected`, `cybernews_bot_commands_total{command,status}`, `cybernews_gateway_disconnects_total`, `cybernews_whitelist_hits_total{tech}`. Egress WSS : `gateway.discord.gg:443` + `discord.com:443` (à prévoir dans une future NetworkPolicy FR-G). Dep `discord.py>=2.4` (vérifier install sur python:3.14-slim, sinon épingler 3.13).

## 6. Articulation avec le Q&A thread (roadmap parkée)

Même token/app/gateway/process. MVP en `intents=0` ; P2 ajoute `guild_messages`+`message_content` (privilégié — à demander au portail maintenant en parallèle). **Capturer le `message_id` au MVP** (`?wait=true` déjà là → `DeliveryResult` avec `__bool__`, ~10 LoC, pipeline intact) : débloque le P1 de la roadmap et lie `/report` aux messages Discord.

## 7. Découpage recommandé : 2 PR

- **PR-A** : moteur whitelist sans Discord (`watchlist.py`, store v3, triage/pipeline/report/discord wiring, CLI `watch add|list|test`, goldens) — testable sans bot.
- **PR-B** : bot gateway + commandes MVP (`/watch /cve /stats /feed`), aucun changement de pipeline, capture message_id.

Tests : handlers via `CmdContext`/`CmdReply` purs (aucun socket), respx pour l'enregistrement REST, migration v2→v3 sur fixture, guards authz, golden « whitelist vide = identique à l'octet près ».

## 8. Questions ouvertes pour l'utilisateur

1. Mode whitelist par défaut : `boost` (recommandé) ou `strict` ? (plancher KEV toujours actif en strict)
2. Tag 🎯 dans le canal actuel, ou webhook/canal dédié dès le MVP ?
3. Qui peut mututer : MANAGE_GUILD + quel(s) salon(s) admin ?
4. Guild unique confirmée ? Seed whitelist dans values.yaml OK ?
5. Demander l'intent Message Content au portail maintenant (pour P2) ?
6. Egress WSS vers Discord autorisé sur le cluster (NetworkPolicy) ?
7. Tarifs modèles dans values.yaml pour le coût € dans `/stats`, ou tokens seuls ?

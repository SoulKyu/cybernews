# Cybernews — Feature Requests (3 modèles, 2026-11-06)

Sources : revues "feature request" de `mistral/deepseek-v4-1-flash-1017`, `mistral/zai-glm-5-3`, `mistral/mistral-large-4` sur `main` (82 tests). FR dédupliquées, priorités harmonisées.

## Constats communs aux 3 modèles

- `exploited_in_wild` / `cvss` / `severity` = affirmations du LLM → fausses alertes possibles (KEV dit le contraire)
- Boucle de review = pire cas ~9-10 appels LLM/flux/cycle, aucun budget ni timeout d'appel
- Aucun classement : 20 items/flux triés par date, le bruit coûte autant qu'un KEV in-the-wild
- Pas de dédup cross-feeds : la même CVE sur 3 flux = 3 rapports
- Pas de mémoire entre rapports (table `reports` jamais relue)
- Pas d'observabilité (pas de /metrics, probes, santé des flux) ; flux mort silencieux
- `mark_seen` avant livraison Discord → rapport perdu si webhook en échec
- `MISTRAL_API_KEY` envoyée à n'importe quel `LLM_BASE_URL` (fuite si mauvaise config passerelle)
- PVC unique RWO sans backup ni rétention (1 Gi se remplit, rollout = downtime)

## FR consolidées

| FR | Titre | Priorité | Effort | Statut | Proposée par |
|---|---|---|---|---|
| FR-A | Enrichissement déterministe CVE (CISA KEV + NVD/EPSS, cache SQLite, override des champs severity/cvss/exploited_in_wild) | P0 | M  | ✅ livré (e9813df+fixes) | les 3 |
| FR-B | Triage pré-LLM + ranking (score KEV>CVSS>date, seuil configurable) + dédup cross-feeds (CVE id / titre normalisé, sources fusionnées) | P0 | M  | ✅ livré (e9813df+fixes) | les 3 |
| FR-C | Budget de coût dur (tokens/run + /jour, circuit breaker, mode dégradé + alerte) + timeout par appel LLM + gating de review par sévérité + reviewers reçoivent les sources | P0 | S-M  | ⬜ ouvert | les 3 |
| FR-D | Observabilité : /metrics Prometheus, santé des feeds (dernier succès, ETag/Last-Modified → GET conditionnel, backoff, alerte flux mort), probes liveness/readiness, dead-man switch | P1 | M  | ✅ livré (e9813df+fixes) | deepseek, glm, large-4 |
| FR-E | Mémoire/continuité : delta new/updated/escalated vs rapports passés, tag Discord MISE À JOUR/ESCALADE, thread de réponse | P1 | M  | ✅ livré (e9813df+fixes) | deepseek, glm |
| FR-F | Delivery : outbox avec retry (mark_seen après succès), routage par sévérité (webhook critique + rôle), mode digest, multi-canal (Slack/Teams/email) derrière interface Notifier | P1 | M  | ⬜ ouvert | les 3 |
| FR-G | Sécurité : garde-fou fuite de clé (allowlist LLM_BASE_URL / clé dédiée), NetworkPolicy egress, scan image CI (trivy/SBOM/cosign), base image pin digest | P1 | S  | ⬜ ouvert | deepseek, large-4 |
| FR-H | Qualité : harnais d'eval (fixtures + invariants), golden files render_markdown + payloads Discord, tests failure-injection (crash mi-run, webhook 400/429), CI helm lint + docker build | P1 | S-M  | ✅ livré (e9813df+fixes) | les 3 |
| FR-I | Ops K8s : backup CronJob state.db, rétention/purge rapports, refus du déploiement si secret placeholder, option CronJob vs Deployment | P1 | S-M  | ⬜ ouvert | glm, large-4, deepseek |
| FR-J | STIX 2.1 / export IoC typés (ip/domain/url/hash/cve), MISP optionnel | P2 | M  | ✅ livré (e9813df+fixes) | glm |
| FR-K | API read-only (/healthz, /metrics, /reports, POST /run) + UI minimale | P2 | L  | ⬜ ouvert | les 3 (tous : scope creep, dernier) |

## Ordre suggéré (consensus)

1. **FR-C** (budget/timeout — S, protège tout le reste)
2. **FR-A** (KEV/NVD — plus gros gain qualité par ligne)
3. **FR-B** (triage + corrélation — a besoin des signaux de FR-A)
4. **FR-H** (eval/goldens — mesure avant/après)
5. **FR-D** (observabilité + santé feeds)
6. **FR-E** (mémoire/continuité)
7. **FR-F** outbox d'abord, puis routage/multi-canal
8. **FR-G** + **FR-I** (sécurité/ops, même sprint)
9. **FR-J**, puis **FR-K** en dernier

## Rejetés par les 3 modèles

- WebSub/PubSubHubbub push (non supporté par les flux CTI ; GET conditionnel FR-D suffit)
- Fine-tuning / RAG vectoriel sur les rapports passés
- Multi-replica HA avec Postgres (over-engineering à cette échelle ; SQLite+PVC OK)
- Kafka/event bus / réécriture Go
- Laisser le LLM arbitre de la sévérité (déterministe d'abord, narratif ensuite)

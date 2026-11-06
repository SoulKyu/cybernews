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
- envoie les rapports sur **Discord** quand il y a du nouveau, en **texte plat compact** (format DS-C, `DISCORD_FORMAT=text`, ~380 car./CVE, 4 lignes par CVE : identité+métriques / description / action / source+TTP ; découpé en messages ≤ 2000 car. ; mode `embed` legacy disponible) ; `allowed_mentions` désactivé ; alerte embed rouge en cas d'échec. Note ops : un échec partiel en mode text renvoie tout le rapport au cycle suivant (doublons possibles, dead-letter après 3 échecs) ;
- se déploie sur **Kubernetes** (chart Helm) en mode watcher (poll toutes les `POLL_INTERVAL_S` secondes, 1 replica, état sur PVC).

## Layout

```
agent/
├── pyproject.toml            # dep path: ../pydantic-ai/pydantic_ai_slim
├── feeds.yaml                # flux par défaut
├── Dockerfile                # build depuis agent/: docker build -t <REGISTRY>/cybernews-agent:0.1.0 agent/
│                             #   (l'image utilise pydantic-ai-slim épinglé depuis PyPI via --no-sources ;
│                             #    le checkout local ../pydantic-ai n'est utilisé qu'en dev local)
├── helm/cybernews-agent/     # chart K8s (Deployment watcher, PVC, ConfigMap, Secret)
├── src/cybernews_agent/
│   ├── config.py             # settings (env) + feeds.yaml
│   ├── models.py             # mistral_responses() -> OpenAIResponsesModel sur api.mistral.ai/v1
│   ├── feeds.py              # fetch/parse RSS, dédup
│   ├── store.py              # SQLite (items vus, rapports, runs)
│   ├── report.py             # FeedReport + render_markdown
│   ├── agent.py              # Agent analyste (tools RSS, output_type=FeedReport)
│   ├── review.py             # reviewers GLM 5.3 + Deepseek + boucle de correction
│   ├── discord.py            # webhook Discord
│   ├── pipeline.py           # run_once / process_feed
│   ├── watcher.py            # boucle de poll
│   └── cli.py                # cybernews-agent run|watch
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
```

Rapports : `reports/<flux>/<YYYY-MM-DD>-<HHMMSS>.md` + `.json` (inclut les avis des reviewers et le coût en tokens).

## Watchlist (PR-A)

Périmètre de technos surveillées (`WHITELIST_*`, stocké dans `state.db`, table `tech_whitelist`, schéma v3) :

- **Matching** (`watchlist.py`, pur) : normalisation NFKD/lower/ponctuation **+ retrait des versions** ("FortiOS 7.4" matche "FortiOS 7.6.1"), kinds `term` (frontières des deux côtés) et `prefix` (vendeur, ex. `forti` → FortiGate/FortiOS), alias OR-ed (`k8s` → `kubernetes`). Jamais de regex utilisateur (ReDoS). Longueur min 3, cap 200 entrées, warning sur termes ambigus (`java`, `windows`…).
- **Pré-LLM** : match sur titre+summary → bonus `WHITELIST_SCORE_BONUS` (80) ajouté **après** la multiplication par le poids du flux.
- **Post-review** : match sur `affected`+`description`+`identifier` → tag 🎯 sur la CVE (jamais de retrait), section `## 🎯 Périmètre surveillé` dans le .md, compteur `hits` bumpé dans le store.
- **Modes** : `boost` (défaut, rien n'est supprimé) | `strict` (opt-in) — les items hors périmètre partent en digest, **aucun rapport** si rien ne matche (pas de fallback), plancher non négociable : une CVE KEV/exploitée est toujours livrée (`WHITELIST_STRICT_EXEMPT_KEV=true`).
- **Whitelist vide = invisible** : sortie Discord byte-identical (golden test).
- Métriques : `cybernews_whitelist_hits_total{tech}`, `cybernews_whitelist_strict_empty_total{feed}`.

```bash
cybernews-agent watch add Kubernetes --alias k8s --by ops   # kind: term (défaut) | prefix
cybernews-agent watch list
cybernews-agent watch test "RCE in k8s cluster"
cybernews-agent watch remove kubernetes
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

## Notes

- Tous les appels LLM passent par la Responses API de Mistral via `OpenAIResponsesModel` + `OpenAIProvider(base_url='https://api.mistral.ai/v1')` (le `MistralModel` bundlé utilise chat completions).
- Le contenu des flux est traité comme donnée non fiable (anti prompt-injection dans le system prompt ; aucun outil n'exécute le contenu des articles).
- Secrets uniquement via env/Secret K8s (`.env` gitignoré).

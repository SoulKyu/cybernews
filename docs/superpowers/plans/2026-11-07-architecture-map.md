# Carte d'architecture par couches Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (choisi par le propriétaire : exécution native). Steps use checkbox syntax.

**Goal:** Une carte d'architecture par couches, modifiable par le bot, qui pré-filtre les CVE et réévalue priorité et délai de correction.

**Architecture:** `architecture.py` (validation de la graine, rayon d'impact, `assess`, rendu YAML) + 3 tables SQLite v7 + règles injectées dans le moteur de whitelist existant + évaluation dans `finalize_report` + groupe `/arch` dans `bot.py`.

**Tech Stack:** Python 3.12+, SQLite, discord.py (app_commands), pyyaml, pytest + respx, Helm.

**Spec:** `docs/superpowers/specs/2026-11-07-architecture-map-design.md`

> Plan au niveau des tâches : interfaces et tests nommés ici, code dans les commits (même base de code que le sous-projet A, déjà lu).

## Global Constraints

- `ARCHITECTURE_ENABLED=false` par défaut : rapports identiques à l'octet près, goldens inchangés.
- Schéma v7 additif (`arch_layers`, `arch_deps`, `arch_components`) ; `meta.schema_version` = `'7'` ; tests existants attendant `'6'` mis à jour.
- La graine ne remplace jamais une modification (INSERT OR IGNORE) ; supprimer un composant de graine = `disabled=1`.
- `architecture.py` n'importe ni `store` ni `bot` (le magasin ne dépend que de structures simples).
- Écritures du bot : salon admin + `MANAGE_GUILD` (ensemble `MUTATING`), journalisées.
- Délais par défaut : P1 24 h, P2 72 h, P3 14 j, P4 30 j. Base : KEV/ITW = P2 ; CVSS ≥ 9 ou EPSS ≥ 0,5 = P3 ; sinon P4 ; −1 si exposition `internet` ; −1 si transversale ou rayon ≥ 3 ; bornes P1..P4.
- Commandes de test : `cd agent && uv run --no-sync pytest -q` (la CI est le banc d'essai ; `mini_pytest` local pour la logique pure).

## Review Focus

- Dépendance circulaire créée par `/arch layer … depends_on` : refusée, état inchangé.
- Composant ajouté dont l'alias est trop large (`java`) ou trop court : avertissement ou refus, pas de carte inutilisable.
- Suppression puis redémarrage (re-graine) d'un composant de graine : reste désactivé.
- Même nom ajouté deux fois (casse, ponctuation différentes) : refusé comme doublon.
- Vulnérabilité dont les tags touchent deux couches : la plus exposée l'emporte.

## Tâches

### Task 1: `architecture.py` (pur) + graine `architecture.yaml`
**Files:** Create `agent/src/cybernews_agent/architecture.py`, `agent/architecture.yaml`, `agent/tests/test_architecture.py`.
**Interfaces (Produces):** `EXPOSURES`, `DEFAULT_SLA`, `Assessment(priority, fix_within, reason)`, `validate_seed(data) -> dict` (lève `ValueError`), `load_seed(path) -> dict`, `dependents_map(layers: dict[str, list[str]]) -> dict[str, int]`, `has_cycle(deps: dict[str, list[str]]) -> bool`, `assess(*, kev, exploited, cvss, epss, exposure, transversal, dependents, sla=None) -> Assessment`, `Architecture` (couches, composants actifs, `rules`, `components_for(tags)`, `dominant_layer(components)`, `scenarios(layer)`, `to_yaml()`).
- [ ] Tests d'abord : validation (exposition, ids, depends_on inconnu, cycle, doublon de nom), `dependents_map`, `has_cycle`, table de `assess`, graine de référence valide.
- [ ] Implémenter, lancer `mini_pytest`, commit.

### Task 2: Schéma v7 et magasin
**Files:** Modify `store.py`, `tests/test_store.py`, `tests/test_whitelist.py` (version `'7'`). Test `tests/test_architecture.py`.
**Interfaces (Produces, méthodes `Store`):** `arch_seed(seed: dict) -> None`, `arch_layers() -> list[dict]`, `arch_deps() -> dict[str, list[str]]`, `arch_components(include_disabled=False) -> list[dict]`, `arch_component_add(name, layer, aliases, added_by) -> str` (`ok`/`revived`/`exists`/`no_layer`), `arch_component_edit(name, *, new_name=None, layer=None, add_aliases=(), remove_aliases=()) -> str`, `arch_component_remove(name) -> str` (`deleted`/`disabled`/`missing`), `arch_layer_add(id, label, exposure) -> str`, `arch_layer_set(id, *, exposure=None, transversal=None) -> str`, `arch_dep_set(from_layer, to_layer, present: bool) -> str` (`ok`/`cycle`/`missing`), `arch_layer_remove(id) -> str`.
- [ ] Tests d'abord : graine idempotente, désactivation qui survit à la re-graine, réactivation, doublon normalisé, déplacement, alias, cycle refusé, couche peuplée non supprimable.
- [ ] Implémenter, `mini_pytest`, commit.

### Task 3: Évaluation dans le pipeline et rendu Discord
**Files:** Modify `config.py`, `report.py` (champs `layer`, `priority`, `fix_within` de `Vulnerability`), `pipeline.py` (`load_architecture`, fusion des règles, évaluation dans `finalize_report`, `run_ctx['arch']`), `discord.py` (ligne et tri), `tests/test_architecture.py`, `tests/test_discord.py`, `tests/test_split_delivery.py`.
**Interfaces (Produces):** `Settings.architecture_enabled/architecture_config/architecture_max_components` ; `load_architecture(settings, store) -> Architecture | None`.
- [ ] Tests d'abord : config, évaluation bout en bout (CVE de la carte vs hors carte), carte désactivée = rapport inchangé, ligne Discord `P1 sous 24 h · couche`, tri par priorité.
- [ ] Implémenter, suite complète, commit.

### Task 4: Commandes `/arch` du bot
**Files:** Modify `bot.py` (MUTATING, dispatch, handlers, enregistrement des commandes, `CmdReply.file`, `_serve`), `tests/test_bot.py` ou nouveau `tests/test_bot_arch.py`.
**Interfaces (Produces):** commandes `arch list|show|test|export|add|edit|remove|layer` (options listées au spec).
- [ ] Tests d'abord : droits (canal, permission), chaque commande, garde-fous, doublons, journalisation, export YAML valide et relisible par `validate_seed`.
- [ ] Implémenter, suite complète, commit.

### Task 5: Helm, Docker, README, manifestes
**Files:** Modify `agent/Dockerfile` (COPY de la graine), `helm/…` (valeurs, variables, clé `architecture.yaml` du ConfigMap), `README.md`, `tests/test_helm.py`.
- [ ] Tests d'abord : valeurs par défaut (`architecture.enabled=false`), rendu des variables.
- [ ] Implémenter, `helm template` local, commit.

## Déploiement (hors dépôt, après fusion et CI verte)
Sauvegarde `state.db`, image `sha-<merge>`, ConfigMap `cybernews-feeds` avec la clé `architecture.yaml`, `ARCHITECTURE_ENABLED=true` et `ARCHITECTURE_CONFIG=/config/architecture.yaml`, vérifier migration v7 et `/arch list`. Retour arrière : `ARCHITECTURE_ENABLED=false`.

# Livraison scindée : alerte immédiate critique + digest quotidien + déduplication par sujet

Date : 2026-11-07 · Statut : à relire · Sous-projet A (le sous-projet B, carte d'architecture par couches, aura son propre spec)

## Problème

Le watcher poste un rapport complet par flux et par cycle (10 min). Les mises à jour de sujets déjà publiés, le non critique et le hors périmètre arrivent au même niveau que les vraies alertes : trop générique, l'attention se dilue. Coût associé : ~230 k tokens par cycle (analyse + revue à chaque cycle).

## Besoin (dit par le propriétaire)

1. **Un digest quotidien complet** pour les mises à jour, le non critique et ce qui l'intéresse peu.
2. **Alerte quasi temps réel uniquement pour les grosses news critiques**, pas pour les mises à jour.
3. **Déduplication propre**, au niveau du sujet.

Décisions prises en brainstorming :
- **Critère d'alerte immédiate** : exploitation active (CVE dans la KEV de la CISA, ou texte « exploité dans la nature »), dans le périmètre ou non. Un tag « dans mon périmètre » / « hors périmètre » est affiché.
- **Heure du digest** : 08:00, Europe/Paris.
- **Escalade** : un sujet déjà publié (digest) qui devient critique (passage en KEV) déclenche une alerte unique « ESCALADE ». Les autres mises à jour vont au digest.

Hors périmètre (sous-projet B) : carte d'architecture par couches, réévaluation de priorité et de délai de correction.

## Conception

### 1. Sujets et déduplication (`subjects.py`, nouveau)

- Un **sujet** regroupe des éléments de flux parlant de la même chose. Identifiants : ensemble des CVE extraites ; à défaut, hash du titre normalisé (`normalize_title`, déjà présent dans `triage.py`).
- **Fusion** : deux éléments partageant au moins une CVE appartiennent au même sujet, quel que soit le flux. Le sujet garde l'union des CVE, des sources et des liens.
- Table `subjects` : `id`, `key` (clé canonique = plus petite CVE, sinon `title:<hash>`), `cves` (JSON), `title`, `first_seen`, `last_change`, `critical` (0/1), `alerted_at`, `digested_at`, `state_hash`.
- Table `subject_items` : `subject_id`, `item_hash` (lien avec `seen_items`), `feed`.
- **Règles** :
  - un sujet est **alerté au plus une fois** ;
  - un sujet est **mis en digest au plus une fois** ;
  - une mise à jour sur un sujet déjà publié n'est ré-émise que si elle est **matérielle** : passage en KEV, EPSS en hausse de plus de 0,2 (seuil réglable), apparition d'un correctif. Sinon elle est ignorée (seuls `last_change` et les sources sont mis à jour en base).
  - `state_hash` = hash de (KEV, EPSS arrondi, correctif présent) ; une mise à jour est matérielle si ce hash change.

### 2. Classement à l'ingestion (déterministe, sans LLM)

Dans `process_feed`, après le scoring existant (KEV, EPSS, whitelist) et avant toute analyse :
- chaque élément est rattaché à un sujet (`subjects.resolve`) ;
- `critical = is_kev_or_itw(...)` (fonction existante, `triage.py`) ;
- **sujet critique non encore alerté** → analysé tout de suite (analyste + revue actuels, sur ces seuls éléments) puis posté comme **alerte** ;
- **sujet déjà publié qui devient critique** → alerte « ESCALADE » (une fois) ;
- tout le reste → ajouté à `digest_queue` (`subject_id`, `item_hash`, `queued_at`), sans appel LLM.

### 3. Sorties Discord

- **Alerte** : un message par sujet, format texte DS-C existant (`build_text_messages`), avec en-tête `ALERTE` ou `ESCALADE`, tag périmètre. Ancrée pour le Q&A en thread (`discord_messages`).
- **Digest** : un seul message complet par jour (chunké comme aujourd'hui), tous flux confondus. Sections : nouveautés non critiques dans le périmètre ; mises à jour matérielles ; hors périmètre en une ligne chacune. L'analyse LLM (analyste + revue) tourne **une fois** sur la file, via un « flux » virtuel `digest`. Ancré pour le Q&A.
- Aucun digest si la file est vide (pas de message « rien à signaler »).

### 4. Planification du digest (`watcher.py`)

- Dans `_poll_loop`, après `run_once` : si l'heure locale (`DIGEST_TZ`) ≥ `DIGEST_HOUR` et `meta.last_digest_date` ≠ aujourd'hui → `run_digest()`. Au redémarrage le digest manqué part au premier cycle suivant.
- `last_digest_date` n'est écrit qu'après livraison réussie ; un échec Discord est réessayé au cycle suivant, avec le dead-letter existant.

### 5. Configuration et déploiement

| Variable | Défaut | Rôle |
|---|---|---|
| `DELIVERY_MODE` | `legacy` | `legacy` = comportement actuel inchangé ; `split` = ce spec |
| `DIGEST_HOUR` | `8` | heure locale du digest |
| `DIGEST_TZ` | `Europe/Paris` | fuseau |
| `ALERT_CRITERION` | `exploited` | seul critère implémenté (valeur réservée, extensible) |
| `ESCALATION_EPSS_DELTA` | `0.2` | hausse d'EPSS jugée matérielle |

- Schéma SQLite **v6**, additif (`subjects`, `subject_items`, `digest_queue`). L'ancienne image lit la base telle quelle.
- Déploiement en `legacy`, puis bascule en `split` au choix du propriétaire. Retour arrière : `DELIVERY_MODE=legacy`.
- Métriques : `cybernews_alerts_total{kind}`, `cybernews_digest_items`, `cybernews_digest_last_success`, `cybernews_subjects_merged_total`.

### 6. Gestion d'erreurs

- Échec de l'analyse d'une alerte : l'élément n'est pas marqué alerté ; retenté au cycle suivant (comme aujourd'hui pour les rapports).
- Échec du digest : file conservée, `last_digest_date` non écrit, retry au cycle suivant.
- Sujet sans CVE : clé par titre ; risque connu de doublons si deux flux titrent différemment. Acceptable à ce stade (`shortcut` : pas de similarité floue, à revoir si les doublons de titres apparaissent dans le digest).

### 7. Tests

- Dédup : même CVE sur 3 flux → 1 sujet ; fusion transitive par CVE partagée ; sujet sans CVE.
- Alerte : KEV → alerte unique ; second passage → rien ; passage en KEV après digest → ESCALADE unique ; mise à jour non matérielle → rien.
- Digest : file → 1 message ; file vide → rien ; planification (avant/après `DIGEST_HOUR`, redémarrage, déjà fait aujourd'hui) avec horloge injectée ; échec Discord → retry.
- Bascule : `legacy` produit exactement les mêmes rapports qu'avant (golden existants inchangés).
- Goldens : alerte, escalade, digest.

## Fichiers touchés

`subjects.py` (nouveau), `store.py` (schéma v6), `pipeline.py` (`process_feed`, `run_once`), `watcher.py`, `discord.py` (en-têtes alerte/escalade, digest), `config.py`, `metrics.py`, `agent/helm/cybernews-agent/{values.yaml,templates/deployment.yaml}`, README, tests.

## Questions ouvertes

- Seuil EPSS de 0,2 : à ajuster avec les données réelles.
- Les éléments hors périmètre doivent-ils tous apparaître dans le digest (une ligne chacun) ? Retenu par défaut ; à resserrer si le digest devient trop long.

# Carte d'architecture par couches : pré-filtrage et priorité orientés platform engineer

Date : 2026-11-07 · Statut : validé en brainstorming · Sous-projet B (A = livraison scindée, déjà livré)

## Problème

Le watcher traite toute CVE de la même façon, hors un bonus pour la whitelist techno (liste plate). Pour un platform engineer, une CVE ne vaut que par ce qu'elle touche : un composant de bordure exposé sur internet n'a pas la même urgence qu'une base de données interne, et une brique transversale (identité, PKI, bibliothèque commune) a un rayon d'impact bien plus grand.

## Besoin (dit par le propriétaire)

- Une **carte d'architecture simplifiée par couches avec dépendances** : réseau et front (load balancers, VPN, routeurs, switchs) → première couche applicative → applicatif interne → bases de données → VM → serveurs physiques, plus un bloc **transverse** (identité : AD, Okta, Keycloak…).
- Elle sert à **réévaluer la priorité d'une vulnérabilité et son délai de correction**, et à pré-filtrer ce qui mérite l'attention.
- Contenu initial : une architecture on-premise de référence, majoritairement open source, composée par l'agent.
- **Modifiable et pilotée par le bot** : ajouter, améliorer, supprimer.

## Conception

### 1. Modèle

- **Couche** : `id`, `label`, `exposure` (`internet` | `internal` | `restricted`), `transversal` (booléen), dépendances `depends_on` (couche → couches dont elle dépend).
- **Composant** : nom unique, alias, couche. Un composant appartient à une seule couche.
- **Couches de référence** : `edge` (réseau et front), `app-front`, `platform` (Kubernetes et conteneurs), `app-internal`, `data`, `compute` (VM et hyperviseurs), `hardware` (matériel, système, firmware) ; transversales : `identity`, `pki-secrets`, `dns-time`, `supply-chain` (CI/CD, registres), `observability-backup`, `core-libs`.
- **Rayon d'impact** d'une couche : nombre de couches qui en dépendent, directement ou non (calculé).

### 2. Stockage : SQLite, le fichier sert de graine

- `architecture.yaml` (livré avec l'agent) complète la base au démarrage, sans jamais écraser ni ressusciter une modification (même principe que `WHITELIST_SEED`).
- Tables (schéma v7, additif) : `arch_layers`, `arch_deps`, `arch_components`.
- Supprimer un composant de la graine le **désactive** (il ne revient pas au redémarrage) ; le rajouter le réactive. Supprimer un composant ajouté par le bot l'efface.
- Validation de la graine au chargement : exposition connue, identifiants de couche uniques, `depends_on` vers des couches existantes, aucune dépendance circulaire, noms de composants uniques (normalisés).

### 3. Pré-filtrage (déterministe, sans LLM)

- Les composants actifs sont compilés en règles par le moteur de whitelist existant (normalisation, alias, insensible aux versions) et **s'ajoutent** à la whitelist du bot. Une CVE qui correspond reçoit le tag 🎯, le bonus de score et passe en tête du digest.
- Ce qui ne touche pas la carte descend en lignes compactes de fin de digest. **Une exploitation active reste alertée immédiatement, carte ou non.**

### 4. Priorité et délai de correction (`assess`)

- **Niveau de base** : exploitée activement (KEV ou « dans la nature ») = P2 ; CVSS ≥ 9 ou EPSS ≥ 0,5 = P3 ; sinon P4.
- **Remontée d'un niveau** pour chaque condition vraie : couche d'exposition `internet` ; couche transversale ou rayon d'impact ≥ 3. Niveau borné à P1..P4.
- **Délais par défaut** : P1 24 h, P2 72 h, P3 14 jours, P4 30 jours.
- Calcul après l'enrichissement KEV/EPSS, pour chaque vulnérabilité du rapport dont les tags correspondent à un composant. S'il y a plusieurs couches, la plus exposée l'emporte.
- Désactivée (variable absente) : les rapports sont identiques à l'octet près à l'actuel.

### 5. Affichage

- La ligne Discord de chaque CVE de la carte ajoute `P1 sous 24 h · <couche>`. Les CVE sont triées par priorité dans le rendu. Aucune modification pour les rapports sans carte.

### 6. Bot : groupe `/arch`

| Commande | Effet | Droits |
|---|---|---|
| `/arch list [couche]` | composants par couche, avec exposition et dépendances | lecture |
| `/arch show <composant>` | alias, couche, origine | lecture |
| `/arch test <texte>` | composants, couche et priorité obtenue selon trois scénarios (KEV, critique, autre) | lecture |
| `/arch export` | carte courante en YAML (fichier joint), à versionner dans Git | lecture |
| `/arch add <couche> <nom> [alias]` | ajoute (réactive un composant désactivé) | admin |
| `/arch edit <composant> [nouveau_nom] [couche] [ajouter_alias] [retirer_alias]` | renomme, déplace, ajuste les alias | admin |
| `/arch remove <composant>` | supprime ou désactive | admin |
| `/arch layer <couche> <action> <valeur>` | actions : `exposure`, `transversal`, `depends_on`, `not_depends_on`, `create` | admin |

- Droits des écritures calqués sur `/whitelist` : salon admin et permission « gérer le serveur ». Chaque commande est journalisée (`bot_commands`).
- Garde-fous : alias d'au moins 3 caractères, avertissement sur les termes trop larges, plafond de composants, dépendance circulaire refusée, suppression d'une couche encore peuplée refusée.

### 7. Configuration et déploiement

| Variable | Défaut | Rôle |
|---|---|---|
| `ARCHITECTURE_ENABLED` | `false` | active la carte (sinon comportement actuel) |
| `ARCHITECTURE_CONFIG` | vide | chemin de la graine YAML |
| `ARCHITECTURE_MAX_COMPONENTS` | `300` | plafond |

- Schéma SQLite v7 additif ; retour arrière : `ARCHITECTURE_ENABLED=false`.
- La carte modifiée vit sur le volume de cybernews, qui n'a pas encore de sauvegarde Longhorn : `/arch export` permet de la versionner.

### 8. Tests

- Chargeur : structure, dépendances, cycles, doublons.
- Table de `assess` : tous les niveaux de base et les remontées.
- Magasin : graine idempotente, désactivation qui survit à la graine, réactivation, déplacement, fusion d'alias.
- Bot : droits (salon, permission), chaque commande, garde-fous, journalisation.
- Bout en bout : une CVE de la carte reçoit couche, priorité et délai ; une CVE hors carte n'en reçoit pas ; carte désactivée = rapport inchangé.

## Hors périmètre

Import de CMDB ou d'inventaire, détection automatique de la stack, graphe de dépendances entre composants (les dépendances sont entre couches uniquement).

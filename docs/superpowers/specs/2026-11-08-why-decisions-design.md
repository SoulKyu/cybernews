# Journal des décisions et commande `/why`

Date : 2026-11-08 · Statut : validé en brainstorming (design présenté et accepté dans la conversation)

## Problème

Cybernews ne sait pas expliquer pourquoi il a ignoré, mis en file ou alerté une CVE : les motifs de tri ne sont pas conservés, un élément « ignoré » disparaît, `/cve` ne consulte pas les sujets.

## Besoin

Poser une question libre (`/why pourquoi pas d'alerte sur CVE-2026-1234 ?`, `/why liste ce que tu as ignoré hier`) et recevoir une réponse fondée sur la base, rédigée par un LLM (DeepSeek), sans risque d'injection de prompt.

## Conception

### 1. Journal (schéma v8, additif) — table `item_decisions`
`ts`, `feed`, `item_hash`, `subject_id`, `cves` (texte `,CVE-…,CVE-…,` pour recherche exacte), `title` (≤120 car., nettoyé), `action`, `code`, `detail` (JSON).
- **Action** : `alerte` | `escalade` | `digest` (en file) | `ignoré` | `reporté` (plafond d'alertes) | `digest_publié`.
- **Code de motif**, produit par le code (jamais par un modèle ni depuis le texte d'un flux) : `exploitée_nouvelle`, `exploitée_cve_nouvelle`, `devenue_exploitée`, `nouveau_non_exploité`, `mise_à_jour_matérielle`, `en_attente_digest`, `surplus_alertes`, `déjà_alerté`, `sans_changement_matériel`, `doublon_du_cycle`, `publié_au_digest`.
- `detail` : score, tags de périmètre, nombre de CVE — valeurs issues du code uniquement.
- Écrit par `_route_split` (une ligne par élément) et par `run_digest` (une ligne par sujet publié). Rétention 30 jours.
- Hors périmètre : mode `legacy` (non journalisé), décisions antérieures au déploiement.

### 2. `/why <question>` (lecture, éphémère par défaut, `public:` possible)
- Question ≤ 500 caractères. Désactivable par `WHY_ENABLED=false`. Modèle `WHY_MODEL` (via la passerelle).
- Le modèle n'accède aux données que par **un outil en lecture seule à paramètres typés** : `decisions(cve?, action?, feed?, depuis_heures?, limite≤50)` qui renvoie aussi l'état du sujet (alerté / au digest / en file). Pas de SQL libre. 3 appels d'outil au plus, 5 requêtes modèle, 2000 tokens de sortie, 60 s, semaphore de concurrence partagé avec le Q&A.
- Il ne voit ni secrets, ni `bot_commands`, ni identifiants d'utilisateurs, ni le webhook.

### 3. Défense contre l'injection de prompt
1. **Données non fiables** : le seul texte venu de l'extérieur est `titre_non_fiable`, nettoyé (caractères de contrôle, retours à la ligne, backticks, `<`/`>`, `@`, URL) et tronqué ; il transite dans du JSON (échappé). Les instructions disent de le traiter comme une donnée.
2. **Aucun levier** : pas d'outil d'écriture ; le pire résultat d'une injection est une réponse fausse, pas une action.
3. **Vérification de la sortie** : toute CVE citée par la réponse doit figurer dans les lignes retournées par l'outil ou dans la question ; sinon elle est remplacée par `[CVE non vérifiée]`. URL retirées, `@` neutralisés, longueur bornée.
4. **Repli sans modèle** : indisponibilité, dépassement de limite ou réponse vide → lignes brutes du journal avec leurs motifs lisibles.

### 4. Livraison
Tests (journal, motifs, outil, nettoyage, vérification de sortie avec titres piégés, repli, droits, enregistrement de la commande), relecture indépendante, fusion, sauvegarde, déploiement avec `WHY_MODEL=cyber/deepseek-v4-1-flash-1017`. Retour arrière : `WHY_ENABLED=false`.

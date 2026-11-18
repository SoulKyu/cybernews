# Chat web avec connexion Jellyfin — spec

Date : 2026-11-18 · Statut : validée le 2026-11-18 · Visuel : `DESIGN.md` · Maquettes : `docs/mockups/`

## 1. Objectif

Remplacer le canal Messenger de library-agent par une page web de chat, accessible à tous les utilisateurs
du serveur Jellyfin « LA TV » avec leur compte existant.

**Ce qui a été demandé**

- Un outil unique pour des utilisateurs répartis sur plusieurs messageries, de 20 à plus de 60 ans.
- L'authentification par Jellyfin est le point le plus important.
- Une interface qui n'a pas l'air générée (voir `DESIGN.md`).

**Ce que je suppose** (à corriger si faux)

- Messenger est abandonné : son code, sa doc et ses secrets sont supprimés, pas conservés en parallèle.
- Tout compte Jellyfin actif a accès, sauf si une liste d'utilisateurs autorisés est configurée.
- Le pod n'a jamais été déployé (l'URL publique répond 404 avec le certificat par défaut) : aucune migration de données.

**Critères de réussite**

1. Un utilisateur se connecte avec son identifiant et son mot de passe Jellyfin, pose une question, lit la réponse.
2. Un mot de passe faux, un compte désactivé ou un compte hors liste n'obtient jamais de session.
3. Le mot de passe et le jeton Jellyfin ne sont ni stockés ni écrits dans les logs.
4. Seuls `/`, `/static/*` et `/api/*` sont joignables depuis Internet ; `/metrics` ne l'est pas.
5. Le pod n'a plus aucune sortie vers Internet.

## 2. Approches étudiées

### Authentification

| | Approche | Verdict |
|---|---|---|
| **A** | **Identifiant + mot de passe, vérifiés par `POST /Users/AuthenticateByName`** | **Retenue.** Le geste que les utilisateurs connaissent déjà. |
| B | Quick Connect : la page affiche un code à 6 chiffres à saisir dans Jellyfin | Écartée pour la v1. Le mot de passe ne passerait jamais par l'agent, mais il faut être déjà connecté à Jellyfin ailleurs et trouver le menu ; trop d'étapes pour le public visé. Activé sur le serveur, donc ajoutable plus tard. |
| C | SSO (fournisseur d'identité + oauth2-proxy devant l'Ingress) | Écartée. Aucun fournisseur d'identité dans le cluster, et Jellyfin ne parle pas OIDC nativement. |

Conséquence de A, à accepter en connaissance de cause : **le mot de passe Jellyfin transite par le pod** le temps
d'une requête. Il n'est ni stocké ni loggué, mais une compromission du pod permettrait de le capter.

### Session

| | Approche | Verdict |
|---|---|---|
| **1** | **Vérifier une fois, révoquer aussitôt le jeton Jellyfin, tenir une session propre à l'agent** | **Retenue.** Rien de sensible au repos : la base ne contient que l'empreinte d'un jeton aléatoire. |
| 2 | Garder le jeton Jellyfin et le revalider toutes les 5 minutes | Écartée. Révocation instantanée depuis Jellyfin, mais des jetons Jellyfin (dont celui de l'administrateur) dormiraient sur le PVC. |

Conséquence de 1 : désactiver un compte dans Jellyfin **ne ferme pas** sa session d'agent déjà ouverte. Elle expire
au bout de `SESSION_TTL_DAYS` (30 par défaut), ou tout de suite avec `library-agent revoke --user <nom>`, ou en
retirant le nom de `ALLOWED_USERS` quand la liste est utilisée.

## 3. Architecture

```
Navigateur ──HTTPS──▶ ingress-nginx ──▶ library-agent :8080
                      (/, /static, /api)      │
                                              ├─▶ Jellyfin :8096        (connexion uniquement)
                                              ├─▶ passerelle IA :4000   (LLM)
                                              └─▶ Sonarr, Radarr, Prowlarr, Seerr
```

Un seul pod, un seul processus, comme aujourd'hui : serveur HTTP de la bibliothèque standard dans un thread,
boucle asyncio pour le LLM, SQLite sur le PVC. Aucune dépendance Python ajoutée.

| Fichier | Rôle | Changement |
|---|---|---|
| `jellyfin.py` | `authenticate()` : vérifie l'identité, révoque le jeton | Nouveau |
| `limits.py` | `RateLimiter` (déplacé tel quel) + `LoginLimiter` | Remplace `messenger.py` |
| `store.py` | Table `sessions` ; `seen_mids` supprimée | Modifié |
| `server.py` | Routes `/api/*`, fichiers statiques, en-têtes de sécurité | Réécrit en partie |
| `static/` | `index.html`, `app.css`, `app.js`, CSS et polices tierces | Nouveau |
| `config.py`, `cli.py`, `metrics.py`, `agent.py` (prompt) | Réglages, commande `revoke`, compteurs, ton | Modifié |
| `messenger.py`, `docs/messenger-setup.html` | — | Supprimés |

**Règle de threads.** SQLite n'accepte que le thread qui a ouvert la connexion. Le thread HTTP ne touche donc
jamais à la base : il lit la requête, vérifie l'origine, puis soumet une coroutine `api_*` à la boucle asyncio
et attend son résultat. Toute la logique (session, limites, audit, LLM) s'exécute sur la boucle.

## 4. Connexion Jellyfin, pas à pas

1. Le navigateur envoie `POST /api/login` `{"username", "password"}` en JSON.
2. L'agent refuse si l'IP ou l'identifiant a trop d'échecs récents (429), sans appeler Jellyfin.
3. L'agent appelle `POST {JELLYFIN_URL}/Users/AuthenticateByName` avec `{"Username", "Pw"}` et l'en-tête
   `Authorization: MediaBrowser Client="library-agent", Device="Assistant", DeviceId="<sha256 de l'identifiant>", Version="1"`.
4. Jellyfin répond 401 ou 403 → 401 côté navigateur, échec compté pour l'IP et pour l'identifiant.
5. Jellyfin répond 200 → l'agent lit `User.Id`, `User.Name`, `User.Policy.IsDisabled` et `AccessToken`.
6. L'agent révoque le jeton : `POST /Sessions/Logout` avec `Token="<AccessToken>"`. Un échec est loggué, pas bloquant.
7. Compte désactivé → refus. Liste `ALLOWED_USERS` non vide et nom absent → 403.
8. Sinon : jeton aléatoire de 256 bits, seule son empreinte SHA-256 est stockée avec l'identité et l'expiration.
9. Réponse 200 `{"name"}` avec le cookie
   `__Host-la=<jeton>; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=<durée>`.

Le `DeviceId` est stable par compte : Jellyfin ne garde au plus qu'un appareil « library-agent » par utilisateur,
même si une révocation échoue. Seule l'empreinte de l'identifiant entre dans l'en-tête, jamais l'identifiant brut.

**Vérifié le 2026-11-18 sur `jellyfin.public.soulkyu.net`** : version 12.4.0, nom « LA TV » ; `AuthenticateByName`
accepte l'en-tête `MediaBrowser` et répond 401 à un compte inexistant ; Quick Connect est activé.
**Non vérifié** (pas de compte de test) : la forme exacte de la réponse 200 et l'appel `Sessions/Logout`. La dernière
tâche du plan les contrôle avec un vrai compte avant la mise en service.

## 5. API

Toutes les réponses `/api/*` sont en JSON avec `Cache-Control: no-store`.

| Route | Entrée | Réponses |
|---|---|---|
| `GET /` | — | `index.html` |
| `GET /static/<fichier>` | — | Fichier connu, sinon 404 |
| `GET /api/me` | cookie | 200 `{"name"}` · 401 |
| `POST /api/login` | `{"username","password"}` | 200 `{"name"}` + cookie · 400 · 401 · 403 · 429 · 503 |
| `POST /api/logout` | cookie | 200 `{}`, cookie effacé |
| `GET /api/history` | cookie | 200 `{"messages":[{"role":"user"\|"agent","text"}]}` · 401 |
| `POST /api/chat` | cookie, `{"text"}` | 200 `{"reply"}` · 400 · 401 · 429 · 504 |
| `GET /metrics`, `/healthz`, `/livez` | — | Inchangés, non exposés par l'Ingress |

`POST /api/chat` est synchrone : la requête reste ouverte jusqu'à la réponse de l'agent (120 s au plus).
Si la connexion tombe entre-temps, la réponse est quand même enregistrée ; `GET /api/history` la rend au rechargement.

## 6. Sécurité

| Menace | Parade |
|---|---|
| Vol du mot de passe au repos ou dans les logs | Jamais stocké, jamais loggué ; `httpx` reste en WARNING |
| Vol de session dans la base | Seule l'empreinte SHA-256 du jeton est stockée |
| Vol du cookie par script | `HttpOnly`, CSP `script-src 'self'`, aucun HTML injecté (`textContent`) |
| Requête forgée depuis un autre site ou un autre sous-domaine de `soulkyu.net` | `SameSite=Strict`, en-tête `Origin` exigé égal à `PUBLIC_ORIGIN` sur tout POST, `Content-Type: application/json` exigé |
| Devinette de mot de passe | 5 échecs par identifiant et 20 par IP sur 15 minutes, puis 429 ; `limit-rpm` sur l'Ingress |
| Énumération des comptes | Même message pour identifiant inconnu et mot de passe faux |
| Injection dans l'en-tête Jellyfin | L'identifiant n'y figure que sous forme d'empreinte |
| Lecture de fichiers hors `static/` | Fichiers chargés au démarrage dans un dictionnaire ; recherche par clé exacte |
| Requête géante | Corps limité à 16 Ko, message à 4 000 caractères |
| Exposition des métriques | L'Ingress ne route que `/`, `/static`, `/api` |
| Coût LLM | `MAX_TOKENS_PER_DAY`, 3 s entre deux messages par utilisateur, 20 messages par minute au total (inchangé) |
| Texte piégé dans une question ou un titre de release | Inchangé : données non fiables dans le prompt, actions mutantes auditées |

Risques qui restent :

- Le mot de passe traverse le pod (§2) et circule en HTTP clair entre le pod et Jellyfin, à l'intérieur du cluster.
- Quelqu'un peut bloquer la connexion d'un utilisateur à l'assistant pendant 15 minutes en ratant 5 fois son mot de passe.
  Il peut déjà faire pire directement sur Jellyfin, qui est public.
- Si l'Ingress ne transmet pas la vraie IP du client (`X-Real-IP`), tous les utilisateurs partagent la limite de 20 échecs.
  À contrôler dans les logs au premier déploiement.
- Session valable jusqu'à 30 jours après la désactivation d'un compte (§2).

## 7. Cluster (`kubernetes-applications`)

- **Ingress** : chemins `/` (exact), `/static` et `/api` (préfixes) ; `proxy-read-timeout: "150"`,
  `proxy-body-size: 64k`, `limit-rpm: "120"`.
- **NetworkPolicy** : sortie vers `jellyfin:8096` ajoutée ; sortie `0.0.0.0/0:443` (Graph API) supprimée.
- **Deployment** : variables `JELLYFIN_URL`, `PUBLIC_ORIGIN` ajoutées ; `MESSENGER_*` et `WEBHOOK_PATH` retirées.
- **Vault** : `vault-setup.sh` ne gère plus Messenger ; `secret/library-agent/messenger` est supprimé s'il existe.
  Aucun nouveau secret : la session ne repose sur aucune clé.
- **Jellyfin** : un lien « Assistant » ajouté à `menuLinks`, à côté de « Requests ».
- Nom d'hôte inchangé : `library-agent.public.soulkyu.net` (DNS déjà en place).

## 8. Erreurs

| Situation | Ce que voit l'utilisateur |
|---|---|
| Jellyfin injoignable à la connexion | « Connexion impossible pour le moment. Réessaie dans un instant. » (503) |
| Session expirée en cours de route | Retour à l'écran de connexion : « Ta session a expiré. Reconnecte-toi. » |
| Message envoyé trop vite | « Doucement, attends quelques secondes avant de renvoyer un message. » (429) |
| L'agent plante ou dépasse 120 s | « Erreur temporaire côté agent — réessaie dans un instant. » (comme aujourd'hui) |
| Réseau coupé pendant l'attente | « Connexion perdue. Ta question est peut-être encore en cours : recharge la page dans une minute. » |
| Arrêt du pod (déploiement) | Les réponses en cours ont 10 s pour finir, comme aujourd'hui |

## 9. Tests

- `jellyfin.py` avec respx : succès, 401, compte désactivé, 500, panne réseau, révocation en échec, mot de passe absent des logs.
- `limits.py` : seuil, fenêtre glissante, remise à zéro.
- `store.py` : session créée, expirée, supprimée, purge.
- Coroutines `api_*` : connexion réussie, refusée, limitée, hors liste ; chat sans session, vide, limité ; historique.
- Serveur HTTP réel sur un port local : `Origin` absent ou faux, type de contenu, taille, attributs du cookie, CSP,
  fichiers statiques, 404, `/metrics`.
- `static/` : aucun lien externe, aucun script ni style en ligne.
- Contrôle manuel final avec un vrai compte Jellyfin (plan, dernière tâche).

## 10. Hors périmètre

- Webhook des signalements Seerr (spec séparée).
- Demandes Seerr créées au nom de l'utilisateur connecté.
- Quick Connect, réponses en streaming, notifications push, plusieurs conversations par utilisateur.
- Droits différents pour les administrateurs Jellyfin.

## 11. Décisions prises (2026-11-18)

1. **Variante visuelle** : B « Salle obscure », la plus simple possible, avec une attention particulière à l'adaptation à toutes les tailles d'écran (`DESIGN.md` §5).
2. **Durée de session** : 30 jours, sans revalidation auprès de Jellyfin (§2).
3. **Suppression de Messenger** : définitive, y compris le secret Vault s'il a été écrit.

## 12. Évolution du 2026-11-18 : connexion automatique depuis Jellyfin

Décidée après la première mise en service. Elle remplace les §4 (connexion par mot de passe) et une partie des §5 à §7.

**Demandes** : un bouton pour revenir à Jellyfin ; ne pas se reconnecter quand on vient de Jellyfin ; n'ouvrir
l'assistant qu'à ceux qui en viennent.

**Principe** : la page est servie à la même adresse que Jellyfin web, sous `/assistant/`. Jellyfin web garde sa
session dans le stockage local du navigateur (`jellyfin_credentials`), lisible seulement par une page de la même adresse.

1. La page lit le jeton Jellyfin et l'envoie à `POST api/sso` `{"token"}`.
2. L'agent appelle `GET {JELLYFIN_URL}/Users/Me` avec `Authorization: MediaBrowser Token="<jeton>"`, sans `Client=`
   ni `Device=` : avec eux, Jellyfin renommerait l'appareil de l'utilisateur.
3. 200 → l'agent ferme la session précédente de ce navigateur, en ouvre une nouvelle et oublie le jeton. Il ne le
   révoque pas : c'est la session Jellyfin de l'utilisateur.
4. Pas de jeton, ou jeton refusé → la page affiche « Connecte-toi d'abord à LA TV » avec un lien vers `/web/`.

La vérification a lieu à chaque ouverture de la page : se déconnecter de Jellyfin, ou y changer de compte, vaut pour l'assistant.

**Ce qui disparaît** : le formulaire et toute saisie de mot de passe, `POST /api/login`, `GET /api/me`, le limiteur
d'échecs de connexion, la lecture de `X-Real-IP`, le nom d'hôte `library-agent.public.soulkyu.net` et son certificat.

**Ce qui change**

| Sujet | Avant | Maintenant |
|---|---|---|
| Adresse | `https://library-agent.public.soulkyu.net/` | `https://jellyfin.public.soulkyu.net/assistant/` (`BASE_PATH=/assistant`) |
| Cookie | `__Host-la; Path=/` | `__Secure-la; Path=/assistant` (jamais envoyé à Jellyfin ; `__Host-` exigerait `Path=/`) |
| Routes publiques | `/`, `/static/*`, `/api/*` | les mêmes sous `/assistant` ; `/assistant` redirige vers `/assistant/` |
| Sondes, métriques | à la racine | inchangé, et absentes sous `/assistant` |
| Ingress | hôte dédié, trois chemins | un Ingress dans `library-agent` pour l'hôte de Jellyfin, chemin `/assistant` en préfixe simple |
| Barre de la page | « Se déconnecter » | « Retour à LA TV » (lien vers `/web/`) |

**Sur « n'y accéder que depuis Jellyfin »** : un contrôle de l'en-tête `Referer` ne protégerait rien (il se forge, et
les liens du menu Jellyfin ne l'envoient pas). La garantie réelle est qu'il faut une session Jellyfin valide.

**Risques**

- Même adresse, même zone de confiance : le script de la page lit le jeton Jellyfin. Une faille dans la page
  exposerait les sessions Jellyfin, administrateur compris. Parades : CSP sans `unsafe-inline`, aucun HTML injecté,
  aucun script tiers.
- Application mobile Jellyfin : le lien s'ouvre dans le navigateur du téléphone, qui n'a pas la session de
  l'application. Il faut s'y connecter une fois à Jellyfin web.
- Non vérifié sans compte de test : que Jellyfin 12.4 accepte l'en-tête réduit à `Token=` sur `/Users/Me`.

**Correctif du 2026-11-18 (applications mobiles)** : dans l'application Android, le lien du menu s'ouvrait dans le
navigateur du téléphone. Cause : Jellyfin web donne `target="_blank"` aux liens de menu et, quand l'application ne
sait pas ouvrir d'onglet, appelle `shell.openUrl`, donc le navigateur externe. Parade : `static/jellyfin.js`, chargé
par Jellyfin web, intercepte le clic en phase de capture et navigue sur place. La balise est ajoutée à l'`index.html`
de Jellyfin par un script `custom-cont-init.d` du pod (les snippets de l'Ingress sont désactivés sur le cluster).
Le WebView de l'application garde `jellyfin_credentials` dans son stockage : la connexion automatique s'applique.
Non testé sur un vrai téléphone ; déduit du code de `jellyfin-android` et vérifié dans Firefox.

# DESIGN — page de chat de library-agent

Système visuel de la page web qui remplace Messenger. Trois variantes sont maquettées dans
`docs/mockups/` ; **la variante B « Salle obscure » est retenue** (décision du 2026-11-18), et depuis le 2026-11-19
elle porte **la charte graphique de LA TV** (§9), qui prime sur les couleurs et polices décrites aux §2 à §5.
L'architecture et la sécurité sont dans
`docs/superpowers/specs/2026-11-18-web-chat-jellyfin-auth-design.md`.

## 1. Pour qui

- Les utilisateurs du serveur Jellyfin « LA TV », de 20 à plus de 60 ans, souvent sur téléphone.
- Ils arrivent depuis le menu de Jellyfin, avec une question simple : « pourquoi ce film n'est pas là ? ».
- Certains n'ont jamais utilisé un chatbot. Aucun ne doit avoir à installer une application ni à créer un compte.

Critère de réussite : une personne de 65 ans se connecte et obtient une réponse sans aide, du premier coup.

## 2. Règles anti « AI slop »

Le « slop » vient des réglages par défaut laissés tels quels, pas d'une bibliothèque en particulier.
Une bibliothèque n'en protège que si ses jetons (couleurs, rayons, police) sont remplacés.

| À faire | À ne pas faire |
|---|---|
| Une seule couleur d'accent par variante, sur fond neutre teinté | Dégradé violet-bleu, halo lumineux, verre dépoli |
| Police choisie et auto-hébergée (Atkinson Hyperlegible Next) | Inter ou la police système par défaut |
| Boutons avec un libellé écrit | Emoji en guise d'icône, icône seule |
| Hiérarchie par la taille et la graisse du texte | Cartes dans des cartes, ombres portées partout |
| Angles et bordures décidés par variante | `rounded-2xl` uniforme, badges et pastilles décoratifs |
| Texte de l'agent en clair, tel quel | Faux effet « machine à écrire », avatar de robot, étincelles ✨ |
| Un seul mouvement : l'indicateur d'attente | Animations d'entrée, survols qui bougent |

## 3. Bibliothèques retenues

Critères : aucune étape de build (le projet est en Python, sans Node), un fichier CSS à copier dans le dépôt,
HTML sémantique plutôt que classes utilitaires, licence libre, compatible avec une CSP stricte
(`script-src 'self'`, `style-src 'self'`, aucun CDN en production).

| Bibliothèque | Version | Licence | Poids | Rôle | Variante |
|---|---|---|---|---|---|
| [Pico CSS](https://picocss.com) (classless) | 2.1.1 | MIT | 71 Ko | Habille le HTML sémantique, formulaires accessibles | A |
| [Open Props](https://open-props.style) | 1.7.23 | MIT | 30 Ko | Jetons seulement (espaces, rayons, tailles), aucun composant | B |
| [Oat](https://oat.ink) | 1.1.0 | MIT | 32 Ko | Composants sémantiques sans classes ni dépendance | C |
| [Atkinson Hyperlegible Next](https://www.brailleinstitute.org/freefont/) | Fontsource 5.3.0 | OFL-1.1 | 34 Ko | Texte courant des trois variantes | A, B, C |
| [Fraunces](https://fonts.google.com/specimen/Fraunces) | Fontsource 5.3.0 | OFL-1.1 | 37 Ko | Titres | A |
| [Bricolage Grotesque](https://fonts.google.com/specimen/Bricolage+Grotesque) | Fontsource 5.3.0 | OFL-1.1 | 41 Ko | Titres | B |

Écartés : Tailwind et shadcn/ui (build Node, et c'est précisément le rendu générique à éviter), Bootstrap
(reconnaissable au premier coup d'œil), une bibliothèque d'icônes (les boutons portent du texte).

Atkinson Hyperlegible Next est la police du Braille Institute, dessinée pour distinguer les lettres qui se
ressemblent (I, l, 1 ; O, 0). C'est le choix qui sert le plus les utilisateurs de plus de 60 ans.

Oat a un rendu par défaut proche de shadcn (gris zinc, angles arrondis). La variante C remplace donc toute sa
palette, ses rayons et sa police ; sans cela elle tomberait dans le travers visé au §2.

## 4. Fondations communes

**Typographie**

| Usage | Taille minimale | Graisse |
|---|---|---|
| Texte courant, champs, boutons | 18 px (`html { font-size: 112.5% }`) | 400 |
| Texte secondaire (mention sous le formulaire) | 16 px | 400 |
| Étiquettes « TOI » / « L'ASSISTANT » | 14 px, capitales espacées | 700–800 |
| Titre de page | `clamp(1.9rem, 6vw, 2.6rem)` environ | 600–800 |

Interligne 1,55 à 1,6. Aucun champ sous 16 px (sinon iOS zoome à la saisie).

**Accessibilité**

- Contraste du texte courant ≥ 7:1 (AAA), des bordures de champ ≥ 3:1. Calculé pour les trois palettes ; à recalculer si une couleur change.
- Cibles tactiles ≥ 48 px de haut.
- Anneau de focus visible : 3 px, décalé de 2 px (couleur d'accent dans les maquettes, blanc dans la page livrée, §9).
- Chaque champ a un libellé visible au-dessus. Le texte d'exemple (placeholder) ne remplace jamais le libellé.
- `role="log"` + `aria-live="polite"` sur la conversation, `role="status"` sur l'attente, `role="alert"` sur les erreurs.
- `prefers-reduced-motion` coupe l'animation d'attente.
- Mot de passe : bouton « Afficher », `autocomplete="current-password"` pour les gestionnaires de mots de passe.

**Ton**

- Tutoiement, comme les réponses actuelles de l'agent.
- Mots de tous les jours : « identifiant », « pas disponible », « sources ». Jamais « token », « session », « indexeur ».
- Le compte s'appelle « ton compte LA TV » (le nom du serveur), pas « Jellyfin ».
- Les erreurs disent quoi faire : « Identifiant ou mot de passe incorrect. », « Trop d'essais. Réessaie dans quelques minutes. »

**Attente** (l'agent peut mettre jusqu'à deux minutes)

| Temps écoulé | Message |
|---|---|
| 0 s | Je regarde… |
| 8 s | Je vérifie les téléchargements et les sources… |
| 30 s | C'est plus long que d'habitude, je continue… |

**Réponses de l'agent** : texte brut, retours à la ligne conservés (`white-space: pre-wrap`), puces « • ».
Pas de Markdown : rien n'est interprété, tout passe par `textContent`.

## 5. Les trois variantes

Ouvrir les fichiers dans un navigateur (double-clic). Ajouter `?etat=chat` à l'adresse pour voir directement la conversation.
Mot de passe « faux » : erreur de connexion. Message contenant « lent » : réponse en 12 s.

### A — « Le Guichet »

`docs/mockups/a-guichet.html` · Pico CSS classless · Atkinson + Fraunces

- Papier clair `#faf6ee`, encre `#1d1b18`, accent bleu de Prusse `#0f3d5e`, erreur `#9b1c0a`.
- Une colonne de 40 rem. La conversation est une transcription : question en gras, réponse dans un encadré à filet bleu.
- Trois exemples de questions en pleine largeur, puis le champ « Ta question » avec son libellé et un bouton « Envoyer » pleine largeur.
- Pour qui : tout le monde, et d'abord les moins à l'aise. Tout est étiqueté, rien n'est caché.
- Limite : sur une longue conversation, le champ de saisie descend avec la page.

### B — « Salle obscure » (retenue)

`docs/mockups/b-salle-obscure.html` · Open Props · Atkinson + Bricolage Grotesque

- Fond `#15120f`, texte `#f3ede2`, accent ambre `#f2b33d` (texte foncé dessus), erreur `#ffa08f`.
- Bulles façon messagerie, saisie collée en bas de l'écran, barre de titre fixe. Dans la continuité du thème sombre de Jellyfin.
- Le strict nécessaire : une barre (nom, « Se déconnecter »), « Bonjour <prénom> », trois exemples, la conversation, la saisie.
- Pour qui : ceux qui utilisent déjà WhatsApp ou Messenger tous les jours.
- Limites : le libellé du champ de saisie n'est visible que des lecteurs d'écran (entorse assumée au §4), et un thème sombre
  est moins lisible en plein jour pour une vue fatiguée.

### C — « Le Guide »

`docs/mockups/c-guide.html` · Oat · Atkinson seule

- Fond `#f4f2ec`, noir `#141414`, accent vert `#18563a`, bordures noires de 2 px, angles droits. Esthétique de signalétique.
- Pas de chat au premier abord : étape 1 « Quel film ou quelle série ? », étape 2 trois gros boutons. La saisie libre vient après les réponses.
- Pour qui : ceux qui ne savent pas quoi écrire à un assistant.
- Limite : suppose que la question porte sur un titre précis ; les autres demandes passent par le champ libre, en bas de page.

### Décision

Variante B, à garder la plus simple possible. Les boutons guidés de C peuvent y être repris plus tard : le JavaScript
les gère déjà.

### Mise en page adaptative (variante B)

Une seule colonne fluide : aucun point de rupture de largeur, toutes les dimensions sont en `rem`.

| Situation | Comportement |
|---|---|
| Largeur de 320 px à 1920 px | Aucun débordement horizontal ; colonne plafonnée à 46 rem et centrée ; bulles à 88 % au plus |
| Hauteur d'écran | `100dvh` : la page suit la barre d'adresse mobile et le clavier ; seule la conversation défile, la saisie reste visible |
| Téléphone à l'horizontale, clavier ouvert (hauteur < 480 px) | Barre et saisie resserrées, titre réduit, pour rendre de la hauteur à la conversation |
| Encoche, coins arrondis | Marges `env(safe-area-inset-*)` sur les quatre côtés |
| Taille du texte | 18 px sur téléphone, jusqu'à 20 px sur grand écran ; suit le réglage du navigateur ; zoom jamais bloqué |
| Texte très long ou sans espace | Coupé dans la bulle (`overflow-wrap: anywhere`) |
| Cibles tactiles | 44 px de haut au minimum, y compris « Se déconnecter » |
| Champ de saisie | Grandit avec le texte jusqu'à 9 rem là où le navigateur le permet (`field-sizing`), sinon deux lignes |

Contrôlé dans Firefox sur neuf tailles (320×568, 360×740, 412×915, 568×320, 740×360, 320×260, 768×1024, 1280×800,
1920×1080), écran de connexion et conversation, avec un contenu normal puis très long. Non contrôlé sur un vrai
iPhone : Safari ne redimensionne pas la page à l'ouverture du clavier, il la fait défiler jusqu'au champ.

## 6. Contrat HTML ↔ JavaScript

Les trois variantes partagent `docs/mockups/chat.js` sans modification. Une variante est un fichier HTML et un fichier CSS ;
le JavaScript ne connaît que ces identifiants :

| Élément | Rôle |
|---|---|
| `#login`, `#chat` | Les deux vues ; `hidden` bascule de l'une à l'autre |
| `#login-form`, `#username`, `#password`, `#toggle-pw`, `#login-submit`, `#login-error` | Connexion |
| `#who`, `#logout` | Nom affiché, déconnexion |
| `#log` | Conversation ; reçoit des `<article class="msg msg-user">` ou `msg-agent`, avec `.msg-who` et `.msg-text` |
| `#status`, `#chat-error` | Attente, erreur |
| `#composer`, `#msg`, `#send` | Saisie libre |
| `[data-prompt]` | Question toute faite : remplit `#msg` ; avec `data-send`, l'envoie directement |
| `#title` (variante C) | Remplace `{titre}` dans `data-prompt` |

`demo.js` simule le serveur pour les maquettes et n'est pas livré.

## 7. Depuis la connexion automatique (2026-11-18)

La page livrée (`src/library_agent/static/`) n'a plus d'écran de connexion : elle reprend la session Jellyfin du
navigateur (spec §12). Les maquettes de `docs/mockups/` montrent l'état d'avant et ne sont plus tenues à jour.

| Élément | Rôle |
|---|---|
| `#login` | Vue « Connecte-toi d'abord à LA TV » : un texte, `#login-error`, un lien `a.button` vers `/web/` |
| `.bar a.button` | « Retour à LA TV », à la place de « Se déconnecter » |
| `#who` | Prénom, dans « Bonjour … » |

Les liens de la page sont relatifs (`static/app.css`, `api/chat`) : elle est servie sous `/assistant/`.

## 8. Passage en production

- La variante retenue est copiée dans `src/library_agent/static/` : `index.html`, `app.css`, `app.js` (= `chat.js`).
- Les feuilles de style et les polices sont téléchargées une fois, à version exacte, et commitées dans `static/`.
  Les liens `cdn.jsdelivr.net` des maquettes disparaissent.
- En-tête CSP servi par l'application :
  `default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`
  (la page ne charge aucune image).
- Aucun style ni script en ligne dans le HTML, sinon la CSP le bloque.

## 9. Charte graphique de LA TV (2026-11-19)

L'assistant s'ouvre depuis le menu de Jellyfin, à la même adresse : il doit avoir l'air d'en faire partie. Sa
charte est donc celle de Jellyfin, relevée sur le serveur et non choisie ici :

- `/config/branding.xml` du pod Jellyfin (aussi servi par `GET /Branding/Css`) importe
  [ElegantFin](https://github.com/lscambo13/ElegantFin) `@main`, version **v26.09.05** au moment du relevé.
- Le thème n'a qu'un mode sombre (ni `prefers-color-scheme` ni variante claire).

Cette section remplace les couleurs, les polices et les deux premières lignes du tableau du §2 : Inter et l'accent
indigo viennent de LA TV, la cohérence avec elle passe avant la singularité de la page.

| Élément de la page | Valeur | Variable ElegantFin |
|---|---|---|
| Fond | `linear-gradient(0deg, #111827 35%, #1d2635)` | `--backgroundGradient` |
| Barre du haut, bulle de l'assistant | `rgba(30, 40, 54, .8)`, bord `#47505c` | `--headerColor`, `--borderColor` |
| Zone de saisie | `rgba(30, 40, 54, .9)` | `--drawerColor` |
| Champ de saisie | fond `#384252`, bord bleu `#2563eb` au focus | `--selectorBackgroundColor`, `--highlightOutlineColor` |
| Texte, texte secondaire, titres | `#d1d5db`, `#9ca3af`, `#fff` | `--textColor`, `--dimTextColor`, `--fullContrastColor` |
| « Envoyer », « Ouvrir LA TV », bulle de l'utilisateur | fond `#3d36b2`, bord `#756fe2`, texte `#fff` | `--btnSubmitColor`, `--btnSubmitBorderColor` |
| Boutons secondaires | fond `#1d2635`, texte `#fff` | `.raised` : `--lighterGradientPoint` |
| Point d'attente | `#756fe2` | `--accentHoverColor` |
| Erreur | barre `#d95454`, texte `#fff` | `--btnDeleteBorderColor` |
| Rayons | `.5em` champs et boutons, `1em` bulles, `.375em` pointe de bulle | `--smallRadius`, `--largeRadius`, `--smallerRadius` |
| Bordures | `.06em` | `--borderWidth` |
| Police | Inter variable, graisse 600 pour titres et boutons | `font-family: Inter, sans-serif` ; `h1, h2 { font-weight: 600 }` |

Toutes les couleurs viennent du thème, mais quatre associations du thème passent sous les seuils du §4. La page
garde la palette et change l'association :

| Association du thème | Contraste | Dans la page |
|---|---|---|
| Accent `#5d55e7` en texte ou en fond de bouton | 2,8:1 en texte, 5,4:1 sous du blanc | Jamais en texte ; les fonds pleins prennent `#3d36b2` (8,9:1 sous du blanc) |
| Bord des boutons et champs `#47505c` | 1,9:1 | `#9ca3af` (6:1), le bord que le thème donne aux champs au survol ; `#fff` au survol |
| Texte d'exemple du champ en `#9ca3af` | 4,0:1 | `#d1d5db` (6,9:1) ; le texte saisi est en `#fff` |
| Focus `#2563eb` seul | 2,9:1 | Anneau blanc de 3 px (le focus des cartes du thème), en plus du bord bleu du champ |

Non repris : les icônes Material Symbols (les boutons portent du texte), le flou d'arrière-plan (rien ne défile
sous la barre) et la police chargée depuis Google Fonts (la CSP l'interdit ; Inter est auto-hébergée, Fontsource
5.3.0, OFL-1.1, 48 Ko).

`tests/test_static.py` refuse toute couleur de `app.css` absente de cette palette. Le thème est importé en
`@main` : s'il change de palette, refaire le relevé (`kubectl -n jellyfin exec … cat /config/branding.xml`, puis
le bloc `:root` de la feuille importée) et mettre à jour `app.css`, ce tableau et le test.

## 10. Signalement depuis une fiche de LA TV (2026-11-19)

Parcours : fiche d'un film, d'une série, d'une saison ou d'un épisode dans LA TV → bouton « Signaler » → écran
« Quel est le souci ? » de l'assistant → la conversation, où l'assistant vérifie et propose la correction.

| Élément | Rôle |
|---|---|
| `.btnSignaler` (dans Jellyfin, posé par `jellyfin.js`) | Drapeau + « Signaler », dans la rangée de boutons de la fiche ; caché quand la fiche n'a rien à lire |
| `#report` | Écran de signalement, ouvert par `#signaler=<identifiant>` dans l'adresse |
| `#report-title` | Le titre signalé, lu dans Jellyfin : « série « From », saison 1, épisode 3 » |
| `input[name=reason]` | Six soucis au choix ; `value` est le texte envoyé à l'assistant |
| `#report-comment` | Précision facultative, 500 caractères |
| `#report-error` | « Choisis d'abord le souci. » (pas de bulle de validation native) |
| `#back` | « Retour à LA TV » : ramène à la fiche signalée |

L'écran est une page de l'assistant et non une fenêtre dans Jellyfin : la correction demande une confirmation au
message suivant, et le script injecté dans Jellyfin reste minuscule (il ne lit ni jeton ni contenu de la page).
Le bouton prend le style des boutons de fiche du thème, avec un libellé écrit (§2).

Essayé dans Firefox piloté (fiche factice aux feuilles de style de Jellyfin et du thème, faux serveur) : bouton,
ouverture, choix obligatoire, envoi, repli si la fiche est introuvable. Non essayé dans le vrai Jellyfin connecté
ni dans les applications mobiles.

## 11. Autour de la conversation (2026-11-20)

| Élément | Rôle |
|---|---|
| `#followups` « Tes demandes » | Au-dessus de la conversation : ce que la personne attend et où ça en est. « ✓ » devant ce qui est arrivé |
| `#status` | Pendant l'attente, la phrase de l'outil en cours (« Je regarde les fichiers… ») remplace le message générique |
| `#admin-open`, `#admin` | « Suivi de l'assistant », visible des seuls administrateurs de LA TV : quatre listes, aucun graphique |
| `.btnSignalerLecture` (dans Jellyfin) | Drapeau dans la barre du lecteur vidéo, icône seule comme ses voisins, avec `title` et `aria-label` |
| `.btnDemander` (dans Jellyfin) | « Demander ce titre à l'Assistant », sous le message d'une recherche sans résultat |

Le bouton du lecteur est la seule entorse à « un libellé écrit » (§2) : la barre du lecteur n'a pas la place d'un mot.
Il n'existe que dans le lecteur de Jellyfin web : l'application Android lit par défaut avec son lecteur intégré, sans ce bouton.

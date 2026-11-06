# Propositions de format Discord compact (2026-11-06)

Contexte : les embeds actuels sont trop verbeux quand un flux sort plusieurs CVE.
4 agents design sur 4 modèles, 3 propositions chacun (mockups + budgets en unités UTF-16) :
page de comparaison → `docs/discord-message-designs.html` (ouvrir dans le navigateur, choisir modèle+lettre).

| Modèle | A | B | C | Verdict du modèle |
|---|---|---|---|---|
| GLM 5.3 | 1 CVE = 1 embed, 3 fields inline (~650 u) | Digest 1 embed, tableau code-block (~700 u) | Digest + détail CVE chaudes (~1400 u) | B bulk / C si ops depuis Discord |
| Deepseek | Carte CVE, 1 msg/CVE (~700 u) | Digest tableau + top détail, 1 msg/feed (~800 u) | Texte plat `content` (~380 u/CVE) | B défaut, A si 1 CVE hot, C dégradé |
| Mistral Large 4 | Fiche CVE + récap tableau (~630 u) | Digest unique tableau, 1 msg (~775 u) | Hybride digest + fiches CVE chaudes (~890 u) | C canal partagé / B #alertes |
| Opus 5 (xhigh) | Fiche flash 1 embed/CVE (~315 u) | Digest triage 1 embed, tableau + actions + boutons (~530 u) | 2 étages content+embeds+spoiler (~1435 u) | **Hybride B défaut / A repli**, détail en thread |

Points de convergence des 4 modèles : unité de lecture = CVE ou lot trié ; garder uniquement
quoi/risque/action ; sévérité en couleur + emoji ; liens en boutons (max 5) ; allowed_mentions off ;
jamais de payload ; détail CTI (chaîne/TTP/IoC/détection) hors de l'embed (rapport .md ou thread).

## Choix retenu (2026-11-06)

**DS-C** (Deepseek, proposition C) : texte plat `content`, pas d'embed — ~380 car./CVE, 4 lignes par CVE, ≤5 CVE/message (découpage à 2000 car.). Implémenté comme `DISCORD_FORMAT=text` (défaut), mode `embed` conservé en `DISCORD_FORMAT=embed`. Canaries réels envoyés sur webhook temporaire par les 4 modèles pour validation visuelle.

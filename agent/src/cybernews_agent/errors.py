"""Erreurs métier : UserInputError distingue une saisie utilisateur invalide (message affiché tel quel)
d'une ValueError de programmation/config, que les sites d'appel peuvent ainsi discriminer."""


class UserInputError(ValueError):
    """Saisie invalide côté utilisateur (ex. URL de flux refusée) : le message est français et affichable tel quel."""


import httpx


class URLRefused(httpx.HTTPError):
    """Refus de politique (https obligatoire, adresse non publique, redirection refusée) levé par feeds.stream_public.

    Sous-classe de httpx.HTTPError : les sites d'appel génériques continuent de fonctionner,
    et validate_feed distingue le refus de politique par le type, pas par le texte du message.
    """

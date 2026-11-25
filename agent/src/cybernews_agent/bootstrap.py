"""Bootstrap partagé : helpers de construction utilisés par pipeline ET delivery (bot/digest).

Module feuille intermédiaire : pipeline et delivery importent ici, jamais l'inverse —
la dépendance pipeline → delivery ne concerne plus que la notification Discord.
"""

import logging
from pathlib import Path

from pydantic_ai.models import Model  # noqa: F401  (ré-exporté pour les annotations)

from .config import Settings
from .intel.architecture import Architecture, load_seed
from .intel.watchlist import CompiledRule, compile_rules
from .store import Store

log = logging.getLogger('cybernews.pipeline')


def anchor_messages(store: Store | None, delivered: object, json_path: Path, feed: str) -> None:
    """Ids des messages postés → rapport : un thread ouvert dessus a le même id (Q&A en thread)."""
    ids = getattr(delivered, 'message_ids', ())
    if store is None or not ids:
        return
    try:
        store.discord_messages_save(ids, json_path, feed)
    except Exception:  # le Q&A est accessoire : ne jamais casser la comptabilité de livraison
        log.exception('discord_messages_save failed')


def load_architecture(settings: Settings, store: Store) -> Architecture | None:
    """Carte d'architecture courante (graine YAML complétée, puis lue du magasin) ; None si désactivée ou vide."""
    if not settings.architecture_enabled:
        return None
    sla = None
    if settings.architecture_config:
        try:
            seed = load_seed(settings.architecture_config)
            store.arch_seed(seed)
            sla = seed['sla'] or None
        except Exception:  # YAML invalide, TypeError d'un champ mal typé… : jamais bloquer les rapports pour ça
            log.exception('architecture: graine illisible, carte courante conservée')
    layers = store.arch_layers()
    if not layers:
        return None
    arch = Architecture(layers, store.arch_deps(), store.arch_components(), sla=sla,
                        max_components=settings.architecture_max_components)
    for w in arch.warnings:
        log.warning('architecture: %s', w)
    return arch


def load_watch_rules(settings: Settings, store: Store, arch: Architecture | None = None) -> list[CompiledRule]:
    """Règles de périmètre : whitelist (seed GitOps inclus) puis composants de la carte. Une fois par run."""
    rules: list[CompiledRule] = []
    if settings.whitelist_enabled:
        for p in settings.whitelist_seed:
            store.watchlist_add(p, source='values')  # INSERT OR IGNORE : ne supprime jamais les entrées du bot
        rules, wwarnings = compile_rules(store.watchlist_all(), max_entries=settings.whitelist_max_entries)
        for w in wwarnings:
            log.warning('watchlist: %s', w)
    if arch is not None:
        by_norm = {r.norm: r for r in rules}
        for r in arch.rules:
            mine = by_norm.get(r.norm)
            if mine is None:
                rules.append(r)
            elif not set(r.aliases) <= set(mine.aliases):  # la whitelist garde son tag, la carte lui prête ses alias
                mine.add_aliases(r.aliases)
    return rules

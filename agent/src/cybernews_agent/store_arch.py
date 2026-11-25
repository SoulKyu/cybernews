"""Store v7 : carte d'architecture (couches, composants, dépendances).

Mixin de store.Store : attend self._db (sqlite3.Connection ouverte par Store.__init__).
"""

import json
import sqlite3
from datetime import datetime
from typing import Iterable

from .intel.architecture import MAX_ALIASES, has_cycle
from .intel.watchlist import normalize


class ArchStoreMixin:
    _db: sqlite3.Connection  # contrat d'hôte : fourni par store.Store.__init__
    # --- v7 : carte d'architecture ---

    def _arch_row(self, name: str) -> tuple | None:
        return self._db.execute(
            'SELECT id, name, norm, layer, aliases, source, disabled FROM arch_components WHERE norm = ?',
            (normalize(name),)).fetchone()

    def _arch_layer_exists(self, layer_id: str) -> bool:
        return self._db.execute('SELECT 1 FROM arch_layers WHERE id = ?', (layer_id,)).fetchone() is not None

    def arch_seed(self, seed: dict) -> None:
        """Complète la carte avec la graine, sans jamais écraser ni ressusciter une modification du bot.

        Les dépendances d'une couche ne sont graînées qu'à sa création : en retirer une via le bot persiste.
        """
        now = datetime.now().astimezone().isoformat()
        for pos, layer in enumerate(seed['layers']):
            cur = self._db.execute(
                "INSERT OR IGNORE INTO arch_layers (id, label, exposure, transversal, source, position)"
                " VALUES (?, ?, ?, ?, 'seed', ?)",
                (layer['id'], layer['label'], layer['exposure'], int(layer['transversal']), pos))
            if cur.rowcount > 0:
                self._db.executemany('INSERT OR IGNORE INTO arch_deps (from_layer, to_layer) VALUES (?, ?)',
                                     [(layer['id'], d) for d in layer['depends_on']])
            for c in layer['components']:
                self._db.execute(
                    "INSERT OR IGNORE INTO arch_components (name, norm, layer, aliases, source, added_at)"
                    " VALUES (?, ?, ?, ?, 'seed', ?)",
                    (c['name'], normalize(c['name']), layer['id'], json.dumps(c['aliases']), now))
        self._db.commit()

    def arch_layers(self) -> list[dict]:
        rows = self._db.execute(
            'SELECT id, label, exposure, transversal, source FROM arch_layers ORDER BY position, rowid').fetchall()
        return [{'id': r[0], 'label': r[1], 'exposure': r[2], 'transversal': bool(r[3]), 'source': r[4]} for r in rows]

    def arch_deps(self) -> dict[str, list[str]]:
        deps: dict[str, list[str]] = {layer['id']: [] for layer in self.arch_layers()}
        for a, b in self._db.execute('SELECT from_layer, to_layer FROM arch_deps ORDER BY rowid'):
            if a in deps:
                deps[a].append(b)
        return deps

    def arch_components(self, include_disabled: bool = False) -> list[dict]:
        rows = self._db.execute(
            'SELECT id, name, norm, layer, aliases, source, disabled FROM arch_components'
            + ('' if include_disabled else ' WHERE disabled = 0') + ' ORDER BY id').fetchall()
        return [{'id': r[0], 'name': r[1], 'norm': r[2], 'layer': r[3], 'aliases': json.loads(r[4]),
                 'source': r[5], 'disabled': bool(r[6])} for r in rows]

    def arch_component_add(self, name: str, layer: str, aliases: list[str], added_by: str) -> str:
        """'ok' | 'revived' (composant de graine retiré, réactivé) | 'exists' | 'no_layer'."""
        if not self._arch_layer_exists(layer):
            return 'no_layer'
        row = self._arch_row(name)
        if row is not None:
            if not row[6]:
                return 'exists'
            self._db.execute('UPDATE arch_components SET disabled = 0, name = ?, layer = ?, aliases = ?, added_by = ?'
                             ' WHERE id = ?', (name, layer, json.dumps(aliases), added_by, row[0]))
            self._db.commit()
            return 'revived'
        self._db.execute(
            "INSERT INTO arch_components (name, norm, layer, aliases, source, added_by, added_at)"
            " VALUES (?, ?, ?, ?, 'bot', ?, ?)",
            (name, normalize(name), layer, json.dumps(aliases), added_by, datetime.now().astimezone().isoformat()))
        self._db.commit()
        return 'ok'

    def arch_component_edit(self, name: str, *, new_name: str | None = None, layer: str | None = None,
                            add_aliases: Iterable[str] = (), remove_aliases: Iterable[str] = ()) -> str:
        """'ok' | 'missing' | 'no_layer' | 'exists' (nom déjà pris) | 'too_many_aliases'."""
        row = self._arch_row(name)
        if row is None or row[6]:
            return 'missing'
        if layer is not None and not self._arch_layer_exists(layer):
            return 'no_layer'
        shown, norm = row[1], row[2]
        tombstone = None
        if new_name is not None:
            if normalize(new_name) == norm:
                shown = new_name  # changement de casse ou de ponctuation seul
            else:
                other = self._arch_row(new_name)
                if other is not None and not other[6]:
                    return 'exists'
                if other is not None:  # ancien nom d'un composant de graine renommé : on le libère
                    self._db.execute('DELETE FROM arch_components WHERE id = ?', (other[0],))
                shown, norm = new_name, normalize(new_name)
                if row[5] == 'seed':
                    tombstone = (row[1], row[2], row[3])
        drop = {normalize(a) for a in remove_aliases}
        aliases = [a for a in json.loads(row[4]) if normalize(a) not in drop]
        have = {normalize(a) for a in aliases}
        for a in add_aliases:
            if normalize(a) not in have:
                aliases.append(a)
                have.add(normalize(a))
        if len(aliases) > MAX_ALIASES:
            self._db.rollback()
            return 'too_many_aliases'
        self._db.execute('UPDATE arch_components SET name = ?, norm = ?, layer = ?, aliases = ? WHERE id = ?',
                         (shown, norm, layer or row[3], json.dumps(aliases), row[0]))
        if tombstone is not None:
            # la graine recréerait l'ancien nom à chaque cycle : une ligne désactivée l'en empêche
            self._db.execute(
                "INSERT OR IGNORE INTO arch_components (name, norm, layer, aliases, source, disabled, added_at)"
                " VALUES (?, ?, ?, '[]', 'seed', 1, ?)",
                (tombstone[0], tombstone[1], tombstone[2], datetime.now().astimezone().isoformat()))
        self._db.commit()
        return 'ok'

    def arch_component_remove(self, name: str) -> str:
        """'deleted' (ajout du bot) | 'disabled' (graine : ne revient pas à la re-graine) | 'missing'."""
        row = self._arch_row(name)
        if row is None or row[6]:
            return 'missing'
        if row[5] == 'seed':
            self._db.execute('UPDATE arch_components SET disabled = 1 WHERE id = ?', (row[0],))
            result = 'disabled'
        else:
            self._db.execute('DELETE FROM arch_components WHERE id = ?', (row[0],))
            result = 'deleted'
        self._db.commit()
        return result

    def arch_layer_add(self, layer_id: str, label: str, exposure: str) -> str:
        if self._arch_layer_exists(layer_id):
            return 'exists'
        pos = self._db.execute('SELECT COALESCE(MAX(position), -1) + 1 FROM arch_layers').fetchone()[0]
        self._db.execute("INSERT INTO arch_layers (id, label, exposure, transversal, source, position)"
                         " VALUES (?, ?, ?, 0, 'bot', ?)", (layer_id, label, exposure, pos))
        self._db.commit()
        return 'ok'

    def arch_layer_set(self, layer_id: str, *, exposure: str | None = None, transversal: bool | None = None) -> str:
        if not self._arch_layer_exists(layer_id):
            return 'missing'
        if exposure is not None:
            self._db.execute('UPDATE arch_layers SET exposure = ? WHERE id = ?', (exposure, layer_id))
        if transversal is not None:
            self._db.execute('UPDATE arch_layers SET transversal = ? WHERE id = ?', (int(transversal), layer_id))
        self._db.commit()
        return 'ok'

    def arch_dep_set(self, from_layer: str, to_layer: str, present: bool) -> str:
        """'ok' | 'missing' (couche inconnue) | 'cycle' (dépendance circulaire ou sur elle-même, rien n'est écrit)."""
        if not (self._arch_layer_exists(from_layer) and self._arch_layer_exists(to_layer)):
            return 'missing'
        if present:
            deps = self.arch_deps()
            deps[from_layer] = [*deps.get(from_layer, []), to_layer]
            if from_layer == to_layer or has_cycle(deps):
                return 'cycle'
            self._db.execute('INSERT OR IGNORE INTO arch_deps (from_layer, to_layer) VALUES (?, ?)',
                             (from_layer, to_layer))
        else:
            self._db.execute('DELETE FROM arch_deps WHERE from_layer = ? AND to_layer = ?', (from_layer, to_layer))
        self._db.commit()
        return 'ok'

    def arch_layer_remove(self, layer_id: str) -> str:
        """'ok' | 'missing' | 'populated' (composants actifs) | 'protected' (couche de graine : elle reviendrait)."""
        row = self._db.execute('SELECT source FROM arch_layers WHERE id = ?', (layer_id,)).fetchone()
        if row is None:
            return 'missing'
        if row[0] == 'seed':
            return 'protected'
        if self._db.execute('SELECT 1 FROM arch_components WHERE layer = ? AND disabled = 0', (layer_id,)).fetchone():
            return 'populated'
        self._db.execute('DELETE FROM arch_deps WHERE from_layer = ? OR to_layer = ?', (layer_id, layer_id))
        self._db.execute('DELETE FROM arch_layers WHERE id = ?', (layer_id,))
        self._db.commit()
        return 'ok'


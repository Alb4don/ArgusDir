from __future__ import annotations

from importlib import metadata

from argusdir.errors import InputError

PLUGIN_GROUP = "argusdir.plugins"


class Registry:
    def __init__(self, label):
        self.label = label
        self._items = {}

    def register(self, name, item=None):
        def store(value):
            if name in self._items:
                raise InputError(f"{self.label} '{name}' is already registered")
            self._items[name] = value
            return value

        return store if item is None else store(item)

    def get(self, name):
        try:
            return self._items[name]
        except KeyError:
            raise InputError(f"unknown {self.label}: {name}") from None

    def names(self):
        return tuple(self._items)

    def items(self):
        return tuple(self._items.items())


exporters = Registry("output format")
generators = Registry("candidate strategy")
verifiers = Registry("content check")


def _entry_points():
    found = metadata.entry_points()
    if hasattr(found, "select"):
        return list(found.select(group=PLUGIN_GROUP))
    return list(found.get(PLUGIN_GROUP, []))


def load_plugins(names):
    if not names:
        return []
    available = {point.name: point for point in _entry_points()}
    loaded = []
    for name in names:
        point = available.get(name)
        if point is None:
            raise InputError(f"plugin '{name}' is not installed")
        try:
            register = point.load()
            register(exporters=exporters, generators=generators, verifiers=verifiers)
        except InputError:
            raise
        except Exception as exc:
            raise InputError(f"plugin '{name}' could not be loaded") from exc
        loaded.append(name)
    return loaded

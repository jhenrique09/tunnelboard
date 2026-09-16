# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Plugin discovery inside a driver image.

Exactly one plugin is installed per image, so discovery exists to bind the image to
its plugin declaratively rather than to choose between vendors at runtime. Finding
zero or several is a build error and is reported as one.
"""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Iterable

from .plugin import TunnelPlugin


ENTRY_POINT_GROUP = "tunnelboard_tunnel_drivers"


class RegistryError(RuntimeError):
    """The image does not contain exactly one usable plugin."""


def discover(group: str = ENTRY_POINT_GROUP) -> dict[str, type[TunnelPlugin]]:
    """Load every registered plugin class, keyed by its declared kind."""
    found: dict[str, type[TunnelPlugin]] = {}
    for entry in _entries(group):
        try:
            loaded = entry.load()
        except Exception as error:  # noqa: BLE001 - a broken image must say so
            raise RegistryError(
                f"driver plugin {entry.name!r} could not be loaded: {error}"
            ) from error
        if not isinstance(loaded, type) or not issubclass(loaded, TunnelPlugin):
            raise RegistryError(
                f"driver plugin {entry.name!r} is not a TunnelPlugin subclass"
            )
        if not loaded.kind:
            raise RegistryError(f"driver plugin {entry.name!r} declares no kind")
        if loaded.kind in found and found[loaded.kind] is not loaded:
            raise RegistryError(f"two plugins claim the kind {loaded.kind!r}")
        found[loaded.kind] = loaded
    return found


def resolve(kind: str, group: str = ENTRY_POINT_GROUP) -> type[TunnelPlugin]:
    """Return the single plugin this image installs, refusing a mismatch."""
    available = discover(group)
    if not available:
        raise RegistryError(
            "this image installs no tunnel driver plugin; it cannot serve any connection"
        )
    plugin = available.get(kind)
    if plugin is None:
        installed = ", ".join(sorted(available))
        raise RegistryError(
            f"this image runs {installed}; the configuration asks for {kind!r}"
        )
    return plugin


def sole(group: str = ENTRY_POINT_GROUP) -> type[TunnelPlugin]:
    """Return the installed plugin when the caller has no configuration yet.

    `tunnelboard-driver capabilities` runs before any connection exists, so it answers
    for whatever this image contains.
    """
    available = discover(group)
    if len(available) != 1:
        raise RegistryError(
            f"a driver image must install exactly one plugin; found {len(available)}"
        )
    return next(iter(available.values()))


def _entries(group: str) -> Iterable:
    return entry_points(group=group)

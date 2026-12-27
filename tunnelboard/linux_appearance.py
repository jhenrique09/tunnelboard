# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The desktop's light or dark preference, from the freedesktop settings portal."""

from __future__ import annotations

from typing import Any, Callable

PORTAL_NAME = "org.freedesktop.portal.Desktop"
PORTAL_PATH = "/org/freedesktop/portal/desktop"
SETTINGS_INTERFACE = "org.freedesktop.portal.Settings"
APPEARANCE = "org.freedesktop.appearance"
COLOR_SCHEME = "color-scheme"
PORTAL_TIMEOUT_MS = 1000
# The portal's values; zero, or anything newer, states no preference.
PREFERENCES = {1: True, 2: False}


class LinuxAppearance:
    """Read the preference once, then follow the portal's change signal."""

    def __init__(self, connect: Callable[[], tuple[Any, Any, Any]] | None = None) -> None:
        self._connect = connect or _session_bus
        self._bus: tuple[Any, Any, Any] | None = None
        self._asked = False
        self._prefers_dark: bool | None = None
        self._subscribed = False
        self._changed: Callable[[], None] | None = None

    def prefers_dark(self) -> bool | None:
        """Whether the desktop prefers dark, or None when it does not say."""
        # Asked once: a portal that does not answer must not delay every new icon.
        if not self._asked:
            self._asked = True
            try:
                gio, glib, bus = self._session()
                # `ReadOne` is missing from older portals; `Read` nests the value.
                reply = bus.call_sync(
                    PORTAL_NAME,
                    PORTAL_PATH,
                    SETTINGS_INTERFACE,
                    "Read",
                    glib.Variant("(ss)", (APPEARANCE, COLOR_SCHEME)),
                    None,
                    gio.DBusCallFlags.NONE,
                    PORTAL_TIMEOUT_MS,
                    None,
                )
                self._prefers_dark = PREFERENCES.get(reply.unpack()[0])
            except Exception:  # No bindings, no session bus, or no such setting.
                self._prefers_dark = None
        return self._prefers_dark

    def watch(self, changed: Callable[[], None]) -> None:
        """Call back when the preference changes; call this on the GTK thread."""
        self._changed = changed
        if self._subscribed:
            return
        try:
            gio, _glib, bus = self._session()
            bus.signal_subscribe(
                PORTAL_NAME,
                SETTINGS_INTERFACE,
                "SettingChanged",
                PORTAL_PATH,
                APPEARANCE,
                gio.DBusSignalFlags.NONE,
                self._on_setting_changed,
            )
            self._subscribed = True
        except Exception:
            return

    def _session(self) -> tuple[Any, Any, Any]:
        if self._bus is None:
            self._bus = self._connect()
        return self._bus

    def _on_setting_changed(self, *arguments: Any) -> None:
        _namespace, key, value = arguments[5].unpack()
        if key != COLOR_SCHEME:
            return
        preference = PREFERENCES.get(value)
        if self._asked and preference == self._prefers_dark:
            return
        self._asked = True
        self._prefers_dark = preference
        if self._changed is not None:
            self._changed()


def _session_bus() -> tuple[Any, Any, Any]:
    from gi.repository import Gio, GLib

    return Gio, GLib, Gio.bus_get_sync(Gio.BusType.SESSION, None)


linux_appearance = LinuxAppearance()

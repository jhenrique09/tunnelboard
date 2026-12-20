# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Persistent desktop preferences and login-start integration."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from .errors import TunnelBoardError
from .localization import SUPPORTED_PREFERENCES


class AutostartController(Protocol):
    def enabled(self) -> bool: ...

    def reconcile(self) -> bool: ...

    def enable(self) -> None: ...

    def disable(self) -> None: ...


@dataclass(frozen=True)
class ApplicationPreferences:
    show_in_tray: bool = True
    start_at_login: bool = False
    locale: str = "system"
    # Routed websites show TunnelBoard's page while their connection is down.
    unavailable_page: bool = True

    def to_dict(self) -> dict[str, bool | str]:
        return asdict(self)


def unavailable_page_enabled(path: Path) -> bool:
    """Read only the unavailable-page preference, defaulting to on.

    For read-only callers such as the prerequisite check, which must not fail
    because the preference file is missing or was written by another release.
    """
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return True
    value = document.get("unavailable_page", True) if isinstance(document, dict) else True
    return value if isinstance(value, bool) else True


class PreferenceService:
    """Store app-owned preferences and delegate OS login entries explicitly."""

    def __init__(self, path: Path, autostart: AutostartController) -> None:
        self.path = path
        self.autostart = autostart

    def read(self) -> ApplicationPreferences:
        preferences, _migration_required = self._load()
        return preferences

    def reconcile_autostart(self) -> bool:
        preferences, migration_required = self._load()
        changed = False
        if preferences.start_at_login:
            changed = self.autostart.reconcile()
        if migration_required:
            self._write(
                preferences.show_in_tray,
                preferences.start_at_login,
                preferences.locale,
                preferences.unavailable_page,
            )
        return changed

    def update(
        self,
        *,
        show_in_tray: bool,
        start_at_login: bool,
        locale: str = "system",
        unavailable_page: bool | None = None,
    ) -> ApplicationPreferences:
        if locale not in SUPPORTED_PREFERENCES:
            raise TunnelBoardError("application locale is invalid")
        if unavailable_page is None:
            unavailable_page = self.read().unavailable_page
        if not isinstance(unavailable_page, bool):
            raise TunnelBoardError("the unavailable page preference is invalid")
        previous_autostart = self.autostart.enabled()
        if start_at_login:
            if previous_autostart:
                self.autostart.reconcile()
            else:
                self.autostart.enable()
        elif previous_autostart:
            self.autostart.disable()
        try:
            self._write(show_in_tray, start_at_login, locale, unavailable_page)
        except Exception:
            if start_at_login != previous_autostart:
                try:
                    (self.autostart.enable if previous_autostart else self.autostart.disable)()
                except Exception:
                    pass
            raise
        return self.read()

    def _load(self) -> tuple[ApplicationPreferences, bool]:
        if not self.path.exists() and not self.path.is_symlink():
            start_at_login = self.autostart.enabled()
            return ApplicationPreferences(start_at_login=start_at_login), start_at_login
        if self.path.is_symlink() or not self.path.is_file():
            raise TunnelBoardError(f"application preferences path is invalid: {self.path}")
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise TunnelBoardError("application preferences are invalid") from error
        if not isinstance(document, dict) or not isinstance(
            document.get("show_in_tray"), bool
        ):
            raise TunnelBoardError("application preferences are invalid")
        # Keys another release added are ignored rather than refused (owner
        # decision D3): refusing them broke monitoring after a downgrade.
        if "start_at_login" not in document:
            return (
                ApplicationPreferences(
                    show_in_tray=document["show_in_tray"],
                    start_at_login=self.autostart.enabled(),
                ),
                True,
            )
        if not isinstance(document["start_at_login"], bool):
            raise TunnelBoardError("application preferences are invalid")
        if "locale" not in document:
            return (
                ApplicationPreferences(
                    show_in_tray=document["show_in_tray"],
                    start_at_login=document["start_at_login"],
                ),
                True,
            )
        unavailable_page = document.get("unavailable_page", True)
        if not isinstance(unavailable_page, bool):
            raise TunnelBoardError("application preferences are invalid")
        locale = document["locale"]
        if locale not in SUPPORTED_PREFERENCES:
            # A language added by a newer release falls back to the system one.
            locale = "system"
        # A missing unavailable_page means its default; the file is not rewritten
        # just to add it, so an older release can still read it.
        return (
            ApplicationPreferences(
                show_in_tray=document["show_in_tray"],
                start_at_login=document["start_at_login"],
                locale=locale,
                unavailable_page=unavailable_page,
            ),
            False,
        )

    def _unknown_entries(self) -> dict[str, object]:
        """Entries another release wrote, kept so a round trip does not drop them."""
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return {}
        if not isinstance(document, dict):
            return {}
        known = {field for field in ApplicationPreferences.__dataclass_fields__}
        return {key: value for key, value in document.items() if key not in known}

    def _write(
        self,
        show_in_tray: bool,
        start_at_login: bool,
        locale: str,
        unavailable_page: bool = True,
    ) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.path.parent.chmod(0o700)
        if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()):
            raise TunnelBoardError(f"application preferences path is invalid: {self.path}")
        temporary = self.path.with_name(
            f".{self.path.name}.tunnelboard-{os.getpid()}-{secrets.token_hex(4)}"
        )
        unknown = self._unknown_entries() if self.path.is_file() else {}
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(
                    {
                        **unknown,
                        "show_in_tray": show_in_tray,
                        "start_at_login": start_at_login,
                        "locale": locale,
                        "unavailable_page": unavailable_page,
                    },
                    stream,
                    indent=2,
                )
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

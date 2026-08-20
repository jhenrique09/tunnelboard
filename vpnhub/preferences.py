"""Persistent desktop preferences and login-start integration."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from .errors import VpnHubError


class AutostartController(Protocol):
    def enabled(self) -> bool: ...

    def enable(self) -> None: ...

    def disable(self) -> None: ...


@dataclass(frozen=True)
class ApplicationPreferences:
    show_in_tray: bool = True
    start_at_login: bool = False

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


class PreferenceService:
    """Store app-owned preferences and delegate OS login entries explicitly."""

    def __init__(self, path: Path, autostart: AutostartController) -> None:
        self.path = path
        self.autostart = autostart

    def read(self) -> ApplicationPreferences:
        show_in_tray = True
        if self.path.exists() or self.path.is_symlink():
            if self.path.is_symlink() or not self.path.is_file():
                raise VpnHubError(f"application preferences path is invalid: {self.path}")
            try:
                document = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as error:
                raise VpnHubError("application preferences are invalid") from error
            if (
                not isinstance(document, dict)
                or set(document) != {"show_in_tray"}
                or not isinstance(document["show_in_tray"], bool)
            ):
                raise VpnHubError("application preferences are invalid")
            show_in_tray = document["show_in_tray"]
        return ApplicationPreferences(
            show_in_tray=show_in_tray,
            start_at_login=self.autostart.enabled(),
        )

    def update(
        self, *, show_in_tray: bool, start_at_login: bool
    ) -> ApplicationPreferences:
        previous_autostart = self.autostart.enabled()
        if start_at_login != previous_autostart:
            (self.autostart.enable if start_at_login else self.autostart.disable)()
        try:
            self._write(show_in_tray)
        except Exception:
            if start_at_login != previous_autostart:
                try:
                    (self.autostart.enable if previous_autostart else self.autostart.disable)()
                except Exception:
                    pass
            raise
        return self.read()

    def _write(self, show_in_tray: bool) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.path.parent.chmod(0o700)
        if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()):
            raise VpnHubError(f"application preferences path is invalid: {self.path}")
        temporary = self.path.with_name(
            f".{self.path.name}.vpnhub-{os.getpid()}-{secrets.token_hex(4)}"
        )
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump({"show_in_tray": show_in_tray}, stream, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

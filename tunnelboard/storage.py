# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Atomic local configuration persistence."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Callable

from .core import load_settings
from .errors import TunnelBoardError


ConfigDocument = dict[str, object]
ConfigMutation = Callable[[ConfigDocument], ConfigDocument]


class ConfigRepository:
    """Read and atomically replace the local JSON source of truth."""

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self._lock = threading.RLock()

    def read(self) -> ConfigDocument:
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            raise TunnelBoardError(f"configuration file not found: {self.path}") from error
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise TunnelBoardError(f"invalid JSON in {self.path}: {error}") from error
        if not isinstance(document, dict):
            raise TunnelBoardError("configuration must be a JSON object")
        return document

    def replace(self, document: ConfigDocument) -> None:
        with self._lock:
            self._replace_locked(document)

    def mutate(self, mutation: ConfigMutation) -> ConfigDocument:
        with self._lock:
            updated = mutation(self.read())
            self._replace_locked(updated)
            return updated

    def _replace_locked(self, document: ConfigDocument) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", dir=self.path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(document, stream, indent=2, ensure_ascii=False)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            load_settings(temporary)
            os.replace(temporary, self.path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise

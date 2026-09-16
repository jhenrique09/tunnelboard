# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read desktop clipboard text only for an explicit authenticated paste action."""

from __future__ import annotations

import platform
import subprocess

from .errors import TunnelBoardError


def read_desktop_clipboard() -> str | None:
    """Use the macOS text pasteboard; other platforms retain browser handling."""
    if platform.system() != "Darwin":
        return None
    try:
        result = subprocess.run(
            ["/usr/bin/pbpaste", "-Prefer", "txt"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            check=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise TunnelBoardError("clipboard text is unavailable") from None
    if len(result.stdout) > 65536:
        raise TunnelBoardError("clipboard text is too large")
    return result.stdout

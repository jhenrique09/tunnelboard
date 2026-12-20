# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read or write desktop clipboard text only for an explicit authenticated action."""

from __future__ import annotations

import platform
import subprocess

from .errors import TunnelBoardError

MAX_CLIPBOARD_TEXT = 65536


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
    if len(result.stdout) > MAX_CLIPBOARD_TEXT:
        raise TunnelBoardError("clipboard text is too large")
    return result.stdout


def write_desktop_clipboard(text: str) -> bool:
    """Copy text with the macOS pasteboard; elsewhere report that the browser must.

    The text travels on stdin, never in an argument list, and is never logged.
    """
    if not isinstance(text, str) or not text or len(text) > MAX_CLIPBOARD_TEXT:
        raise TunnelBoardError("clipboard text is invalid")
    if platform.system() != "Darwin":
        return False
    try:
        subprocess.run(
            ["/usr/bin/pbcopy"],
            input=text,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            check=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise TunnelBoardError("clipboard text could not be copied") from None
    return True

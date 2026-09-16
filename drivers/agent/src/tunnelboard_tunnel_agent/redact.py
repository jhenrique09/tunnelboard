# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Sanitize vendor output before it can reach a log, an event, or the host.

Vendor clients print credentials, cookies, and complete sign-in URLs into their
normal output. Everything leaving the driver boundary passes through here, so the
question is never "did this particular call remember to redact".
"""

from __future__ import annotations

import re


PLACEHOLDER = "[redacted]"
MAX_LINE = 500

# Ordered from most specific to least. Each pattern keeps the identifying prefix
# so an operator can still tell *which* value was withheld.
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Session material by name, in headers, cookies, JSON, and key=value output.
    (
        re.compile(
            r"(?i)\b(svpncookie|set-cookie|cookie|authorization|bearer|token|"
            r"assertion|samlresponse|auth_id|session[_-]?id|username|user|passwd|password|"
            r"passphrase|secret|otp|api[_-]?key)\b\s*[:=]\s*\S+"
        ),
        r"\1=" + PLACEHOLDER,
    ),
    # Any URL query string. A SAML sign-in URL is a credential once it carries one,
    # and the contract forbids a complete one from crossing the boundary.
    (re.compile(r"(https?://[^\s?#]+)\?[^\s]*"), r"\1?" + PLACEHOLDER),
    # Long opaque blobs that no legitimate status line needs to contain.
    (re.compile(r"\b[A-Za-z0-9+/_-]{64,}={0,2}\b"), PLACEHOLDER),
)


def redact(text: str) -> str:
    """Return `text` with known credential shapes replaced by a placeholder."""
    if not text:
        return ""
    cleaned = text.replace("\x00", "")
    for pattern, replacement in _PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_line(text: str, limit: int = MAX_LINE) -> str:
    """Redact and flatten one line to a bounded, single-line operator message."""
    return " ".join(redact(text).split())[:limit]


def redact_command(arguments: list[str]) -> str:
    """Render an argument array for logging without exposing what it carries.

    Secrets are never passed as arguments in the first place; this exists so an
    accidental one does not become the exception that proves it.
    """
    return " ".join(redact_line(argument, limit=120) for argument in arguments)

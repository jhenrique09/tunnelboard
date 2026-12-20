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

# Values that may hold several words (a passphrase, a client secret) and values
# that are a single token. A key may be quoted, as in JSON.
_SECRET_NAMES = r"passwd|password|passphrase|secret|client[_-]?secret"
_TOKEN_NAMES = (
    r"svpncookie|[\w-]*token|assertion|samlresponse|auth_id|session[_-]?id|"
    r"username|user|otp|api[_-]?key|code_verifier"
)
_QUOTED_VALUE = r""""(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'"""
_SINGLE_VALUE = r"""[^\s,;}\]"']+"""
# Further words belong to the value until something that looks like the next key.
_WORDS_VALUE = _SINGLE_VALUE + r"""(?:[ \t]+(?!["']?[\w.-]+["']?\s*[:=])[^\s,;}\]"']+)*"""

# Ordered from most specific to least. Each pattern keeps the identifying prefix
# so an operator can still tell *which* value was withheld.
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Whole header values: an Authorization scheme and its credential are separate
    # words, and a Cookie header carries any number of pairs with arbitrary names.
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization|set-cookie|cookie)\b[\"']?\s*[:=][^\r\n]*"
        ),
        r"\1=" + PLACEHOLDER,
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[^\s,;\"']+"), r"\1 " + PLACEHOLDER),
    # Session material by name, in headers, JSON, and key=value output.
    (
        re.compile(
            rf"""(?i)(["']?)\b({_SECRET_NAMES})\b\1\s*[:=]\s*(?:{_QUOTED_VALUE}|{_WORDS_VALUE})"""
        ),
        r"\2=" + PLACEHOLDER,
    ),
    (
        re.compile(
            rf"""(?i)(["']?)\b({_TOKEN_NAMES})\b\1\s*[:=]\s*(?:{_QUOTED_VALUE}|{_SINGLE_VALUE})"""
        ),
        r"\2=" + PLACEHOLDER,
    ),
    # Any URL query string. A SAML sign-in URL is a credential once it carries one,
    # and the contract forbids a complete one from crossing the boundary.
    (re.compile(r"(https?://[^\s?#]+)\?[^\s]*"), r"\1?" + PLACEHOLDER),
    # The same for a path without an origin, such as a logged request line.
    (re.compile(r"(?<![\w/:.?])(/[^\s?#\"']*)\?[^\s\"']+"), r"\1?" + PLACEHOLDER),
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

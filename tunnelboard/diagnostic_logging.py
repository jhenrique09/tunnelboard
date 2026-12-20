# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Redacted diagnostics shared by background work and desktop output."""

from __future__ import annotations

import re
import sys
import traceback


SENSITIVE_NAME = (
    r"password|passphrase|otp|access[_-]?token|refresh[_-]?token|token|"
    r"client[_-]?secret|secret|authorization|cookie|set-cookie|private[_-]?key"
)
QUOTED_SECRET = re.compile(
    rf"(?i)([\"']?(?:{SENSITIVE_NAME})[\"']?\s*[:=]\s*)([\"'])(.*?)(\2)"
)
# An unquoted value runs to the end of the line: a passphrase may hold spaces,
# and over-redacting the rest of a diagnostic line is the safe failure.
PLAIN_SECRET = re.compile(
    rf"(?i)(\b(?:{SENSITIVE_NAME})\b\s*[:=]\s*)([^\s\"'][^\r\n]*)"
)
BEARER_SECRET = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+")
AUTHORIZATION_SECRET = re.compile(
    r"(?i)(\bauthorization\s*:\s*)(?:Bearer|Basic)\s+[^\s,;]+"
)
URL_CREDENTIALS = re.compile(r"(://)[^/@\s:]+:[^/@\s]+@")
PRIVATE_BLOCK_START = re.compile(
    r"(?i)(-----BEGIN (?:[A-Z ]*PRIVATE KEY|CERTIFICATE)-----|"
    r"<(?:key|ca|cert|pkcs12|tls-auth|tls-crypt|password|passphrase|token|secret)>)"
)
PRIVATE_BLOCK_END = re.compile(
    r"(?i)(-----END (?:[A-Z ]*PRIVATE KEY|CERTIFICATE)-----|"
    r"</(?:key|ca|cert|pkcs12|tls-auth|tls-crypt|password|passphrase|token|secret)>)"
)


# A PEM key or an inline OpenVPN block is far shorter. A start marker with no end
# within this many lines stops suppressing, so one stray marker cannot silence
# every later diagnostic.
MAX_PRIVATE_BLOCK_LINES = 400


class DiagnosticRedactor:
    """Redact credentials and private blocks, including blocks split across writes."""

    def __init__(self) -> None:
        self._private_block = False
        self._private_lines = 0

    def redact(self, value: str) -> str:
        redacted: list[str] = []
        for line in value.splitlines(keepends=True):
            if self._private_block:
                self._private_lines += 1
                if PRIVATE_BLOCK_END.search(line):
                    self._private_block = False
                elif self._private_lines >= MAX_PRIVATE_BLOCK_LINES:
                    self._private_block = False
                    ending = "\n" if line.endswith(("\n", "\r")) else ""
                    redacted.append(f"[REDACTED UNTERMINATED SENSITIVE MATERIAL]{ending}")
                continue
            if PRIVATE_BLOCK_START.search(line):
                self._private_block = not bool(PRIVATE_BLOCK_END.search(line))
                self._private_lines = 0
                ending = "\n" if line.endswith(("\n", "\r")) else ""
                redacted.append(f"[REDACTED SENSITIVE MATERIAL]{ending}")
                continue
            line = AUTHORIZATION_SECRET.sub(r"\1[REDACTED]", line)
            line = BEARER_SECRET.sub(r"\1[REDACTED]", line)
            line = URL_CREDENTIALS.sub(r"\1[REDACTED]@", line)
            line = QUOTED_SECRET.sub(r"\1\2[REDACTED]\4", line)
            line = PLAIN_SECRET.sub(r"\1[REDACTED]", line)
            redacted.append(line)
        return "".join(redacted)


def report_exception(error: BaseException, *, context: str) -> None:
    """Write a traceback with credential-shaped values and private blocks redacted."""
    diagnostic = "".join(traceback.format_exception(type(error), error, error.__traceback__))
    redacted = DiagnosticRedactor().redact(f"{context}\n{diagnostic}")
    print(redacted, file=sys.stderr, end="" if redacted.endswith("\n") else "\n", flush=True)

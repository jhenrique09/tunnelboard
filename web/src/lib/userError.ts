// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

const TECHNICAL_MESSAGE_PATTERNS: readonly RegExp[] = [
  /\bpywebview\b/i,
  /\bdesktop[_ -]?bridge\b/i,
  /\bbridge\b.*\b(handshake|injected|invoke|ready)\b/i,
  /\btransport\b/i,
  /\bwebsocket\b/i,
  /failed to fetch/i,
  /networkerror/i,
  /load failed/i,
  /cannot read (?:properties|property)/i,
  /\bis not a function\b/i,
  /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/
];

/** Keep implementation and connectivity details out of operator-facing status UI. */
export function userFacingError(reason: unknown, fallback: string): string {
  if (!(reason instanceof Error)) return fallback;
  const message = reason.message.trim();
  if (!message || TECHNICAL_MESSAGE_PATTERNS.some((pattern) => pattern.test(message))) {
    return fallback;
  }
  return message;
}

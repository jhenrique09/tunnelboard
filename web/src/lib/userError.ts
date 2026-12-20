// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { ApiError } from '#lib/api/transport.ts';
import { hasStructuredMessage } from '#lib/i18n.ts';

/**
 * An error whose message was written for the operator, already localized. Only
 * these and coded backend errors reach the UI; anything else is engine or
 * transport wording (which differs between V8 and WebKit) and is replaced.
 */
export class OperatorError extends Error {}

/** Keep implementation and connectivity details out of operator-facing status UI. */
export function userFacingError(reason: unknown, fallback: string): string {
  if (reason instanceof ApiError) {
    // A code the SPA has no wording for would only show the generic text.
    return hasStructuredMessage(reason.body.code) && reason.body.code !== 'error.generic'
      ? reason.message
      : fallback;
  }
  if (reason instanceof OperatorError) {
    const message = reason.message.trim();
    return message || fallback;
  }
  return fallback;
}

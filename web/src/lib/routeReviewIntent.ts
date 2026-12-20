// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * A route-update notification opens the review for its connection. The browser
 * shell receives the request as a URL hash (`#/route-review/<connection>`); the
 * desktop shell queues an in-application action that the dashboard takes when
 * the status revision changes. Both reduce to the same intent here, so neither
 * the dashboard nor any component knows which shell asked.
 */

const CONNECTION_NAME = /^[a-z][a-z0-9-]{0,62}$/;
const HASH_PREFIX = '#/route-review/';

function connectionName(value: unknown): string | null {
  return typeof value === 'string' && CONNECTION_NAME.test(value) ? value : null;
}

/** The connection a `#/route-review/<connection>` hash names, or null. */
export function routeReviewFromHash(hash: string): string | null {
  if (!hash.startsWith(HASH_PREFIX)) return null;
  const raw = hash.slice(HASH_PREFIX.length);
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return null;
  }
  return connectionName(decoded);
}

/**
 * The connections whose review the taken in-application actions ask for, in
 * order and without repeats. Unknown kinds and malformed names are dropped.
 */
export function routeReviewsFromUiActions(items: unknown): string[] {
  if (!Array.isArray(items)) return [];
  const names: string[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const { kind, connection } = item as { kind?: unknown; connection?: unknown };
    const name = kind === 'route_review' ? connectionName(connection) : null;
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

/** The review to open when several were asked for at once: the most recent. */
export function latestRouteReview(names: string[]): string | null {
  return names.length ? names[names.length - 1] : null;
}

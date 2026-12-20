// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { HostTunProvider, VpnSnapshot } from '#lib/api/types.ts';
import { formatList, formatMessage, hasStructuredMessage, t } from '#lib/i18n.ts';

/** Operator wording for result fields the backend reports beside a success. */

function quoted(names: readonly string[]): string {
  return formatList(names.map((name) => `“${name}”`));
}

/**
 * Whether the routing history could be read for this snapshot. Older backends do
 * not send the flag, which means it was available.
 */
export function routingHistoryAvailable(snapshot: Pick<VpnSnapshot, 'routing_history_available'>): boolean {
  return snapshot.routing_history_available !== false;
}

/** Credentials an export could not include, or null when every one was included. */
export function omittedCredentialsNotice(names: readonly string[] | null | undefined): string | null {
  return names?.length ? t('transfer_omitted_credentials', { connections: quoted(names) }) : null;
}

/**
 * Connections a routing revision restore leaves without routes, internal DNS and
 * services, because they were created after that revision (owner decision D4).
 */
export function restoreClearsNotice(names: readonly string[] | null | undefined): string | null {
  return names?.length ? t('route_history_restore_clears', { connections: quoted(names) }) : null;
}

/**
 * The page certificate was not trusted during routing setup. A decline, a service
 * that did not come up in time, and a failed trust all leave the same next step:
 * install it later from Settings.
 */
export function setupCertificateNeedsNotice(outcome: unknown): boolean {
  return outcome === 'declined' || outcome === 'unavailable' || outcome === 'failed';
}

/** Uninstall could not remove the page authority's trust before deleting it. */
export function uninstallLeftCertificateTrusted(outcome: unknown): boolean {
  return outcome === 'left_trusted';
}

/** What the backend says about an unsupported host routing platform, localized. */
export function unsupportedHostRouting(
  provider: HostTunProvider | null
): { message: string; remediation: string | null } | null {
  if (!provider || provider.state !== 'unsupported') return null;
  const message = hasStructuredMessage(provider.message_code)
    ? formatMessage(provider.message_code, provider.message_arguments)
    : t('host_tun_state_unsupported');
  const remediation = provider.remediation_code && hasStructuredMessage(provider.remediation_code)
    ? formatMessage(provider.remediation_code)
    : null;
  return { message, remediation };
}

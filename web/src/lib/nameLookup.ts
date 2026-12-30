// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { NameLookup, VpnSummary } from '#lib/api/types.ts';
import { formatList, t } from '#lib/i18n.ts';

/**
 * "Find the VPN for an address", as data: what the answer means and which
 * connections a route may be added to. A name that a connection resolves is not
 * proof by itself, because a VPN's DNS usually resolves public names as well.
 */

export type LookupOutcome =
  /** A saved route already sends the name somewhere. */
  | 'owned'
  /** One VPN knows it and automatic lookup uses that answer. */
  | 'automatic'
  /** Only VPNs know it, and the operator chooses where it goes. */
  | 'found'
  /** It has an address without any VPN; a route is a preference, not a fix. */
  | 'public'
  /** Everyone who answered said no. */
  | 'unknown'
  /** Nobody answered, so nothing is known. */
  | 'no_answer';

export interface LookupPresentation {
  outcome: LookupOutcome;
  message: string;
  /** Connections a route for this name may be added to; empty when none is needed. */
  choices: string[];
  /** Connections that could not be asked, so that a "no" is never overstated. */
  notes: string[];
}

export function presentLookup(result: NameLookup, vpns: Array<Pick<VpnSummary, 'id' | 'container_running'>>): LookupPresentation {
  const { host, owner } = result;
  const named = (state: string) => result.results.filter((item) => item.state === state).map((item) => item.connection);
  const found = named('found');
  const unavailable = named('unavailable');
  const automatic = result.results.find((item) => item.routed)?.connection;

  if (owner !== null) {
    return {
      outcome: 'owned',
      message: t(unavailable.includes(owner) ? 'name_lookup_owned_unavailable' : 'name_lookup_owned', { host, connection: owner }),
      choices: [],
      notes: []
    };
  }
  if (automatic) {
    return {
      outcome: 'automatic',
      message: t(result.resolves_here ? 'name_lookup_automatic' : 'name_lookup_automatic_inactive', { host, connection: automatic }),
      choices: [],
      notes: []
    };
  }

  const running = new Set(vpns.filter((vpn) => vpn.container_running).map((vpn) => vpn.id));
  const stopped = unavailable.filter((name) => !running.has(name));
  const silent = unavailable.filter((name) => running.has(name));
  const notes = [
    ...(stopped.length ? [t('name_lookup_stopped', { names: formatList(stopped) })] : []),
    ...(silent.length ? [t('name_lookup_silent', { names: formatList(silent) })] : [])
  ];
  if (result.resolves_here) {
    return {
      outcome: 'public',
      message: t(found.length ? 'name_lookup_public' : 'name_lookup_public_only', { host }),
      choices: found,
      notes: []
    };
  }
  if (found.length) {
    return {
      outcome: 'found',
      message: found.length === 1
        ? t('name_lookup_found_one', { host, connection: found[0] })
        : t('name_lookup_found_many', { host }),
      choices: found,
      notes
    };
  }
  return named('unknown').length
    ? { outcome: 'unknown', message: t('name_lookup_unknown', { host }), choices: [], notes }
    : { outcome: 'no_answer', message: t('name_lookup_no_answer'), choices: [], notes };
}

/**
 * What is preselected. A name only the VPN knows usually has siblings, so the
 * whole domain is proposed; for a public name that would move public sites too.
 */
export function defaultScope(result: NameLookup, outcome: LookupOutcome): 'suffix' | 'exact' {
  return result.suffix !== null && outcome === 'found' ? 'suffix' : 'exact';
}

export function lookupRoute(result: NameLookup, scope: 'suffix' | 'exact'): string {
  return scope === 'suffix' && result.suffix !== null ? result.suffix : result.host;
}

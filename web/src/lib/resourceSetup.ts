// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { DestinationSpec, FavoriteServiceInput, ResourceSetupRequest, ResourceSetupState, RouteChangeReview, RouteKind } from './api/types';
import { t } from './i18n';
import { OperatorError } from './userError';

export type ResourceDestinationChoice = 'exact_domain' | 'wildcard_domain' | 'ip' | 'network' | 'range' | 'service';

export function initialResourceSetupStep(
  state: ResourceSetupState,
  destination: DestinationSpec | null
): 1 | 4 | 5 {
  if (state === 'routes_pending') return 4;
  if (state === 'needs_destination') return 1;
  return 5;
}

export function needsResourceSetup(state: ResourceSetupState): boolean {
  return state === 'needs_destination' || state === 'routes_pending' || state === 'ready_to_test';
}

export function resourceSetupRequest(input: {
  choice: ResourceDestinationChoice;
  value: string;
  end?: string;
  alias?: string;
  /** A `type="number"` binding yields a number, or null when the field is empty. */
  port?: string | number | null;
  internalDns?: string;
  /** The internal DNS server saved when the dialog opened; undefined if unknown. */
  currentInternalDns?: string | null;
  transfer?: boolean;
  service?: FavoriteServiceInput;
  serviceRouteKind?: RouteKind;
  serviceRouteValue?: string;
}): ResourceSetupRequest {
  const value = input.value.trim();
  if (input.choice === 'service') {
    const service = input.service;
    if (!service) throw new Error('named service details are required');
    if (typeof portInput(service.port) !== 'number') throw new OperatorError(t('resource_setup_port_invalid'));
    return {
      route: {
        kind: input.serviceRouteKind ?? 'domain',
        value: input.serviceRouteValue?.trim() ?? '',
        transfer: input.transfer ?? false
      },
      destination: service.host,
      destination_port: service.port,
      internal_dns: internalDnsChange(input.internalDns, input.currentInternalDns),
      service
    };
  }
  const routeValue = input.choice === 'wildcard_domain' && !value.startsWith('*.')
    ? `*.${value}` : value;
  const testable = input.choice === 'exact_domain' || input.choice === 'ip';
  const port = testable ? portInput(input.port) : null;
  // An unusable port used to be dropped, saving a routing-only setup unnoticed.
  if (port === undefined) throw new OperatorError(t('resource_setup_port_invalid'));
  return {
    route: {
      kind: input.choice.includes('domain') ? 'domain'
        : input.choice === 'ip' ? 'ip' : 'network',
      value: routeValue,
      ...(input.choice === 'range' ? { end: input.end?.trim() } : {}),
      ...(input.choice === 'ip' && input.alias?.trim() ? { alias: input.alias.trim() } : {}),
      transfer: input.transfer ?? false
    },
    destination: testable ? value : null,
    destination_port: port,
    internal_dns: internalDnsChange(input.internalDns, input.currentInternalDns)
  };
}

/**
 * Read a destination port field: `null` when it is empty, the port when it is an
 * integer from 1 to 65535, and `undefined` when it holds anything else.
 */
export function portInput(value: unknown): number | null | undefined {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string' && !value.trim()) return null;
  if (typeof value !== 'number' && typeof value !== 'string') return undefined;
  const port = typeof value === 'number' ? value : Number(value.trim());
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : undefined;
}

/**
 * The `internal_dns` request field: `null` leaves the saved server unchanged, an
 * empty string removes it, and an address sets it. Sending `null` for an empty
 * field used to delete an existing server the dialog never showed.
 */
export function internalDnsChange(
  requested: string | undefined,
  current: string | null | undefined
): string | null {
  const value = (requested ?? '').trim();
  const saved = (current ?? '').trim();
  if (value === saved) return null;
  return value;
}

export function canSaveResource(conflictCount: number, transfer: boolean): boolean {
  return conflictCount === 0 || transfer;
}

export function canApplyResource(
  review: RouteChangeReview | null,
  interruptionsAcknowledged: boolean
): boolean {
  return Boolean(
    review?.provider_ready
    && (review.interruptions.length === 0 || interruptionsAcknowledged)
  );
}

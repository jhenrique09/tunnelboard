// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { AuthChallenge, VpnSummary } from '#lib/api/types.ts';
import { canCancelConnecting, canRecreate, canStart, canStop, pendingOperatorSignIn } from '#lib/vpnTypes.ts';

/**
 * The one lifecycle action a connection offers now.
 *
 * The row, the details panel header, and the command palette all ask this
 * function, so they never disagree about what a connection can do next.
 */
export type LifecycleChoice =
  | { kind: 'sign-in'; challenge: AuthChallenge }
  | { kind: 'recreate' }
  | { kind: 'cancel' }
  | { kind: 'stop' }
  | { kind: 'start' }
  | { kind: 'none' };

export interface LifecycleAvailability {
  runtimeAvailable: boolean;
  /** False while installed host routing is not active, so a started VPN would reach nothing. */
  routingAvailable: boolean;
  busy: boolean;
  cancelling: boolean;
}

/**
 * Precedence: a sign-in waiting for the operator comes first, because the
 * connection's own start operation is waiting on it; then a container to
 * recreate; then cancelling a start; then stop; then start.
 */
export function currentLifecycleAction(vpn: VpnSummary): LifecycleChoice {
  const challenge = pendingOperatorSignIn(vpn);
  if (challenge) return { kind: 'sign-in', challenge };
  if (canRecreate(vpn)) return { kind: 'recreate' };
  if (canCancelConnecting(vpn)) return { kind: 'cancel' };
  if (canStop(vpn)) return { kind: 'stop' };
  if (canStart(vpn)) return { kind: 'start' };
  return { kind: 'none' };
}

/** Whether the choice starts a container, which the host refuses while routing is not active. */
export function needsHostRouting(choice: LifecycleChoice): boolean {
  return choice.kind === 'start' || choice.kind === 'recreate';
}

/**
 * Whether the choice can be performed now. Signing in and cancelling stay
 * available while the connection's own operation runs, since that operation is
 * what waits on them; only a cancellation already in flight blocks them.
 */
export function lifecycleActionEnabled(choice: LifecycleChoice, availability: LifecycleAvailability): boolean {
  if (!availability.runtimeAvailable || choice.kind === 'none') return false;
  if (needsHostRouting(choice) && !availability.routingAvailable) return false;
  if (choice.kind === 'sign-in' || choice.kind === 'cancel') return !availability.cancelling;
  return !availability.busy;
}

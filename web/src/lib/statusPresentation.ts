// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { VpnSummary } from '#lib/api/types.ts';
import { identityWarning, isReconnecting, pendingOperatorSignIn } from '#lib/vpnTypes.ts';

/** The states a connection row can show, as the design system's status table names them. */
export type StatusKind =
  | 'disconnected'
  | 'connecting'
  | 'reconnecting'
  | 'authentication_required'
  | 'connected'
  | 'degraded'
  | 'error'
  | 'untrusted'
  | 'unknown'
  | 'runtime_unavailable';

export type StatusTone = 'muted' | 'info' | 'warning' | 'success' | 'danger';

/** Each state's shape, so that no state is told apart by colour alone. */
export type StatusShape =
  | 'circle'
  | 'spinner'
  | 'reconnect'
  | 'key'
  | 'check'
  | 'triangle'
  | 'cross'
  | 'shield'
  | 'question'
  | 'off';

export interface StatusPresentation {
  kind: StatusKind;
  tone: StatusTone;
  shape: StatusShape;
  /** Bounded progress: shown only while the state lasts. */
  animated: boolean;
}

export const STATUS_PRESENTATIONS: Record<StatusKind, StatusPresentation> = {
  disconnected: { kind: 'disconnected', tone: 'muted', shape: 'circle', animated: false },
  connecting: { kind: 'connecting', tone: 'info', shape: 'spinner', animated: true },
  reconnecting: { kind: 'reconnecting', tone: 'warning', shape: 'reconnect', animated: true },
  authentication_required: { kind: 'authentication_required', tone: 'warning', shape: 'key', animated: false },
  connected: { kind: 'connected', tone: 'success', shape: 'check', animated: false },
  degraded: { kind: 'degraded', tone: 'warning', shape: 'triangle', animated: false },
  error: { kind: 'error', tone: 'danger', shape: 'cross', animated: false },
  untrusted: { kind: 'untrusted', tone: 'danger', shape: 'shield', animated: false },
  unknown: { kind: 'unknown', tone: 'muted', shape: 'question', animated: false },
  runtime_unavailable: { kind: 'runtime_unavailable', tone: 'muted', shape: 'off', animated: false }
};

/**
 * The indicator for a connection row. It follows the same precedence as the row's
 * status text (`statusCopy` in `VpnCard.svelte`), so the shape and the words agree.
 */
export function statusPresentation(vpn: VpnSummary, runtimeAvailable: boolean): StatusPresentation {
  if (!runtimeAvailable) return STATUS_PRESENTATIONS.runtime_unavailable;
  if (pendingOperatorSignIn(vpn)) return STATUS_PRESENTATIONS.authentication_required;
  if (vpn.status === 'connected') return STATUS_PRESENTATIONS.connected;
  if (identityWarning(vpn)) return STATUS_PRESENTATIONS.untrusted;
  if (isReconnecting(vpn)) return STATUS_PRESENTATIONS.reconnecting;
  if (vpn.operator_error_code) return STATUS_PRESENTATIONS.error;
  switch (vpn.status) {
    case 'connecting':
      return STATUS_PRESENTATIONS.connecting;
    case 'auth_required':
      return STATUS_PRESENTATIONS.authentication_required;
    case 'degraded':
      return STATUS_PRESENTATIONS.degraded;
    case 'failed':
      return STATUS_PRESENTATIONS.error;
    case 'untrusted':
      return STATUS_PRESENTATIONS.untrusted;
    case 'stopped':
      return STATUS_PRESENTATIONS.disconnected;
    default:
      return STATUS_PRESENTATIONS.unknown;
  }
}

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { ContainerRuntimeStatus } from './api/types';

export const VPN_STATUS_POLL_INTERVAL_MS = 10_000;

type RuntimeState = ContainerRuntimeStatus['state'];

export function shouldPollVpnStatus(
  visibilityState: DocumentVisibilityState,
  wizardOpen: boolean,
  operationActive: boolean,
  refreshSuspended = false
): boolean {
  return visibilityState === 'visible' && !wizardOpen && !operationActive && !refreshSuspended;
}

export function visibleDashboardFailure(
  failure: string,
  refreshSuspended: boolean
): string {
  return refreshSuspended ? '' : failure;
}

export function shouldRefreshTroubleshooting(
  previousRuntimeState: RuntimeState | null,
  nextRuntimeState: RuntimeState
): boolean {
  return previousRuntimeState !== null && previousRuntimeState !== nextRuntimeState;
}

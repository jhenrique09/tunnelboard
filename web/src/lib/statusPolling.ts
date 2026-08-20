import type { ContainerRuntimeStatus } from './api/types';

export const VPN_STATUS_POLL_INTERVAL_MS = 10_000;

type RuntimeState = ContainerRuntimeStatus['state'];

export function shouldPollVpnStatus(
  visibilityState: DocumentVisibilityState,
  wizardOpen: boolean,
  operationActive: boolean
): boolean {
  return visibilityState === 'visible' && !wizardOpen && !operationActive;
}

export function shouldRefreshTroubleshooting(
  previousRuntimeState: RuntimeState | null,
  nextRuntimeState: RuntimeState
): boolean {
  return previousRuntimeState !== null && previousRuntimeState !== nextRuntimeState;
}

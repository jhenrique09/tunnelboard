export const VPN_STATUS_POLL_INTERVAL_MS = 10_000;

export function shouldPollVpnStatus(
  visibilityState: DocumentVisibilityState,
  wizardOpen: boolean,
  operationActive: boolean
): boolean {
  return visibilityState === 'visible' && !wizardOpen && !operationActive;
}

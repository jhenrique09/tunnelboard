import { describe, expect, it } from 'vitest';
import {
  VPN_STATUS_POLL_INTERVAL_MS,
  shouldPollVpnStatus,
  shouldRefreshTroubleshooting
} from './statusPolling';

describe('VPN status polling', () => {
  it('uses a ten-second interval', () => {
    expect(VPN_STATUS_POLL_INTERVAL_MS).toBe(10_000);
  });

  it('runs only for a visible idle dashboard', () => {
    expect(shouldPollVpnStatus('visible', false, false)).toBe(true);
    expect(shouldPollVpnStatus('hidden', false, false)).toBe(false);
    expect(shouldPollVpnStatus('visible', true, false)).toBe(false);
    expect(shouldPollVpnStatus('visible', false, true)).toBe(false);
    expect(shouldPollVpnStatus('visible', false, false, true)).toBe(false);
  });

  it('refreshes troubleshooting after a known runtime state transition', () => {
    expect(shouldRefreshTroubleshooting('ready', 'stopped')).toBe(true);
    expect(shouldRefreshTroubleshooting('stopped', 'ready')).toBe(true);
    expect(shouldRefreshTroubleshooting('stopped', 'stopped')).toBe(false);
    expect(shouldRefreshTroubleshooting(null, 'ready')).toBe(false);
  });
});

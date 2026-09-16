// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  VPN_STATUS_POLL_INTERVAL_MS,
  shouldPollVpnStatus,
  shouldRefreshTroubleshooting,
  visibleDashboardFailure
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

  it('hides late dashboard failures after uninstall preparation starts', () => {
    expect(visibleDashboardFailure('late refresh failure', true)).toBe('');
    expect(visibleDashboardFailure('operation failure', false)).toBe('operation failure');
  });
});

import { describe, expect, it } from 'vitest';

import type { VpnStatus, VpnSummary } from './api/types';
import { canStart, canStop, formatCountdown, isBrowserSignIn } from './vpnTypes';

describe('isBrowserSignIn', () => {
  it('covers every method whose answer is a browser redirect', () => {
    // The Entra sign-in is one of these. Treating only saml as such rendered an
    // empty form with a Sign in button that posted no answer, and the connection
    // rejected the request as malformed.
    expect(isBrowserSignIn('saml')).toBe(true);
    expect(isBrowserSignIn('oidc')).toBe(true);
  });

  it('leaves a method the operator types to the form', () => {
    for (const method of ['password', 'certificate', 'otp'] as const) {
      expect(isBrowserSignIn(method)).toBe(false);
    }
  });
});

describe('start and stop availability', () => {
  const vpn = (status: VpnStatus) => ({ status }) as VpnSummary;

  it('offers only stop while the container is up', () => {
    // Including the states between: a container waiting for a sign-in is running,
    // so starting it again means nothing. Both buttons used to be enabled there.
    for (const status of ['connected', 'connecting', 'auth_required', 'degraded'] as const) {
      expect(canStart(vpn(status))).toBe(false);
      expect(canStop(vpn(status))).toBe(true);
    }
  });

  it('offers only start once it is stopped', () => {
    expect(canStart(vpn('stopped'))).toBe(true);
    expect(canStop(vpn('stopped'))).toBe(false);
  });

  it('offers both for a failed connection, which can be retried or torn down', () => {
    expect(canStart(vpn('failed'))).toBe(true);
    expect(canStop(vpn('failed'))).toBe(true);
  });

  it('offers neither for a container VPN Hub did not start', () => {
    expect(canStart(vpn('foreign'))).toBe(false);
    expect(canStop(vpn('foreign'))).toBe(false);
  });
});

describe('formatCountdown', () => {
  it('reads as a sign-in window, not a number of seconds', () => {
    expect(formatCountdown(600)).toBe('10:00');
    expect(formatCountdown(65)).toBe('1:05');
    expect(formatCountdown(9)).toBe('0:09');
  });

  it('never counts past zero', () => {
    expect(formatCountdown(0)).toBe('0:00');
    expect(formatCountdown(-4)).toBe('0:00');
  });
});

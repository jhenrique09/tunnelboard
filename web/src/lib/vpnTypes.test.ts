import { describe, expect, it } from 'vitest';

import { isBrowserSignIn } from './vpnTypes';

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

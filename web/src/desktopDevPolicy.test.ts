import { describe, expect, it } from 'vitest';
import { desktopScriptPolicy } from '../desktopDevPolicy';

describe('desktop development script policy', () => {
  it('permits bridge creation after browser sync while retaining all other directives', () => {
    expect(desktopScriptPolicy(
      "default-src 'self'; script-src 'self' 'sha256-example'; object-src 'none'; base-uri 'none'"
    )).toBe(
      "default-src 'self'; script-src 'self' 'sha256-example' 'unsafe-eval'; object-src 'none'; base-uri 'none'"
    );
  });

  it('keeps the desktop permission idempotent', () => {
    const policy = "default-src 'self'; script-src 'self' 'unsafe-eval'";
    expect(desktopScriptPolicy(policy)).toBe(policy);
  });

  it('adds a desktop script directive when only the default policy exists', () => {
    expect(desktopScriptPolicy("default-src 'self'; object-src 'none'")).toBe(
      "default-src 'self'; object-src 'none'; script-src 'self' 'unsafe-eval'"
    );
  });
});

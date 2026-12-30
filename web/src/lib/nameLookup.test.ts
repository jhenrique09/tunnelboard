// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { NameLookup, NameLookupMatch } from '#lib/api/types.ts';
import { applyLocale } from '#lib/i18n.ts';
import { defaultScope, lookupRoute, presentLookup } from './nameLookup';

const vpns = [
  { id: 'customer-a', container_running: true },
  { id: 'customer-b', container_running: true },
  { id: 'customer-c', container_running: false }
];

function match(connection: string, state: NameLookupMatch['state'], routed = false): NameLookupMatch {
  return { connection, state, routed };
}

function lookup(results: NameLookupMatch[], overrides: Partial<NameLookup> = {}): NameLookup {
  return {
    host: 'intranet.corp.example.com', owner: null, resolves_here: false,
    suffix: '*.corp.example.com', results, ...overrides
  };
}

describe('the VPN for an address', () => {
  beforeEach(() => {
    vi.stubGlobal('navigator', { languages: ['en-US'] });
    vi.stubGlobal('document', { documentElement: { lang: '', dir: '' } });
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => undefined });
    applyLocale('en');
  });

  afterEach(() => vi.unstubAllGlobals());

  it('needs nothing when the name is routed or found automatically', () => {
    const results = [match('customer-a', 'found', true)];
    expect(presentLookup(lookup(results, { owner: 'customer-a' }), vpns)).toMatchObject({ outcome: 'owned', choices: [] });
    expect(presentLookup(lookup(results, { resolves_here: true }), vpns)).toMatchObject({ outcome: 'automatic', choices: [] });
    expect(presentLookup(lookup(results), vpns).message).toContain('once routing is active');
    expect(presentLookup(lookup([match('customer-c', 'unavailable')], { owner: 'customer-c' }), vpns).message).toContain('did not answer');
  });

  it('proposes the whole domain where only a VPN knows the name', () => {
    const result = lookup([match('customer-a', 'found'), match('customer-b', 'unknown')]);
    const shown = presentLookup(result, vpns);
    expect(shown).toMatchObject({ outcome: 'found', choices: ['customer-a'], message: 'customer-a knows intranet.corp.example.com.' });
    expect(lookupRoute(result, defaultScope(result, shown.outcome))).toBe('*.corp.example.com');
    expect(defaultScope({ ...result, suffix: null }, 'found')).toBe('exact');
  });

  it('never chooses between two connections by itself', () => {
    const shown = presentLookup(lookup([match('customer-a', 'found'), match('customer-b', 'found')]), vpns);
    expect(shown.choices).toEqual(['customer-a', 'customer-b']);
    expect(shown.message).toContain('Choose the one to use');
  });

  it('does not mistake a public name every VPN resolves for an internal one', () => {
    const result = lookup([match('customer-a', 'found')], { resolves_here: true });
    const shown = presentLookup(result, vpns);
    expect(shown.outcome).toBe('public');
    expect(lookupRoute(result, defaultScope(result, shown.outcome))).toBe('intranet.corp.example.com');
    expect(presentLookup(lookup([match('customer-a', 'unknown')], { resolves_here: true }), vpns).choices).toEqual([]);
  });

  it('says which connections could not be asked instead of claiming that none knows it', () => {
    const partial = presentLookup(
      lookup([match('customer-a', 'unknown'), match('customer-b', 'unavailable'), match('customer-c', 'unavailable')]), vpns
    );
    expect(partial.outcome).toBe('unknown');
    expect(partial.notes).toEqual([
      'Not running, so not asked: customer-c.',
      'Running, but did not answer: customer-b. Its image may need an update.'
    ]);
    expect(presentLookup(lookup([match('customer-c', 'unavailable')]), vpns).outcome).toBe('no_answer');
  });
});

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import { applyThemePreference, initializeTheme, resolveTheme, themePreference, toggleTheme } from './theme';

function browserGlobals(saved?: string, prefersDark = false) {
  const values = new Map<string, string>();
  if (saved) values.set('TUNNELBOARD_THEME_PREFERENCE', saved);
  const listeners = new Set<(event: { matches: boolean }) => void>();
  vi.stubGlobal('document', {
    documentElement: { dataset: {}, style: { colorScheme: '' } }
  });
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value)
  });
  vi.stubGlobal('window', {
    matchMedia: () => ({
      matches: prefersDark,
      addEventListener: (_name: string, listener: (event: { matches: boolean }) => void) => listeners.add(listener),
      removeEventListener: (_name: string, listener: (event: { matches: boolean }) => void) => listeners.delete(listener)
    })
  });
  return { values, listeners };
}

afterEach(() => vi.unstubAllGlobals());

describe('theme presentation helpers', () => {
  it('uses and follows the system preference by default', () => {
    const { listeners } = browserGlobals(undefined, true);
    expect(themePreference()).toBe('system');
    expect(initializeTheme()).toBe('dark');
    expect(document.documentElement.dataset.theme).toBe('dark');

    for (const listener of listeners) listener({ matches: false });
    expect(document.documentElement.dataset.theme).toBe('light');
  });

  it('preserves an explicit preference', () => {
    browserGlobals('light', true);
    expect(themePreference()).toBe('light');
    expect(resolveTheme('light')).toBe('light');
    expect(initializeTheme()).toBe('light');
  });

  it('applies settings and the quick toggle immediately', () => {
    const { values } = browserGlobals();
    expect(applyThemePreference('system')).toBe('light');
    expect(toggleTheme('light')).toBe('dark');
    expect(values.get('TUNNELBOARD_THEME_PREFERENCE')).toBe('dark');
    expect(document.documentElement.dataset.theme).toBe('dark');
  });
});

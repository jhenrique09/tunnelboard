// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

export type Theme = 'light' | 'dark';
export type ThemePreference = 'system' | Theme;

const STORAGE_KEY = 'TUNNELBOARD_THEME_PREFERENCE';
let systemListener: ((event: MediaQueryListEvent) => void) | null = null;
let systemWatchQuery: MediaQueryList | null = null;

function mediaQuery(): MediaQueryList {
  return window.matchMedia('(prefers-color-scheme: dark)');
}

export function resolveTheme(preference: ThemePreference): Theme {
  return preference === 'system'
    ? mediaQuery().matches ? 'dark' : 'light'
    : preference;
}

function applyResolvedTheme(theme: Theme): Theme {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  return theme;
}

function watchSystemTheme(preference: ThemePreference) {
  const query = mediaQuery();
  if (systemListener && systemWatchQuery) systemWatchQuery.removeEventListener('change', systemListener);
  systemListener = preference === 'system'
    ? (event) => applyResolvedTheme(event.matches ? 'dark' : 'light')
    : null;
  systemWatchQuery = systemListener ? query : null;
  if (systemListener) systemWatchQuery?.addEventListener('change', systemListener);
}

export function applyThemePreference(preference: ThemePreference): Theme {
  localStorage.setItem(STORAGE_KEY, preference);
  watchSystemTheme(preference);
  return applyResolvedTheme(resolveTheme(preference));
}

export function themePreference(): ThemePreference {
  const saved = localStorage.getItem(STORAGE_KEY);
  return saved === 'light' || saved === 'dark' || saved === 'system' ? saved : 'system';
}

export function initializeTheme(): Theme {
  return applyThemePreference(themePreference());
}

export function toggleTheme(theme: Theme): Theme {
  return applyThemePreference(theme === 'light' ? 'dark' : 'light');
}

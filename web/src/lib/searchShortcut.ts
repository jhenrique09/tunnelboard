// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

export interface ShortcutKey {
  key: string;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
}

export interface FocusedElement {
  tagName: string;
  type?: string;
  isContentEditable?: boolean;
}

const NON_TEXT_INPUTS = new Set(['button', 'checkbox', 'color', 'file', 'image', 'radio', 'range', 'reset', 'submit']);

/** Whether the focused element takes typed text, so `/` belongs to it. */
export function takesText(element: FocusedElement | null): boolean {
  if (!element) return false;
  if (element.isContentEditable) return true;
  const tag = element.tagName.toLowerCase();
  if (tag === 'textarea' || tag === 'select') return true;
  return tag === 'input' && !NON_TEXT_INPUTS.has((element.type ?? 'text').toLowerCase());
}

export function isApplePlatform(platform: string): boolean {
  return /mac|iphone|ipad/i.test(platform);
}

/**
 * Whether a key press should focus the connection search: `/` when no text
 * field has focus, or the platform find shortcut (Command+F on Apple platforms,
 * Control+F elsewhere). Any other modifier leaves the key to the system.
 */
export function isSearchShortcut(event: ShortcutKey, focused: FocusedElement | null, apple: boolean): boolean {
  if (event.key === '/') return !event.metaKey && !event.ctrlKey && !event.altKey && !takesText(focused);
  if (event.key.toLowerCase() !== 'f' || event.altKey || event.shiftKey) return false;
  return apple ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
}

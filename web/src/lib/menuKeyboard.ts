// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Keyboard behaviour of a menu button and its menu, after the WAI-ARIA menu
 * button pattern. `Menu.svelte` applies these results to the DOM; keeping them
 * here lets them be tested without one.
 */

export interface MenuEntry {
  label: string;
  disabled: boolean;
}

export type MenuKeyResult =
  | { kind: 'focus'; index: number }
  /** Close and return focus to the trigger; Tab then moves on from there. */
  | { kind: 'close'; preventDefault: boolean }
  | { kind: 'ignore' };

export function firstEnabled(entries: readonly MenuEntry[]): number {
  return entries.findIndex((entry) => !entry.disabled);
}

export function lastEnabled(entries: readonly MenuEntry[]): number {
  for (let index = entries.length - 1; index >= 0; index -= 1) {
    if (!entries[index].disabled) return index;
  }
  return -1;
}

/** The next enabled entry in `direction`, wrapping at either end. */
function step(entries: readonly MenuEntry[], current: number, direction: 1 | -1): number {
  const count = entries.length;
  for (let offset = 1; offset <= count; offset += 1) {
    const index = (((current + direction * offset) % count) + count) % count;
    if (!entries[index].disabled) return index;
  }
  return -1;
}

/** Typeahead: the next enabled entry after `current` whose label starts with `character`. */
function match(entries: readonly MenuEntry[], current: number, character: string): number {
  const wanted = character.toLocaleLowerCase();
  const count = entries.length;
  for (let offset = 1; offset <= count; offset += 1) {
    const index = (current + offset + count) % count;
    const entry = entries[index];
    if (!entry.disabled && entry.label.trim().toLocaleLowerCase().startsWith(wanted)) return index;
  }
  return -1;
}

function focus(index: number): MenuKeyResult {
  return index < 0 ? { kind: 'ignore' } : { kind: 'focus', index };
}

/** What a key pressed inside an open menu does. `current` is -1 when no entry has focus. */
export function menuKeyAction(key: string, current: number, entries: readonly MenuEntry[]): MenuKeyResult {
  switch (key) {
    case 'ArrowDown':
      return focus(current < 0 ? firstEnabled(entries) : step(entries, current, 1));
    case 'ArrowUp':
      return focus(current < 0 ? lastEnabled(entries) : step(entries, current, -1));
    case 'Home':
      return focus(firstEnabled(entries));
    case 'End':
      return focus(lastEnabled(entries));
    case 'Escape':
      return { kind: 'close', preventDefault: true };
    case 'Tab':
      return { kind: 'close', preventDefault: false };
  }
  if (key.length === 1 && key.trim()) return focus(match(entries, current, key));
  return { kind: 'ignore' };
}

/** Which entry a key on the closed menu's trigger opens the menu on, or null. */
export function menuTriggerKeyAction(key: string): 'first' | 'last' | null {
  if (key === 'ArrowDown' || key === 'Enter' || key === ' ') return 'first';
  if (key === 'ArrowUp') return 'last';
  return null;
}

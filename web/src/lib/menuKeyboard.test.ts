// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { firstEnabled, lastEnabled, menuKeyAction, menuTriggerKeyAction, type MenuEntry } from './menuKeyboard';

const entries: MenuEntry[] = [
  { label: 'Start', disabled: false },
  { label: 'Restart', disabled: true },
  { label: 'Edit connection', disabled: false },
  { label: 'Logs', disabled: false },
  { label: 'Remove connection', disabled: false }
];

describe('menu keyboard', () => {
  it('moves with the arrow keys, skipping disabled entries and wrapping', () => {
    expect(menuKeyAction('ArrowDown', 0, entries)).toEqual({ kind: 'focus', index: 2 });
    expect(menuKeyAction('ArrowUp', 2, entries)).toEqual({ kind: 'focus', index: 0 });
    expect(menuKeyAction('ArrowDown', 4, entries)).toEqual({ kind: 'focus', index: 0 });
    expect(menuKeyAction('ArrowUp', 0, entries)).toEqual({ kind: 'focus', index: 4 });
  });

  it('starts from either end when no entry has focus', () => {
    expect(menuKeyAction('ArrowDown', -1, entries)).toEqual({ kind: 'focus', index: 0 });
    expect(menuKeyAction('ArrowUp', -1, entries)).toEqual({ kind: 'focus', index: 4 });
  });

  it('jumps to the first and last enabled entries with Home and End', () => {
    const edges = [{ label: 'A', disabled: true }, ...entries, { label: 'Z', disabled: true }];
    expect(menuKeyAction('Home', 3, edges)).toEqual({ kind: 'focus', index: 1 });
    expect(menuKeyAction('End', 1, edges)).toEqual({ kind: 'focus', index: 5 });
    expect(firstEnabled(edges)).toBe(1);
    expect(lastEnabled(edges)).toBe(5);
  });

  it('closes on Escape, and on Tab without stopping Tab from moving on', () => {
    expect(menuKeyAction('Escape', 2, entries)).toEqual({ kind: 'close', preventDefault: true });
    expect(menuKeyAction('Tab', 2, entries)).toEqual({ kind: 'close', preventDefault: false });
  });

  it('moves to the next entry starting with a typed character', () => {
    expect(menuKeyAction('r', 0, entries)).toEqual({ kind: 'focus', index: 4 });
    expect(menuKeyAction('E', 3, entries)).toEqual({ kind: 'focus', index: 2 });
    expect(menuKeyAction('q', 0, entries)).toEqual({ kind: 'ignore' });
  });

  it('ignores other keys and menus with nothing enabled', () => {
    expect(menuKeyAction('Shift', 0, entries)).toEqual({ kind: 'ignore' });
    expect(menuKeyAction('ArrowDown', -1, [{ label: 'Off', disabled: true }])).toEqual({ kind: 'ignore' });
  });

  it('opens from the trigger on the first or last entry', () => {
    expect(menuTriggerKeyAction('ArrowDown')).toBe('first');
    expect(menuTriggerKeyAction('Enter')).toBe('first');
    expect(menuTriggerKeyAction(' ')).toBe('first');
    expect(menuTriggerKeyAction('ArrowUp')).toBe('last');
    expect(menuTriggerKeyAction('a')).toBeNull();
  });
});

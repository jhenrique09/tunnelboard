// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { isContextMenuKey, listKeyTarget } from './listNavigation';

const rows = { orientation: 'vertical', wrap: false } as const;
const tabs = { orientation: 'horizontal', wrap: true } as const;

describe('connection row navigation', () => {
  it('moves up and down one row and stops at either end', () => {
    expect(listKeyTarget('ArrowDown', 0, 3, rows)).toBe(1);
    expect(listKeyTarget('ArrowUp', 1, 3, rows)).toBe(0);
    expect(listKeyTarget('ArrowDown', 2, 3, rows)).toBe(2);
    expect(listKeyTarget('ArrowUp', 0, 3, rows)).toBe(0);
  });

  it('jumps to the first and last rows with Home and End', () => {
    expect(listKeyTarget('Home', 2, 5, rows)).toBe(0);
    expect(listKeyTarget('End', 0, 5, rows)).toBe(4);
  });

  it('ignores the horizontal arrows and other keys', () => {
    expect(listKeyTarget('ArrowRight', 0, 3, rows)).toBeNull();
    expect(listKeyTarget('Enter', 0, 3, rows)).toBeNull();
    expect(listKeyTarget('ArrowDown', 0, 0, rows)).toBeNull();
  });
});

describe('tab navigation', () => {
  it('moves left and right and wraps', () => {
    expect(listKeyTarget('ArrowRight', 0, 2, tabs)).toBe(1);
    expect(listKeyTarget('ArrowRight', 1, 2, tabs)).toBe(0);
    expect(listKeyTarget('ArrowLeft', 0, 2, tabs)).toBe(1);
    expect(listKeyTarget('ArrowDown', 0, 2, tabs)).toBeNull();
  });
});

describe('context-menu key', () => {
  it('accepts the context-menu key and Shift+F10 only', () => {
    expect(isContextMenuKey({ key: 'ContextMenu', shiftKey: false })).toBe(true);
    expect(isContextMenuKey({ key: 'F10', shiftKey: true })).toBe(true);
    expect(isContextMenuKey({ key: 'F10', shiftKey: false })).toBe(false);
    expect(isContextMenuKey({ key: 'F10', shiftKey: true, metaKey: true })).toBe(false);
  });
});

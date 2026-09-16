// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { closeDropdownMenusOutside, shouldOpenDropdownAbove } from './dropdownMenus';

function menu(containedTarget: Node | null = null) {
  return {
    open: true,
    contains: (target: Node | null) => target === containedTarget
  };
}

describe('dropdown menus', () => {
  it('opens above any trigger whose menu would overflow the viewport below', () => {
    expect(shouldOpenDropdownAbove({
      triggerTop: 560,
      triggerBottom: 592,
      menuHeight: 240,
      viewportHeight: 700
    })).toBe(true);
  });

  it('keeps opening below when the menu fits there', () => {
    expect(shouldOpenDropdownAbove({
      triggerTop: 120,
      triggerBottom: 152,
      menuHeight: 240,
      viewportHeight: 700
    })).toBe(false);
  });

  it('uses the side with more room when neither side fits', () => {
    expect(shouldOpenDropdownAbove({
      triggerTop: 260,
      triggerBottom: 292,
      menuHeight: 400,
      viewportHeight: 500
    })).toBe(true);
  });

  it('closes open menus when the click is outside', () => {
    const target = {} as Node;
    const first = menu();
    const second = menu();

    closeDropdownMenusOutside(target, [first, second]);

    expect(first.open).toBe(false);
    expect(second.open).toBe(false);
  });

  it('keeps the menu containing the click open and closes the others', () => {
    const target = {} as Node;
    const active = menu(target);
    const other = menu();

    closeDropdownMenusOutside(target, [active, other]);

    expect(active.open).toBe(true);
    expect(other.open).toBe(false);
  });
});

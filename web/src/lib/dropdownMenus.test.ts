// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import { closeDropdownMenusOutside, shouldOpenDropdownAbove, visibleBand } from './dropdownMenus';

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

describe('visible band for a menu', () => {
  afterEach(() => vi.unstubAllGlobals());

  function node(overflowY: string, top: number, bottom: number, parentElement: unknown = null) {
    return { overflowY, parentElement, getBoundingClientRect: () => ({ top, bottom }) };
  }

  it('uses the nearest scrolling ancestor, so a bar above it does not cover the menu', () => {
    vi.stubGlobal('getComputedStyle', (element: { overflowY: string }) => ({ overflowY: element.overflowY }));
    const content = node('auto', 60, 900);
    const group = node('visible', 200, 500, content);
    const menu = { parentElement: group } as unknown as Element;
    expect(visibleBand(menu, 820)).toEqual({ top: 60, bottom: 820 });
  });

  it('falls back to the viewport', () => {
    vi.stubGlobal('getComputedStyle', (element: { overflowY: string }) => ({ overflowY: element.overflowY }));
    const menu = { parentElement: node('hidden', 0, 100) } as unknown as Element;
    expect(visibleBand(menu, 820)).toEqual({ top: 0, bottom: 820 });
  });
});

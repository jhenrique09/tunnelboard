import { describe, expect, it } from 'vitest';

import { closeDropdownMenusOutside } from './dropdownMenus';

function menu(containedTarget: Node | null = null) {
  return {
    open: true,
    contains: (target: Node | null) => target === containedTarget
  };
}

describe('dropdown menus', () => {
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

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

type DropdownMenu = Pick<HTMLDetailsElement, 'contains' | 'open'>;

export interface DropdownPlacement {
  triggerTop: number;
  triggerBottom: number;
  menuHeight: number;
  viewportHeight: number;
  gap?: number;
}

/** Open above when the menu does not fit below and the upper side has more room. */
export function shouldOpenDropdownAbove({
  triggerTop,
  triggerBottom,
  menuHeight,
  viewportHeight,
  gap = 8
}: DropdownPlacement): boolean {
  const spaceBelow = viewportHeight - triggerBottom;
  const spaceAbove = triggerTop;
  return spaceBelow < menuHeight + gap && spaceAbove > spaceBelow;
}

/** Close every open dropdown that does not contain the clicked node. */
export function closeDropdownMenusOutside(
  target: Node,
  menus: Iterable<DropdownMenu>
): void {
  for (const menu of menus) {
    if (menu.open && !menu.contains(target)) menu.open = false;
  }
}

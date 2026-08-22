type DropdownMenu = Pick<HTMLDetailsElement, 'contains' | 'open'>;

/** Close every open dropdown that does not contain the clicked node. */
export function closeDropdownMenusOutside(
  target: Node,
  menus: Iterable<DropdownMenu>
): void {
  for (const menu of menus) {
    if (menu.open && !menu.contains(target)) menu.open = false;
  }
}

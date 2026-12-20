// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Arrow-key movement through a list of controls: the workspace tabs (left and
 * right, wrapping) and the connection rows (up and down, stopping at either end).
 */
export interface ListNavigation {
  orientation: 'horizontal' | 'vertical';
  wrap: boolean;
}

/** The index a key moves focus to, or null when the key does not move it. */
export function listKeyTarget(key: string, current: number, count: number, navigation: ListNavigation): number | null {
  if (count === 0) return null;
  const forward = navigation.orientation === 'horizontal' ? 'ArrowRight' : 'ArrowDown';
  const backward = navigation.orientation === 'horizontal' ? 'ArrowLeft' : 'ArrowUp';
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  if (key !== forward && key !== backward) return null;
  if (current < 0) return key === forward ? 0 : count - 1;
  const next = current + (key === forward ? 1 : -1);
  if (navigation.wrap) return (next + count) % count;
  return Math.min(count - 1, Math.max(0, next));
}

/** The context-menu key, or Shift+F10, which opens a row's menu from the keyboard. */
export function isContextMenuKey(event: { key: string; shiftKey: boolean; altKey?: boolean; ctrlKey?: boolean; metaKey?: boolean }): boolean {
  if (event.key === 'ContextMenu') return true;
  return event.key === 'F10' && event.shiftKey && !event.altKey && !event.ctrlKey && !event.metaKey;
}

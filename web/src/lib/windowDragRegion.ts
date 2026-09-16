// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

const INTERACTIVE_TARGETS =
  'button, a, input, textarea, select, details, summary, [role="button"], [role="tab"], [role="menu"], [contenteditable]:not([contenteditable="false"])';

/** Reserve the free title bar for dragging without starting WebKit text selection. */
export function windowDragRegion(node: HTMLElement, enabled: boolean) {
  let active = enabled;
  const update = (value: boolean) => {
    active = value;
    node.classList.toggle('pywebview-drag-region', active);
  };
  const mouseDown = (event: MouseEvent) => {
    if (!active) return;
    const target = event.target;
    if (event.button !== 0 || event.ctrlKey ||
        !(target instanceof Element) || target.closest(INTERACTIVE_TARGETS)) {
      event.stopPropagation();
      return;
    }
    event.preventDefault();
  };

  // A direct listener must run before pywebview's listener on document.body.
  node.addEventListener('mousedown', mouseDown);
  update(enabled);
  return {
    update,
    destroy() {
      node.removeEventListener('mousedown', mouseDown);
      node.classList.remove('pywebview-drag-region');
    }
  };
}

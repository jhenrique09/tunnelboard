// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

const INTERACTIVE_TARGETS =
  'button, a, input, textarea, select, details, summary, [role="button"], [role="tab"], [role="menu"], [contenteditable]:not([contenteditable="false"])';

/** How far the pointer moves before a press becomes a drag, so a click stays a click. */
const DRAG_THRESHOLD_PX = 4;

/** Window operations the host performs itself instead of pywebview's page-driven move. */
export interface NativeWindowDrag {
  start: () => void;
  toggleMaximize: () => void;
}

export interface WindowDragRegionOptions {
  enabled: boolean;
  native?: NativeWindowDrag;
}

/** Reserve the free title bar for dragging without starting WebKit text selection. */
export function windowDragRegion(node: HTMLElement, options: WindowDragRegionOptions) {
  let active = options.enabled;
  let native = options.native;
  let origin: { x: number; y: number } | null = null;
  const update = (value: WindowDragRegionOptions) => {
    active = value.enabled;
    native = value.native;
    // pywebview moves the window itself for any element with this class.
    node.classList.toggle('pywebview-drag-region', active && !native);
  };
  const mouseMove = (event: MouseEvent) => {
    if (!origin) return;
    if (!(event.buttons & 1)) {
      origin = null;
    } else if (Math.hypot(event.screenX - origin.x, event.screenY - origin.y) >= DRAG_THRESHOLD_PX) {
      origin = null;
      native?.start();
    }
  };
  const mouseUp = () => { origin = null; };
  const mouseDown = (event: MouseEvent) => {
    if (!active) return;
    const target = event.target;
    if (event.button !== 0 || event.ctrlKey ||
        !(target instanceof Element) || target.closest(INTERACTIVE_TARGETS)) {
      event.stopPropagation();
      return;
    }
    event.preventDefault();
    if (!native) return;
    if (event.detail === 2) {
      origin = null;
      native.toggleMaximize();
    } else {
      origin = { x: event.screenX, y: event.screenY };
    }
  };

  // A direct listener must run before pywebview's listener on document.body.
  node.addEventListener('mousedown', mouseDown);
  window.addEventListener('mousemove', mouseMove);
  window.addEventListener('mouseup', mouseUp);
  update(options);
  return {
    update,
    destroy() {
      node.removeEventListener('mousedown', mouseDown);
      window.removeEventListener('mousemove', mouseMove);
      window.removeEventListener('mouseup', mouseUp);
      node.classList.remove('pywebview-drag-region');
    }
  };
}

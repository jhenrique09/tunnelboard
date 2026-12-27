// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { windowDragRegion, type NativeWindowDrag } from './windowDragRegion';

class Target {
  constructor(private interactive = false) {}
  closest() { return this.interactive ? this : null; }
}

function fixture(enabled = true, native?: NativeWindowDrag) {
  vi.stubGlobal('Element', Target);
  const windowListeners: Record<string, (event: MouseEvent) => void> = {};
  vi.stubGlobal('window', {
    addEventListener: vi.fn((type, callback) => { windowListeners[type] = callback; }),
    removeEventListener: vi.fn((type) => { delete windowListeners[type]; })
  });
  let listener: ((event: MouseEvent) => void) | undefined;
  const node = {
    classList: { toggle: vi.fn(), remove: vi.fn() },
    addEventListener: vi.fn((_type, callback) => { listener = callback; }),
    removeEventListener: vi.fn()
  };
  const action = windowDragRegion(node as unknown as HTMLElement, { enabled, native });
  return {
    node, action, windowListeners,
    mouseDown(overrides = {}) {
      const event = {
        button: 0, ctrlKey: false, target: new Target(),
        preventDefault: vi.fn(), stopPropagation: vi.fn(), ...overrides
      };
      listener!(event as unknown as MouseEvent);
      return event;
    }
  };
}

afterEach(() => vi.unstubAllGlobals());

describe('window drag region', () => {
  it('prevents text selection while letting a free-bar press reach pywebview', () => {
    const { node, mouseDown } = fixture();
    const event = mouseDown();
    expect(node.classList.toggle).toHaveBeenCalledWith('pywebview-drag-region', true);
    expect(event.preventDefault).toHaveBeenCalledOnce();
    expect(event.stopPropagation).not.toHaveBeenCalled();
  });

  it('preserves interactive defaults while stopping the body drag listener', () => {
    const event = fixture().mouseDown({ target: new Target(true) });
    expect(event.preventDefault).not.toHaveBeenCalled();
    expect(event.stopPropagation).toHaveBeenCalledOnce();
  });

  it.each([{ button: 2 }, { ctrlKey: true }])('does not drag on a context-menu gesture %o', (gesture) => {
    const event = fixture().mouseDown(gesture);
    expect(event.preventDefault).not.toHaveBeenCalled();
    expect(event.stopPropagation).toHaveBeenCalledOnce();
  });

  it('leaves browser interaction alone and removes listeners on teardown', () => {
    const { node, action, mouseDown } = fixture(false);
    const event = mouseDown();
    expect(event.preventDefault).not.toHaveBeenCalled();
    expect(event.stopPropagation).not.toHaveBeenCalled();
    action.update({ enabled: true });
    action.destroy();
    expect(node.removeEventListener).toHaveBeenCalledWith('mousedown', expect.any(Function));
    expect(node.classList.remove).toHaveBeenCalledWith('pywebview-drag-region');
  });

  describe('with a native drag', () => {
    const native = () => ({ start: vi.fn(), toggleMaximize: vi.fn() });

    it('hands the drag to the host once the pointer really moves', () => {
      const drag = native();
      const { node, mouseDown, windowListeners } = fixture(true, drag);
      expect(node.classList.toggle).toHaveBeenLastCalledWith('pywebview-drag-region', false);
      mouseDown({ screenX: 100, screenY: 20, detail: 1 });
      windowListeners.mousemove({ buttons: 1, screenX: 102, screenY: 21 } as MouseEvent);
      expect(drag.start).not.toHaveBeenCalled();
      windowListeners.mousemove({ buttons: 1, screenX: 106, screenY: 21 } as MouseEvent);
      windowListeners.mousemove({ buttons: 1, screenX: 120, screenY: 21 } as MouseEvent);
      expect(drag.start).toHaveBeenCalledOnce();
    });

    it('starts nothing after the button is released', () => {
      const drag = native();
      const { mouseDown, windowListeners } = fixture(true, drag);
      mouseDown({ screenX: 100, screenY: 20, detail: 1 });
      windowListeners.mouseup({} as MouseEvent);
      windowListeners.mousemove({ buttons: 0, screenX: 140, screenY: 21 } as MouseEvent);
      expect(drag.start).not.toHaveBeenCalled();
    });

    it('maximizes on a double click', () => {
      const drag = native();
      fixture(true, drag).mouseDown({ screenX: 100, screenY: 20, detail: 2 });
      expect(drag.toggleMaximize).toHaveBeenCalledOnce();
    });
  });
});

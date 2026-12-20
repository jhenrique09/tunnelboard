// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import { dialogEscape, dialogFocus, dialogOwnsEscape } from './dialogFocus';

// A minimal stand-in for the DOM: elements that know their children, can take
// focus, and report whether they are still attached.
class FakeElement {
  children: FakeElement[] = [];
  attributes = new Map<string, string>();
  isConnected = true;
  autofocus: FakeElement | null = null;
  constructor(private readonly page: { activeElement: FakeElement | null }) {}
  focus() {
    this.page.activeElement = this;
  }
  contains(other: unknown): boolean {
    return other === this || this.children.some((child) => child.contains(other));
  }
  querySelector() {
    return this.autofocus;
  }
  hasAttribute(name: string) {
    return this.attributes.has(name);
  }
  setAttribute(name: string, value: string) {
    this.attributes.set(name, value);
  }
}

function setup() {
  const page = { activeElement: null as FakeElement | null, body: null as unknown as FakeElement };
  page.body = new FakeElement(page);
  vi.stubGlobal('HTMLElement', FakeElement);
  vi.stubGlobal('document', page);
  const opener = new FakeElement(page);
  const dialog = new FakeElement(page);
  const field = new FakeElement(page);
  dialog.children.push(field);
  return { page, opener, dialog, field };
}

describe('dialog focus', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('moves focus into the dialog and back to the control that opened it', () => {
    const { page, opener, dialog, field } = setup();
    opener.focus();
    const close = dialogFocus(dialog as unknown as HTMLElement);
    expect(page.activeElement).toBe(dialog);
    expect(dialog.attributes.get('tabindex')).toBe('-1');
    field.focus();
    close();
    expect(page.activeElement).toBe(opener);
  });

  it('returns focus when the closing dialog already lost it to the page', () => {
    const { page, opener, dialog } = setup();
    opener.focus();
    const close = dialogFocus(dialog as unknown as HTMLElement);
    page.activeElement = page.body;
    close();
    expect(page.activeElement).toBe(opener);
  });

  it('leaves focus alone when it already moved elsewhere on purpose', () => {
    const { page, opener, dialog } = setup();
    opener.focus();
    const close = dialogFocus(dialog as unknown as HTMLElement);
    const nextDialog = new FakeElement(page);
    nextDialog.focus();
    close();
    expect(page.activeElement).toBe(nextDialog);
  });

  it('does not focus a control that is gone', () => {
    const { page, opener, dialog } = setup();
    opener.focus();
    const close = dialogFocus(dialog as unknown as HTMLElement);
    opener.isConnected = false;
    close();
    expect(page.activeElement).toBe(dialog);
  });

  it('focuses the control a dialog marks with data-autofocus, and still returns focus', () => {
    const { page, opener, dialog, field } = setup();
    dialog.autofocus = field;
    opener.focus();
    const close = dialogFocus(dialog as unknown as HTMLElement);
    expect(page.activeElement).toBe(field);
    close();
    expect(page.activeElement).toBe(opener);
  });

  it('keeps focus a dialog already placed inside itself', () => {
    const { page, opener, dialog, field } = setup();
    opener.focus();
    field.focus();
    dialogFocus(dialog as unknown as HTMLElement);
    expect(page.activeElement).toBe(field);
    expect(dialog.hasAttribute('tabindex')).toBe(false);
  });
});

describe('dialog Escape handling', () => {
  afterEach(() => vi.unstubAllGlobals());

  function key(target: unknown = null) {
    return { key: 'Escape', defaultPrevented: false, target, preventDefault: vi.fn() } as unknown as KeyboardEvent;
  }

  it('lets only the topmost dialog answer Escape', () => {
    const { dialog } = setup();
    const page = document as unknown as { activeElement: FakeElement | null };
    const lower = dialog as unknown as HTMLElement;
    const closeLower = dialogFocus(lower);
    const upper = new FakeElement(page) as unknown as HTMLElement;
    const closeUpper = dialogFocus(upper);

    expect(dialogOwnsEscape(key(), upper)).toBe(true);
    expect(dialogOwnsEscape(key(), lower)).toBe(false);

    closeUpper();
    expect(dialogOwnsEscape(key(), lower)).toBe(true);
    closeLower();
    expect(dialogOwnsEscape(key(), lower)).toBe(false);
  });

  it('leaves Escape to an element that keeps it, such as a terminal', () => {
    const { dialog } = setup();
    const element = dialog as unknown as HTMLElement;
    const close = dialogFocus(element);
    const terminal = { closest: (selector: string) => selector === '[data-dialog-keeps-escape]' ? {} : null };

    expect(dialogOwnsEscape(key(terminal), element)).toBe(false);
    close();
  });

  it('runs the handler of the topmost dialog only', () => {
    const listeners: Array<(event: KeyboardEvent) => void> = [];
    const { page } = setup();
    vi.stubGlobal('window', {
      addEventListener: (_type: string, listener: (event: KeyboardEvent) => void) => listeners.push(listener),
      removeEventListener: (_type: string, listener: (event: KeyboardEvent) => void) => {
        listeners.splice(listeners.indexOf(listener), 1);
      }
    });
    const signIn = new FakeElement(page) as unknown as HTMLElement;
    const confirmation = new FakeElement(page) as unknown as HTMLElement;
    const cancelSignIn = vi.fn();
    const closeConfirmation = vi.fn();
    const closeSignIn = dialogFocus(signIn);
    const detachSignIn = dialogEscape(cancelSignIn)(signIn);
    const closeTop = dialogFocus(confirmation);
    const detachTop = dialogEscape(closeConfirmation)(confirmation);

    const event = key();
    for (const listener of [...listeners]) listener(event);

    expect(closeConfirmation).toHaveBeenCalledTimes(1);
    expect(cancelSignIn).not.toHaveBeenCalled();
    detachTop(); closeTop(); detachSignIn(); closeSignIn();
    expect(listeners).toHaveLength(0);
  });
});


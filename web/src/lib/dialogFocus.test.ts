// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import { dialogFocus } from './dialogFocus';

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

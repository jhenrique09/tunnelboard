// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { isApplePlatform, isSearchShortcut, takesText } from './searchShortcut';

const key = (value: string, modifiers: Partial<{ metaKey: boolean; ctrlKey: boolean; altKey: boolean; shiftKey: boolean }> = {}) => ({
  key: value,
  metaKey: false,
  ctrlKey: false,
  altKey: false,
  shiftKey: false,
  ...modifiers
});
const button = { tagName: 'BUTTON' };
const textField = { tagName: 'INPUT', type: 'search' };

describe('search shortcut', () => {
  it('takes / only when no text field has focus', () => {
    expect(isSearchShortcut(key('/'), button, true)).toBe(true);
    expect(isSearchShortcut(key('/'), null, false)).toBe(true);
    expect(isSearchShortcut(key('/', { shiftKey: true }), button, false)).toBe(true);
    expect(isSearchShortcut(key('/'), textField, true)).toBe(false);
    expect(isSearchShortcut(key('/'), { tagName: 'TEXTAREA' }, true)).toBe(false);
    expect(isSearchShortcut(key('/'), { tagName: 'DIV', isContentEditable: true }, true)).toBe(false);
    expect(isSearchShortcut(key('/', { ctrlKey: true }), button, false)).toBe(false);
  });

  it('takes the platform find shortcut, even from a text field', () => {
    expect(isSearchShortcut(key('f', { metaKey: true }), textField, true)).toBe(true);
    expect(isSearchShortcut(key('f', { ctrlKey: true }), button, false)).toBe(true);
    expect(isSearchShortcut(key('F', { ctrlKey: true }), button, false)).toBe(true);
  });

  it('leaves other shortcuts to the system', () => {
    expect(isSearchShortcut(key('f', { ctrlKey: true }), button, true)).toBe(false);
    expect(isSearchShortcut(key('f', { metaKey: true }), button, false)).toBe(false);
    expect(isSearchShortcut(key('f', { metaKey: true, shiftKey: true }), button, true)).toBe(false);
    expect(isSearchShortcut(key('f', { metaKey: true, altKey: true }), button, true)).toBe(false);
    expect(isSearchShortcut(key('f'), button, true)).toBe(false);
    expect(isSearchShortcut(key('g', { metaKey: true }), button, true)).toBe(false);
  });

  it('knows which elements take text', () => {
    expect(takesText({ tagName: 'INPUT' })).toBe(true);
    expect(takesText({ tagName: 'INPUT', type: 'checkbox' })).toBe(false);
    expect(takesText({ tagName: 'SELECT' })).toBe(true);
    expect(takesText(button)).toBe(false);
    expect(takesText(null)).toBe(false);
  });

  it('recognises Apple platforms', () => {
    expect(isApplePlatform('MacIntel')).toBe(true);
    expect(isApplePlatform('Win32')).toBe(false);
    expect(isApplePlatform('Linux x86_64')).toBe(false);
  });
});

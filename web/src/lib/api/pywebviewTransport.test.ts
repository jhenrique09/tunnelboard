// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';
import {
  PyWebViewTransport,
  resolveDesktopBootstrap,
  type DesktopBootstrap
} from './pywebviewTransport';

function envelope<T>(result: T) {
  return { ok: true, correlation_id: 'request_12345678', result };
}

describe('PyWebViewTransport', () => {
  it.each(['example-archive-key', ''])('reads native clipboard text without WebKit permission: %j', async (text) => {
    const read = vi.fn(async () => envelope({ text }));
    const browserRead = vi.fn(async () => { throw new Error('WebKit denied clipboard access'); });
    vi.stubGlobal('navigator', { clipboard: { readText: browserRead } });
    try {
      const api = { read_clipboard: read } as unknown as DesktopBootstrap['api'];
      const transport = new PyWebViewTransport({ token: 'session-token', api });
      await expect(transport.readClipboardText()).resolves.toBe(text);
      expect(read).toHaveBeenCalledWith('session-token', expect.any(String));
      expect(browserRead).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('uses the browser clipboard when the desktop platform has no native reader', async () => {
    const browserRead = vi.fn(async () => 'browser-text');
    vi.stubGlobal('navigator', { clipboard: { readText: browserRead } });
    try {
      const api = { read_clipboard: async () => envelope({ text: null }) } as unknown as DesktopBootstrap['api'];
      const transport = new PyWebViewTransport({ token: 'session-token', api });
      await expect(transport.readClipboardText()).resolves.toBe('browser-text');
      expect(browserRead).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('copies through the native clipboard and falls back to the web view', async () => {
    const browserWrite = vi.fn(async () => undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText: browserWrite } });
    try {
      const write = vi.fn()
        .mockResolvedValueOnce(envelope({ written: true }))
        .mockResolvedValueOnce(envelope({ written: false }));
      const api = { write_clipboard: write } as unknown as DesktopBootstrap['api'];
      const transport = new PyWebViewTransport({ token: 'session-token', api });

      await transport.writeClipboardText('example-archive-key');
      expect(write).toHaveBeenCalledWith('session-token', expect.any(String), 'example-archive-key');
      expect(browserWrite).not.toHaveBeenCalled();

      await transport.writeClipboardText('example-archive-key');
      expect(browserWrite).toHaveBeenCalledWith('example-archive-key');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('opens external links through the authenticated bridge', async () => {
    const open = vi.fn(async () => envelope({ opened: true }));
    const api = { open_external: open } as unknown as DesktopBootstrap['api'];

    await new PyWebViewTransport({ token: 'session-token', api }).openExternal('https://portal.example.com/');

    expect(open).toHaveBeenCalledWith('session-token', expect.any(String), 'https://portal.example.com/');
  });

  it('keeps files other than the connection archive out of the native save dialog', async () => {
    const save = vi.fn(async () => envelope({ saved: true }));
    const api = { save_connection_archive: save } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    // No document in this environment, so the web view download reports nothing saved.
    await expect(transport.saveFile('response.bin', Uint8Array.of(1, 2), 'application/octet-stream'))
      .resolves.toBe(false);
    expect(save).not.toHaveBeenCalled();
  });

  it('uploads files in bounded chunks before invoking an allowlisted operation', async () => {
    const calls: Array<{ name: string; arguments: unknown[] }> = [];
    const api = {
      upload_begin: async (...args: unknown[]) => {
        calls.push({ name: 'begin', arguments: args });
        return envelope({ upload_id: 'upload_12345678901234567890123456789012' });
      },
      upload_chunk: async (...args: unknown[]) => {
        calls.push({ name: 'chunk', arguments: args });
        return envelope({ complete: true });
      },
      upload_cancel: async (...args: unknown[]) => {
        calls.push({ name: 'cancel', arguments: args });
        return envelope({ cancelled: true });
      },
      invoke: async (...args: unknown[]) => {
        calls.push({ name: 'invoke', arguments: args });
        return envelope({ operation: { id: 'operation-1' } });
      }
    } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    const result = await transport.request<{ operation: { id: string } }>('create_vpn', {
      name: 'customer-a',
      profile: new File(['profile'], 'profile.conf')
    });

    expect(result.operation.id).toBe('operation-1');
    expect(calls.map((call) => call.name)).toEqual(['begin', 'chunk', 'invoke']);
    expect(calls[2].arguments[2]).toBe('create_vpn');
    expect(calls[2].arguments[3]).toMatchObject({
      profile: { upload_id: 'upload_12345678901234567890123456789012' }
    });
  });

  it('invokes route synchronization with the client payload unchanged', async () => {
    const invoke = vi.fn(async () => envelope({ connection: 'customer-a', available: false }));
    const api = { invoke } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    await transport.request('route_sync_check', { client: 'customer-a' });
    await transport.request('route_origin_clear_all', { expected_revision: null });

    expect(invoke).toHaveBeenNthCalledWith(1, 'session-token', expect.any(String), 'route_sync_check', { client: 'customer-a' });
    expect(invoke).toHaveBeenNthCalledWith(2, 'session-token', expect.any(String), 'route_origin_clear_all', { expected_revision: null });
  });

  it('converts a stale route review into the same ApiError used by HTTP', async () => {
    const api = {
      invoke: async () => ({ ok: false, correlation_id: 'request_12345678', error: { status: 409, code: 'error.route_sync_stale' } })
    } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    await expect(transport.request('route_sync_save', { client: 'customer-a' })).rejects.toMatchObject({
      status: 409,
      body: { code: 'error.route_sync_stale' }
    });
  });

  it('converts bridge failures to the same ApiError used by HTTP', async () => {
    const api = {
      invoke: async () => ({
        ok: false,
        correlation_id: 'request_12345678',
        error: { status: 400, code: 'error.invalid_request', arguments: {} }
      })
    } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    await expect(transport.request('system')).rejects.toMatchObject({
      status: 400,
      body: { code: 'error.invalid_request' }
    });
  });

  it('sends desktop window actions only through the authenticated bridge', async () => {
    const invoke = vi.fn(async () =>
      envelope({ action: 'minimize', maximized: false })
    );
    const api = { invoke } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    await expect(
      transport.request('window_action', { action: 'minimize' })
    ).resolves.toEqual({ action: 'minimize', maximized: false });
    expect(invoke).toHaveBeenCalledWith(
      'session-token',
      expect.any(String),
      'window_action',
      { action: 'minimize' }
    );
  });

  it('saves an exported archive through the authenticated native dialog', async () => {
    const save = vi.fn(async () => envelope({ saved: true }));
    const api = {
      save_connection_archive: save
    } as unknown as DesktopBootstrap['api'];
    const transport = new PyWebViewTransport({ token: 'session-token', api });

    await expect(
      transport.saveFile('tunnelboard-connections.json', '{}\n')
    ).resolves.toBe(true);
    expect(save).toHaveBeenCalledWith(
      'session-token',
      expect.any(String),
      'tunnelboard-connections.json',
      '{}\n'
    );
  });

  it('waits until pywebview has injected the handshake method', async () => {
    const originalWindow = globalThis.window;
    const bridgeWindow = new EventTarget() as Window;
    const handshake = vi.fn(async () => envelope({ token: 'session-token' }));
    Object.assign(bridgeWindow, {
      location: { search: '', hash: '#tunnelboard_transport=pywebview' },
      pywebview: { api: {} },
      setTimeout,
      clearTimeout
    });
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      value: bridgeWindow
    });

    try {
      const pending = resolveDesktopBootstrap();
      await Promise.resolve();
      expect(handshake).not.toHaveBeenCalled();

      bridgeWindow.pywebview = {
        api: { handshake } as unknown as DesktopBootstrap['api']
      };
      bridgeWindow.dispatchEvent(new Event('pywebviewready'));

      await expect(pending).resolves.toMatchObject({ token: 'session-token' });
      expect(handshake).toHaveBeenCalledOnce();
    } finally {
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        value: originalWindow
      });
    }
  });
});

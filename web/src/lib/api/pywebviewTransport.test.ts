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

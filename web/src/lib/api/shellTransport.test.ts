// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import { ShellBridgeTransport, ShellWebSocketTransport } from './shellTransport';
import type { DesktopBootstrap } from './pywebviewTransport';

describe('ShellWebSocketTransport', () => {
  it('preserves shell output received before the consumer is registered', async () => {
    const sockets: FakeWebSocket[] = [];

    class FakeWebSocket {
      static readonly OPEN = 1;
      readonly readyState = FakeWebSocket.OPEN;
      binaryType = '';
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onmessage: ((event: MessageEvent) => void) | null = null;
      onclose: (() => void) | null = null;
      send = vi.fn();
      close = vi.fn();

      constructor() {
        sockets.push(this);
      }
    }

    vi.stubGlobal('window', { location: { protocol: 'http:', host: '127.0.0.1:8844' } });
    vi.stubGlobal('WebSocket', FakeWebSocket);
    try {
      const pending = new ShellWebSocketTransport(async () => 'session-token').open('alpha');
      await Promise.resolve();
      const socket = sockets[0];
      socket.onmessage?.({ data: 'root@container:/# ' } as MessageEvent);
      socket.onopen?.();
      const connection = await pending;
      const received: string[] = [];

      connection.onData((data) => received.push(new TextDecoder().decode(data)));

      expect(received).toEqual(['root@container:/# ']);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

afterEach(() => vi.unstubAllGlobals());

function deferred() {
  let resolve: () => void = () => {};
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

describe('desktop bridge shell', () => {
  it('delivers writes in order, one bridge call at a time', async () => {
    const sent: string[] = [];
    const pending: Array<() => void> = [];
    const reads = deferred();
    const api = {
      shell_open: async () => ({ ok: true, correlation_id: 'a', result: { session_id: 'session-a' } }),
      shell_read: async () => {
        await reads.promise;
        return { ok: true, correlation_id: 'a', result: { data: '', eof: true } };
      },
      shell_write: (_token: string, _correlation: string, _session: string, data: string) => {
        sent.push(atob(data));
        return new Promise((resolve) => {
          pending.push(() => resolve({ ok: true, correlation_id: 'a', result: { written: 1 } }));
        });
      },
      shell_resize: async () => ({ ok: true, correlation_id: 'a', result: {} }),
      shell_close: async () => ({ ok: true, correlation_id: 'a', result: {} })
    };
    const transport = new ShellBridgeTransport({ token: 'token', api } as unknown as DesktopBootstrap);
    const shell = await transport.open('customer-a');

    shell.write(new TextEncoder().encode('a'));
    shell.write(new TextEncoder().encode('b'));
    await Promise.resolve();
    expect(sent).toEqual(['a']);

    pending.shift()?.();
    await vi.waitFor(() => expect(sent).toEqual(['a', 'b']));
    pending.shift()?.();
    shell.close();
    reads.resolve();
  });
});

class FakeSocket {
  static OPEN = 1;
  static instance: FakeSocket | null = null;
  readyState = 0;
  binaryType = '';
  closed = false;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  constructor() { FakeSocket.instance = this; }
  send() {}
  close() {
    this.closed = true;
    this.readyState = 3;
  }
}

describe('browser shell', () => {
  it('closes the session when the socket fails after it opened', async () => {
    vi.stubGlobal('window', { location: { protocol: 'http:', host: '127.0.0.1:8844' } });
    vi.stubGlobal('WebSocket', FakeSocket);
    const transport = new ShellWebSocketTransport(async () => 'csrf');
    const opening = transport.open('customer-a');
    await vi.waitFor(() => expect(FakeSocket.instance?.onopen).toBeTruthy());
    const socket = FakeSocket.instance as FakeSocket;
    socket.readyState = FakeSocket.OPEN;
    socket.onopen?.();
    const shell = await opening;
    const closed = vi.fn();
    shell.onClose(closed);

    socket.onerror?.();

    expect(socket.closed).toBe(true);
    expect(closed).toHaveBeenCalledTimes(1);
    socket.onclose?.();
    expect(closed).toHaveBeenCalledTimes(1);
  });
});

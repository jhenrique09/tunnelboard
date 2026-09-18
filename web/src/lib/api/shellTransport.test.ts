// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';

import { ShellWebSocketTransport } from './shellTransport';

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

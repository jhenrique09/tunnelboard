// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { ApiError } from './transport';
import { t } from '#lib/i18n.ts';
import { OperatorError } from '#lib/userError.ts';
import type { DesktopBootstrap } from './pywebviewTransport';

export interface ShellConnection {
  onData(callback: (data: Uint8Array) => void): void;
  onClose(callback: () => void): void;
  write(data: Uint8Array): void;
  resize(rows: number, columns: number): void;
  close(): void;
}

export interface ShellTransport {
  open(client: string): Promise<ShellConnection>;
}

export class ShellWebSocketTransport implements ShellTransport {
  constructor(private readonly csrf: () => Promise<string>) {}

  async open(client: string): Promise<ShellConnection> {
    const token = await this.csrf();
    const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(
      `${scheme}//${window.location.host}/api/v1/vpns/${encodeURIComponent(client)}/shell`,
      ['tunnelboard', token]
    );
    socket.binaryType = 'arraybuffer';
    let dataCallback = (_data: Uint8Array) => {};
    let closeCallback = () => {};
    let hasDataCallback = false;
    const buffered: Uint8Array[] = [];
    socket.onmessage = (event) => {
      const data = event.data instanceof ArrayBuffer
        ? new Uint8Array(event.data)
        : typeof event.data === 'string'
          ? new TextEncoder().encode(event.data)
          : null;
      if (!data) return;
      if (!hasDataCallback) buffered.push(data);
      else dataCallback(data);
    };
    let closeReported = false;
    const reportClose = () => {
      if (closeReported) return;
      closeReported = true;
      closeCallback();
    };
    await new Promise<void>((resolve, reject) => {
      const failed = () => reject(new OperatorError(t('diagnostics_shell_failed')));
      socket.onopen = () => resolve();
      socket.onerror = failed;
      socket.onclose = failed;
    });
    socket.onclose = reportClose;
    // An error after the socket opened ends the session; without this the terminal
    // keeps accepting input that is silently dropped.
    socket.onerror = () => {
      socket.close();
      reportClose();
    };
    return {
      onData: (callback) => {
        dataCallback = callback;
        hasDataCallback = true;
        for (const data of buffered.splice(0)) callback(data);
      },
      onClose: (callback) => { closeCallback = callback; },
      write: (data) => {
        if (socket.readyState !== WebSocket.OPEN) return;
        const copy = new ArrayBuffer(data.byteLength);
        new Uint8Array(copy).set(data);
        socket.send(copy);
      },
      resize: (rows, columns) => socket.readyState === WebSocket.OPEN && socket.send(JSON.stringify({ type: 'resize', rows, columns })),
      close: () => socket.close()
    };
  }
}

function correlation(): string {
  return crypto.randomUUID().replaceAll('-', '_');
}

function unwrap<T>(envelope: { ok: boolean; result?: T; error?: { status: number; code: string; message?: string } }): T {
  if (!envelope.ok || envelope.result === undefined) {
    const error = envelope.error ?? { status: 500, code: 'desktop_shell_error' };
    throw new ApiError(error.status, error);
  }
  return envelope.result;
}

function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function toBase64(value: Uint8Array): string {
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export class ShellBridgeTransport implements ShellTransport {
  constructor(private readonly desktop: DesktopBootstrap) {}

  async open(client: string): Promise<ShellConnection> {
    const opened = unwrap(
      await this.desktop.api.shell_open(this.desktop.token, correlation(), client)
    );
    const session = opened.session_id;
    let closed = false;
    let dataCallback = (_data: Uint8Array) => {};
    let closeCallback = () => {};
    let hasDataCallback = false;
    const buffered: Uint8Array[] = [];
    let closePending = false;
    let outgoing: Promise<unknown> = Promise.resolve();
    const enqueue = (send: () => Promise<unknown>) => {
      outgoing = outgoing.then(() => (closed ? undefined : send())).catch(() => undefined);
    };
    const poll = async () => {
      while (!closed) {
        try {
          const result = unwrap(
            await this.desktop.api.shell_read(
              this.desktop.token,
              correlation(),
              session,
              4096
            )
          );
          if (result.data) {
            const data = fromBase64(result.data);
            if (!hasDataCallback) buffered.push(data);
            else dataCallback(data);
          }
          if (result.eof) break;
        } catch {
          break;
        }
      }
      closed = true;
      closePending = true;
      closeCallback();
    };
    void poll();
    return {
      onData: (callback) => {
        dataCallback = callback;
        hasDataCallback = true;
        for (const data of buffered.splice(0)) callback(data);
      },
      onClose: (callback) => {
        closeCallback = callback;
        if (closePending) callback();
      },
      // Bridge calls are independent requests; chain them so keystrokes and resizes
      // reach the session in the order they were typed.
      write: (data) => { enqueue(() => this.desktop.api.shell_write(this.desktop.token, correlation(), session, toBase64(data))); },
      resize: (rows, columns) => { enqueue(() => this.desktop.api.shell_resize(this.desktop.token, correlation(), session, rows, columns)); },
      close: () => {
        if (closed) return;
        closed = true;
        void this.desktop.api.shell_close(this.desktop.token, correlation(), session);
      }
    };
  }
}

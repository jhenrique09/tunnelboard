// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import {
  ApiError,
  type ApplicationTransport,
  type OperationName,
  type OperationPayload,
  type SavedFileContent
} from './transport';
import { saveBrowserFile } from './httpTransport';
import { t } from '#lib/i18n.ts';
import type { DesktopWindowPlatform } from './types';
import { OperatorError } from '#lib/userError.ts';

interface BridgeEnvelope<T> {
  ok: boolean;
  correlation_id: string;
  result?: T;
  error?: {
    status: number;
    code: string;
    arguments?: Record<string, string | number | boolean>;
  };
}

interface DesktopBridgeApi {
  read_clipboard(token: string, correlation: string): Promise<BridgeEnvelope<{ text: string | null }>>;
  write_clipboard(token: string, correlation: string, text: string): Promise<BridgeEnvelope<{ written: boolean }>>;
  handshake(correlation: string): Promise<BridgeEnvelope<{ token: string }>>;
  open_external(token: string, correlation: string, url: string): Promise<BridgeEnvelope<{ opened: boolean }>>;
  save_connection_archive(token: string, correlation: string, filename: string, content: string): Promise<BridgeEnvelope<{ saved: boolean }>>;
  invoke(token: string, correlation: string, operation: OperationName, payload: OperationPayload): Promise<BridgeEnvelope<unknown>>;
  upload_begin(token: string, correlation: string, name: string, size: number, kind: 'profile' | 'support' | 'archive'): Promise<BridgeEnvelope<{ upload_id: string }>>;
  upload_chunk(token: string, correlation: string, uploadId: string, data: string, final: boolean): Promise<BridgeEnvelope<unknown>>;
  upload_cancel(token: string, correlation: string, uploadId: string): Promise<BridgeEnvelope<unknown>>;
  shell_open(token: string, correlation: string, client: string): Promise<BridgeEnvelope<{ session_id: string }>>;
  shell_read(token: string, correlation: string, sessionId: string, maximum: number): Promise<BridgeEnvelope<{ data: string; eof: boolean }>>;
  shell_write(token: string, correlation: string, sessionId: string, data: string): Promise<BridgeEnvelope<{ written: number }>>;
  shell_resize(token: string, correlation: string, sessionId: string, rows: number, columns: number): Promise<BridgeEnvelope<unknown>>;
  shell_close(token: string, correlation: string, sessionId: string): Promise<BridgeEnvelope<unknown>>;
}

const CHUNK_SIZE = 192 * 1024;
const CONNECTION_ARCHIVE_NAME = 'tunnelboard-connections.json';
const BRIDGE_READY_TIMEOUT_MS = 10_000;

export interface DesktopBootstrap {
  token: string;
  api: DesktopBridgeApi;
}

function correlation(): string {
  return crypto.randomUUID().replaceAll('-', '_');
}

function unwrap<T>(envelope: BridgeEnvelope<T>): T {
  if (!envelope.ok || envelope.result === undefined) {
    const error = envelope.error ?? { status: 500, code: 'desktop_bridge_error' };
    throw new ApiError(error.status, error);
  }
  return envelope.result;
}

function bytesToBase64(bytes: Uint8Array): string {
  let value = '';
  for (let index = 0; index < bytes.length; index += 0x8000) {
    value += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return btoa(value);
}

export class PyWebViewTransport implements ApplicationTransport {
  constructor(private readonly desktop: DesktopBootstrap) {}

  async readClipboardText(): Promise<string> {
    const result = unwrap(await this.desktop.api.read_clipboard(this.desktop.token, correlation()));
    return result.text ?? navigator.clipboard.readText();
  }

  async request<T>(operation: OperationName, payload: OperationPayload = {}): Promise<T> {
    const prepared = { ...payload };
    const activeUploads: string[] = [];
    try {
      if (payload.profile instanceof File) {
        prepared.profile = await this.upload(payload.profile, 'profile', activeUploads);
      }
      if (Array.isArray(payload.support_files)) {
        prepared.support_files = await Promise.all(
          payload.support_files.map((file) => this.upload(file as File, 'support', activeUploads))
        );
      }
      if (payload.archive instanceof File) {
        prepared.archive = await this.upload(payload.archive, 'archive', activeUploads);
      }
      return unwrap<T>(
        await this.desktop.api.invoke(
          this.desktop.token,
          correlation(),
          operation,
          prepared
        ) as BridgeEnvelope<T>
      );
    } catch (error) {
      await Promise.allSettled(
        activeUploads.map((id) =>
          this.desktop.api.upload_cancel(this.desktop.token, correlation(), id)
        )
      );
      throw error;
    }
  }

  async writeClipboardText(text: string): Promise<void> {
    const result = unwrap(await this.desktop.api.write_clipboard(this.desktop.token, correlation(), text));
    // Platforms without a native writer leave the copy to the web view.
    if (!result.written) await navigator.clipboard.writeText(text);
  }

  async openExternal(url: string): Promise<void> {
    unwrap(await this.desktop.api.open_external(this.desktop.token, correlation(), url));
  }

  async saveFile(filename: string, content: SavedFileContent, contentType?: string): Promise<boolean> {
    // The native save dialog accepts only the connection archive; other files keep
    // the web view's own download handling.
    if (filename !== CONNECTION_ARCHIVE_NAME || typeof content !== 'string') {
      return saveBrowserFile(filename, content, contentType);
    }
    return unwrap(
      await this.desktop.api.save_connection_archive(
        this.desktop.token,
        correlation(),
        filename,
        content
      )
    ).saved;
  }

  private async upload(file: File, kind: 'profile' | 'support' | 'archive', active: string[]) {
    const started = unwrap(
      await this.desktop.api.upload_begin(
        this.desktop.token,
        correlation(),
        file.name,
        file.size,
        kind
      )
    );
    active.push(started.upload_id);
    for (let offset = 0; offset < file.size || (file.size === 0 && offset === 0); offset += CHUNK_SIZE) {
      const end = Math.min(file.size, offset + CHUNK_SIZE);
      const bytes = new Uint8Array(await file.slice(offset, end).arrayBuffer());
      const final = end === file.size;
      unwrap(
        await this.desktop.api.upload_chunk(
          this.desktop.token,
          correlation(),
          started.upload_id,
          bytesToBase64(bytes),
          final
        )
      );
      if (file.size === 0) break;
    }
    return { upload_id: started.upload_id };
  }
}

let bootstrapPromise: Promise<DesktopBootstrap | null> | null = null;

export function desktopBootstrap(): DesktopBootstrap | null {
  return window.__TUNNELBOARD_DESKTOP__ ?? null;
}

export function resolveDesktopBootstrap(): Promise<DesktopBootstrap | null> {
  const current = desktopBootstrap();
  if (current) return Promise.resolve(current);
  if (bootstrapPromise) return bootstrapPromise;
  if (!desktopTransportRequested()) return Promise.resolve(null);
  bootstrapPromise = new Promise((resolve, reject) => {
    let connecting = false;
    let timeout: number | undefined;

    const readyApi = (): DesktopBridgeApi | null => {
      const api = window.pywebview?.api;
      return api && typeof api.handshake === 'function' ? api : null;
    };
    const cleanup = () => {
      window.removeEventListener('pywebviewready', connect);
      if (timeout !== undefined) window.clearTimeout(timeout);
    };
    const connect = async () => {
      const api = readyApi();
      if (!api || connecting) return;
      connecting = true;
      cleanup();
      try {
        const result = unwrap(await api.handshake(correlation()));
        const bootstrap = { token: result.token, api };
        window.__TUNNELBOARD_DESKTOP__ = bootstrap;
        resolve(bootstrap);
      } catch (error) {
        bootstrapPromise = null;
        reject(error);
      }
    };
    window.addEventListener('pywebviewready', connect);
    timeout = window.setTimeout(() => {
      cleanup();
      bootstrapPromise = null;
      reject(new OperatorError(t('page_open_failed')));
    }, BRIDGE_READY_TIMEOUT_MS);
    void connect();
  });
  return bootstrapPromise;
}

/** Whether the page was opened by the desktop shell, decided before the bridge is ready. */
export function desktopTransportRequested(): boolean {
  return typeof window !== 'undefined' && (
    new URLSearchParams(window.location.search).get('tunnelboard_transport') === 'pywebview' ||
    window.location.hash.includes('tunnelboard_transport=pywebview')
  );
}

/**
 * Window controls the desktop shell reported earlier in this document, so the title
 * bar can render before the system information request returns.
 */
export function rememberedDesktopWindowControls(): { enabled: true; platform: DesktopWindowPlatform } | null {
  const platform = typeof window !== 'undefined' ? window.__TUNNELBOARD_WINDOW_PLATFORM__ : undefined;
  return desktopTransportRequested() && platform ? { enabled: true, platform } : null;
}

export function rememberDesktopWindowPlatform(platform: DesktopWindowPlatform) {
  window.__TUNNELBOARD_WINDOW_PLATFORM__ = platform;
}

export { bytesToBase64, correlation, unwrap };

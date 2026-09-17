// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { TunnelBoardClient } from './client';
import { resolveDesktopBootstrap, type DesktopBootstrap } from './pywebviewTransport';

vi.mock('./pywebviewTransport', async (importOriginal) => ({
  ...await importOriginal<typeof import('./pywebviewTransport')>(),
  resolveDesktopBootstrap: vi.fn()
}));

afterEach(() => vi.resetAllMocks());

describe('desktop transport recovery', () => {
  it('retries bridge selection after startup fails, sharing concurrent attempts', async () => {
    const invoke = vi.fn(async () => ({ ok: true, result: { version: 'dev' } }));
    const resolve = vi.mocked(resolveDesktopBootstrap);
    resolve.mockRejectedValueOnce(new Error('Bridge unavailable'));
    resolve.mockResolvedValueOnce({
      token: 'session-token', api: { invoke }
    } as unknown as DesktopBootstrap);
    const client = new TunnelBoardClient();

    const first = client.system();
    const concurrent = client.system();
    await expect(first).rejects.toThrow('Bridge unavailable');
    await expect(concurrent).rejects.toThrow('Bridge unavailable');
    expect(resolve).toHaveBeenCalledTimes(1);
    expect(invoke).not.toHaveBeenCalled();

    await expect(client.system()).resolves.toEqual({ version: 'dev' });
    expect(resolve).toHaveBeenCalledTimes(2);
    expect(invoke).toHaveBeenCalledOnce();
  });

  it('does not replay a failed mutation or discard an established transport', async () => {
    const invoke = vi.fn()
      .mockRejectedValueOnce(new Error('Request failed'))
      .mockResolvedValueOnce({ ok: true, result: { version: 'dev' } });
    const resolve = vi.mocked(resolveDesktopBootstrap);
    resolve.mockResolvedValue({
      token: 'session-token', api: { invoke }
    } as unknown as DesktopBootstrap);
    const client = new TunnelBoardClient();

    await expect(client.applyRoutes({
      saved_revision_id: 'revision-123', interruption_names: []
    })).rejects.toThrow('Request failed');
    expect(invoke).toHaveBeenCalledOnce();
    await expect(client.system()).resolves.toEqual({ version: 'dev' });
    expect(resolve).toHaveBeenCalledOnce();
    expect(invoke).toHaveBeenCalledTimes(2);
  });
});

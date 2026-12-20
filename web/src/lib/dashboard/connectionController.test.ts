// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';
import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { FavoriteServiceInput, VpnSummary } from '#lib/api/types.ts';
import { ApiError } from '#lib/api/transport.ts';
import { ConnectionController } from './connectionController.ts';
import { DashboardState } from './dashboardState.svelte.ts';
import { DialogState } from './dialogState.svelte.ts';
import type { StatusSync } from './statusSync.svelte.ts';

const vpn = { id: 'customer-a', name: 'customer-a' } as VpnSummary;
const input = {
  name: 'Portal', protocol: 'https', host: 'portal.example.com', port: 443, path: '/',
  action: 'open', probe_interval_seconds: null, routing_pending: false
} as FavoriteServiceInput;

function controller(client: Partial<TunnelBoardClient>) {
  const dashboard = new DashboardState();
  const refreshVpns = vi.fn(async () => {});
  const sync = { refreshVpns } as unknown as StatusSync;
  return {
    dashboard,
    refreshVpns,
    actions: new ConnectionController(dashboard, sync, new DialogState(), client as TunnelBoardClient)
  };
}

describe('favorite service saving', () => {
  it('reports a rejected save to the dialog instead of closing it', async () => {
    const { actions, dashboard, refreshVpns } = controller({
      addFavoriteService: vi.fn(async () => {
        throw new ApiError(400, { code: 'error.validation' });
      })
    });

    const failure = await actions.saveService(vpn, null, input);

    expect(failure).toBeTruthy();
    expect(dashboard.failure).toBe('');
    expect(refreshVpns).not.toHaveBeenCalled();
  });

  it('resolves to null once the service is saved', async () => {
    const addFavoriteService = vi.fn(async () => ({}));
    const { actions, refreshVpns } = controller({ addFavoriteService } as unknown as Partial<TunnelBoardClient>);

    expect(await actions.saveService(vpn, null, input)).toBeNull();
    expect(addFavoriteService).toHaveBeenCalledWith('customer-a', input);
    expect(refreshVpns).toHaveBeenCalledTimes(1);
  });
});

describe('favorite service tests', () => {
  it('ignores a second test while the first one is being requested', async () => {
    let release: () => void = () => undefined;
    const testFavoriteService = vi.fn(() => new Promise((resolve) => {
      release = () => resolve({ id: 'operation-a' });
    }));
    const dashboard = new DashboardState();
    const waitForVpnOperation = vi.fn(async () => {});
    const sync = { refreshVpns: vi.fn(), waitForVpnOperation } as unknown as StatusSync;
    const actions = new ConnectionController(
      dashboard, sync, new DialogState(), { testFavoriteService } as unknown as TunnelBoardClient
    );
    const service = { id: 'service-a' } as never;

    const first = actions.testService(vpn, service);
    await actions.testService(vpn, service);
    release();
    await first;

    expect(testFavoriteService).toHaveBeenCalledTimes(1);
    expect(dashboard.pendingVpnActions).toEqual({});
  });
});


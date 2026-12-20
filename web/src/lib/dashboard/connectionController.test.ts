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
        throw new ApiError(400, { code: 'error.validation', message: 'rejected' });
      })
    });

    const failure = await actions.saveService(vpn, null, input);

    expect(failure).toBeTruthy();
    expect(dashboard.failure).toBe('');
    expect(refreshVpns).not.toHaveBeenCalled();
  });

  it('resolves to null once the service is saved', async () => {
    const addFavoriteService = vi.fn(async () => ({}));
    const { actions, refreshVpns } = controller({ addFavoriteService } as Partial<TunnelBoardClient>);

    expect(await actions.saveService(vpn, null, input)).toBeNull();
    expect(addFavoriteService).toHaveBeenCalledWith('customer-a', input);
    expect(refreshVpns).toHaveBeenCalledTimes(1);
  });
});

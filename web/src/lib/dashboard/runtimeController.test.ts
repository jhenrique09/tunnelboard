// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';
import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { OperationRecord } from '#lib/api/types.ts';
import { DashboardState } from './dashboardState.svelte.ts';
import { DialogState } from './dialogState.svelte.ts';
import { RuntimeController } from './runtimeController.ts';
import type { StatusSync } from './statusSync.svelte.ts';

function setup(waitForOperation: StatusSync['waitForOperation']) {
  const client = { enableRootfulPodman: vi.fn(async () => ({ id: 'rootful-1' }) as OperationRecord) };
  const dashboard = new DashboardState();
  const dialogs = new DialogState();
  const controller = new RuntimeController(
    dashboard, { waitForOperation } as StatusSync, dialogs, client as unknown as TunnelBoardClient
  );
  return { client, controller, dashboard, dialogs };
}

describe('enabling rootful mode', () => {
  it('changes nothing until the operator confirms', async () => {
    const { client, controller, dashboard, dialogs } = setup(
      async () => ({ result: { failed_connections: [] } }) as unknown as OperationRecord
    );
    controller.enableRootful();
    expect(client.enableRootfulPodman).not.toHaveBeenCalled();
    dialogs.acceptConfirmation();
    expect(dashboard.rootfulSwitching).toBe(true);
    await vi.waitFor(() => expect(dashboard.rootfulSwitching).toBe(false));
    expect(client.enableRootfulPodman).toHaveBeenCalledOnce();
    expect(dashboard.notice).not.toBe('');
  });

  it('says what changes on a Linux host before asking', () => {
    const machine = setup(async () => null);
    machine.controller.enableRootful();
    const host = setup(async () => null);
    host.dashboard.containerRuntime = { system_service: true } as DashboardState['containerRuntime'];
    host.controller.enableRootful();
    expect(host.dialogs.confirmation?.message).toBeTruthy();
    expect(host.dialogs.confirmation?.message).not.toBe(machine.dialogs.confirmation?.message);
  });

  it('keeps the reason of a failed switch for the wizard', async () => {
    const { controller, dashboard, dialogs } = setup(async (_operation, _title, onfailure) => {
      await onfailure?.('refused');
      return null;
    });
    controller.enableRootful();
    dialogs.acceptConfirmation();
    await vi.waitFor(() => expect(dashboard.rootfulSwitching).toBe(false));
    expect(dashboard.rootfulFailure).toBe('refused');
    expect(dashboard.notice).toBe('');
  });
});

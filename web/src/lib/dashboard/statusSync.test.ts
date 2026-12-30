// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';
import type {
  AuthChallenge,
  HostTunProvider,
  OperationRecord,
  PrerequisiteReport,
  RouteApplyStatus,
  VpnSnapshot,
  VpnStatusEvent
} from '#lib/api/types.ts';
import { DashboardState } from './dashboardState.svelte.ts';
import { StatusSync, type StatusClient } from './statusSync.svelte.ts';

function operation(overrides: Partial<OperationRecord> = {}): OperationRecord {
  return {
    id: 'operation-a', kind: 'start', status: 'running', step: 'testing_connection',
    message_code: 'operation.connection.testing', message_arguments: {}, result: null,
    error_code: null, error_arguments: null, created_at: '2026-12-20T12:00:00Z',
    updated_at: '2026-12-20T12:00:01Z', challenge: null,
    ...overrides
  };
}

const snapshot: VpnSnapshot = {
  runtime: {
    state: 'ready', kind: 'docker', provider: 'docker-engine', message_code: 'prerequisite.runtime.ready',
    message_arguments: {}, fallback: null, remediation_code: null, remediation_fallback: null, ready: true
  },
  items: [],
  organization_revision: 'revision-1'
};

function fakeClient(overrides: Partial<Record<keyof StatusClient, unknown>> = {}) {
  const client = {
    vpnSnapshot: vi.fn(async () => snapshot),
    routeApplyStatus: vi.fn(async () => ({ route_changes_pending: false }) as unknown as RouteApplyStatus),
    hostTunProvider: vi.fn(async () => ({ state: 'missing' }) as unknown as HostTunProvider),
    prerequisites: vi.fn(async () => ({ checks: [] }) as unknown as PrerequisiteReport),
    operation: vi.fn(async (id: string) => operation({ id })),
    waitForVpnStatus: vi.fn(() => new Promise<VpnStatusEvent>(() => undefined)),
    ...overrides
  };
  return client as typeof client & StatusClient;
}

const noSleep = () => Promise.resolve();

describe('dashboard status refresh', () => {
  it('applies a snapshot and coalesces overlapping requests into one more pass', async () => {
    const state = new DashboardState();
    let release: () => void = () => undefined;
    const client = fakeClient({
      vpnSnapshot: vi.fn()
        .mockImplementationOnce(() => new Promise<VpnSnapshot>((resolve) => { release = () => resolve(snapshot); }))
        .mockResolvedValue(snapshot)
    });
    const status = new StatusSync(state, client, { sleep: noSleep });

    const first = status.refreshVpns();
    const second = status.refreshVpns();
    const third = status.refreshVpns(true);
    expect(client.vpnSnapshot).toHaveBeenCalledTimes(1);
    release();
    await Promise.all([first, second, third]);
    // The troubleshooting request made while the first pass ran is not dropped.
    expect(client.prerequisites).toHaveBeenCalledTimes(1);

    expect(client.vpnSnapshot).toHaveBeenCalledTimes(2);
    expect(state.organizationRevision).toBe('revision-1');
    expect(state.containerRuntimeReady).toBe(true);
    expect(state.refreshingVpns).toBe(false);
  });

  it('does not let an older snapshot replace a newer one', async () => {
    const state = new DashboardState();
    const older = state.beginSnapshot();
    const newer = state.beginSnapshot();

    expect(state.applySnapshot(newer, { ...snapshot, organization_revision: 'revision-2' })).toBe(true);
    expect(state.applySnapshot(older, snapshot)).toBe(false);
    expect(state.organizationRevision).toBe('revision-2');
  });

  it('keeps the routing state a newer refresh showed when the page load ends later', () => {
    const state = new DashboardState();
    const host = (routing: string) => ({
      prerequisites: { checks: [], ready: routing === 'ready' } as unknown as PrerequisiteReport,
      hostTun: { state: routing } as unknown as HostTunProvider,
      routeApplyStatus: { route_changes_pending: false } as unknown as RouteApplyStatus
    });
    const load = state.beginSnapshot();
    const refresh = state.beginSnapshot();
    state.applySnapshot(refresh, snapshot);
    state.hostTun = host('ready').hostTun;

    state.applyPageLoad(load, snapshot, host('stopped'));

    expect(state.hostTun?.state).toBe('ready');
    // What the refresh did not read is still filled in.
    expect(state.prerequisites).not.toBeNull();

    state.applyPageLoad(state.beginSnapshot(), snapshot, host('stopped'));
    expect(state.hostTun?.state).toBe('stopped');
  });

  it('blocks starting only while an installed routing service is not active', () => {
    const state = new DashboardState();
    expect(state.routingBlocksStart).toBe(false);
    const blocked = (routing: string, details: Record<string, unknown> = {}) => {
      state.hostTun = { state: routing, details } as unknown as HostTunProvider;
      return state.routingBlocksStart;
    };
    expect(['stopped', 'failed', 'outdated'].map((routing) => blocked(routing))).toEqual([true, true, true]);
    expect(['ready', 'missing', 'unsupported'].map((routing) => blocked(routing))).toEqual([false, false, false]);
    expect(blocked('stopped', { operation_in_progress: true })).toBe(false);
  });

  it('does nothing while refresh is suspended', async () => {
    const state = new DashboardState();
    state.statusRefreshSuspended = true;
    const client = fakeClient();

    await new StatusSync(state, client, { sleep: noSleep }).refreshVpns();

    expect(client.vpnSnapshot).not.toHaveBeenCalled();
  });

  it('reports a failed refresh with a retry that also refreshes the checks', async () => {
    const state = new DashboardState();
    const client = fakeClient({ vpnSnapshot: vi.fn().mockRejectedValueOnce(new Error('offline')).mockResolvedValue(snapshot) });
    const status = new StatusSync(state, client, { sleep: noSleep });

    await status.refreshVpns();
    expect(state.failure).not.toBe('');
    expect(state.failureRetry).not.toBeNull();

    await state.failureRetry?.();
    expect(client.prerequisites).toHaveBeenCalledTimes(1);
  });
});

describe('dashboard operation progress polling', () => {
  it('shows the sign-in an operation pauses for, then clears it and refreshes on success', async () => {
    const state = new DashboardState();
    const challenge = { id: 'challenge-a', client: 'customer-a' } as AuthChallenge;
    const client = fakeClient({
      operation: vi.fn()
        .mockResolvedValueOnce(operation({ challenge }))
        .mockResolvedValueOnce(operation({ status: 'succeeded', updated_at: '2026-12-20T12:00:02Z' }))
    });
    const status = new StatusSync(state, client, { sleep: noSleep });
    const seen: Array<AuthChallenge | null> = [];
    const present = state.presentChallenge.bind(state);
    state.presentChallenge = (pending) => { seen.push(pending); present(pending); };

    const completed = await status.waitForOperation(operation());

    expect(completed?.status).toBe('succeeded');
    expect(seen[0]).toEqual(challenge);
    expect(state.challenge).toBeNull();
    expect(state.activeOperation).toBeNull();
    expect(client.vpnSnapshot).toHaveBeenCalledTimes(1);
  });

  it('keeps the sign-in on screen until it is closed, then offers the one that waits', async () => {
    const state = new DashboardState();
    const first = { id: 'challenge-a', client: 'customer-a' } as AuthChallenge;
    const second = { id: 'challenge-b', client: 'customer-b' } as AuthChallenge;
    const records: Record<string, OperationRecord> = {
      'operation-a': operation({ id: 'operation-a', challenge: first }),
      'operation-b': operation({ id: 'operation-b', challenge: second })
    };
    const client = fakeClient({ operation: vi.fn(async (id: string) => records[id]) });
    const sleeps: Array<() => void> = [];
    const status = new StatusSync(state, client, {
      sleep: () => new Promise<void>((resolve) => { sleeps.push(resolve); })
    });
    const pollBoth = async () => {
      for (const resume of sleeps.splice(0)) resume();
      await vi.waitFor(() => expect(sleeps).toHaveLength(2));
    };

    const running = [
      status.waitForVpnOperation('customer-a', records['operation-a'], 'First failed'),
      status.waitForVpnOperation('customer-b', records['operation-b'], 'Second failed')
    ];
    await vi.waitFor(() => expect(sleeps).toHaveLength(2));
    expect(state.challenge?.id).toBe('challenge-a');
    await pollBoth();
    expect(state.challenge?.id).toBe('challenge-a');

    // Answered, but its record still carries the request: it must not come back.
    state.closeChallenge(first, false);
    await pollBoth();
    expect(state.challenge?.id).toBe('challenge-b');
    state.closeChallenge(second, true);
    await pollBoth();
    expect(state.challenge).toBeNull();
    expect(state.interruptedVpnOperations).toEqual({ 'customer-b': true });

    for (const id of Object.keys(records)) {
      records[id] = operation({ id, status: 'succeeded', updated_at: '2026-12-20T12:00:02Z' });
    }
    for (const resume of sleeps.splice(0)) resume();
    await Promise.all(running);
  });

  it('leaves the sign-in of a connection alone while an unrelated operation runs', async () => {
    const state = new DashboardState();
    const challenge = { id: 'challenge-a', client: 'customer-a' } as AuthChallenge;
    state.presentChallenge(challenge);
    const client = fakeClient({
      operation: vi.fn().mockResolvedValue(operation({ status: 'succeeded', updated_at: '2026-12-20T12:00:02Z' }))
    });

    await new StatusSync(state, client, { sleep: noSleep }).waitForOperation(operation());

    expect(state.challenge?.id).toBe('challenge-a');
  });

  it('does not close another sign-in when a late answer arrives', () => {
    const state = new DashboardState();
    const late = { id: 'challenge-a', client: 'customer-a' } as AuthChallenge;
    state.presentChallenge({ id: 'challenge-b', client: 'customer-b' } as AuthChallenge);

    state.closeChallenge(late, false);

    expect(state.challenge?.id).toBe('challenge-b');
  });

  it('reports a failed operation under the given title and returns nothing', async () => {
    const state = new DashboardState();
    const client = fakeClient({
      operation: vi.fn().mockResolvedValue(operation({ status: 'failed', error_code: 'error.generic' }))
    });
    const onfailure = vi.fn();

    const completed = await new StatusSync(state, client, { sleep: noSleep })
      .waitForOperation(operation(), 'Title for the failure', onfailure);

    expect(completed).toBeNull();
    expect(state.failureTitle).toBe('Title for the failure');
    expect(state.failure).not.toBe('');
    expect(onfailure).toHaveBeenCalledWith(state.failure);
    expect(state.activeOperation).toBeNull();
  });

  it('does not report the failure of an operation the operator interrupted', async () => {
    const state = new DashboardState();
    state.interruptedVpnOperations = { 'customer-a': true };
    const client = fakeClient({
      operation: vi.fn().mockResolvedValue(operation({ status: 'failed', error_code: 'error.generic' }))
    });

    await new StatusSync(state, client, { sleep: noSleep })
      .waitForVpnOperation('customer-a', operation(), 'Start failed');

    expect(state.failure).toBe('');
    expect(state.vpnOperations).toEqual({});
    expect(state.interruptedVpnOperations).toEqual({});
  });

  it('tolerates a transient poll failure', async () => {
    const state = new DashboardState();
    const client = fakeClient({
      operation: vi.fn()
        .mockRejectedValueOnce(new Error('offline'))
        .mockResolvedValue(operation({ status: 'succeeded', updated_at: '2026-12-20T12:00:02Z' }))
    });

    const completed = await new StatusSync(state, client, { sleep: noSleep }).waitForOperation(operation());

    expect(completed?.status).toBe('succeeded');
    expect(state.activeOperation).toBeNull();
  });

  it('releases the busy state when polling keeps failing', async () => {
    const state = new DashboardState();
    const client = fakeClient({ operation: vi.fn().mockRejectedValue(new Error('offline')) });

    await expect(new StatusSync(state, client, { sleep: noSleep }).waitForOperation(operation()))
      .rejects.toThrow('offline');

    expect(state.activeOperation).toBeNull();
  });

  it('keeps overlapping operations of one connection apart', async () => {
    const state = new DashboardState();
    let finishFirst: () => void = () => undefined;
    const firstDone = new Promise<void>((resolve) => { finishFirst = resolve; });
    const client = fakeClient({
      operation: vi.fn(async (id: string) => {
        if (id === 'operation-a') {
          await firstDone;
          return operation({ id, status: 'failed', error_code: 'error.generic', updated_at: '2026-12-20T12:00:05Z' });
        }
        return operation({ id, status: 'running' });
      })
    });
    const sleeps: Array<() => void> = [];
    const status = new StatusSync(state, client, {
      sleep: () => new Promise<void>((resolve) => { sleeps.push(resolve); })
    });

    const first = status.waitForVpnOperation('customer-a', operation({ id: 'operation-a' }), 'First failed');
    const second = status.waitForVpnOperation('customer-a', operation({ id: 'operation-b' }), 'Second failed');
    await vi.waitFor(() => expect(sleeps.length).toBeGreaterThan(0));
    finishFirst();
    await first;

    expect(state.failureTitle).toBe('First failed');
    expect(state.vpnOperations['customer-a']?.id).toBe('operation-b');
    vi.mocked(client.operation).mockImplementation(async (id: string) => operation({ id, status: 'succeeded', updated_at: '2026-12-20T12:00:09Z' }));
    for (const resume of sleeps.splice(0)) resume();
    await second;
    expect(state.vpnOperations).toEqual({});
  });

  it('keeps only the newest record of an operation it tracks', () => {
    const state = new DashboardState();
    state.activeOperation = operation({ updated_at: '2026-12-20T12:00:05Z', step: 'newer' });
    const status = new StatusSync(state, fakeClient(), { sleep: noSleep });

    status.acceptOperationProgress(operation({ updated_at: '2026-12-20T12:00:01Z', step: 'older' }));

    expect(state.activeOperation?.step).toBe('newer');
  });
});

describe('dashboard status polling', () => {
  function environment(visible: { value: DocumentVisibilityState }, wizardOpen = false) {
    const timers: Array<() => void> = [];
    const listeners: Array<() => void> = [];
    const cleared: number[] = [];
    return {
      timers,
      listeners,
      cleared,
      wizardOpen: () => wizardOpen,
      visibilityState: () => visible.value,
      setInterval(callback: () => void) { timers.push(callback); return timers.length; },
      clearInterval(handle: number) { cleared.push(handle); },
      addVisibilityListener(listener: () => void) { listeners.push(listener); },
      removeVisibilityListener(listener: () => void) { listeners.splice(listeners.indexOf(listener), 1); }
    };
  }

  it('polls only while the page is visible, the wizard is closed, and nothing runs', async () => {
    const state = new DashboardState();
    const client = fakeClient();
    const visible = { value: 'hidden' as DocumentVisibilityState };
    const env = environment(visible);
    const stop = new StatusSync(state, client, { sleep: noSleep }).start(env);

    env.timers[0]();
    expect(client.vpnSnapshot).not.toHaveBeenCalled();
    visible.value = 'visible';
    env.listeners[0]();
    await vi.waitFor(() => expect(client.vpnSnapshot).toHaveBeenCalledTimes(1));
    state.activeOperation = operation();
    env.timers[0]();
    expect(client.vpnSnapshot).toHaveBeenCalledTimes(1);

    stop();
    expect(env.cleared).toEqual([1]);
    expect(env.listeners).toEqual([]);
  });

  it('pauses polling while the wizard is open', () => {
    const state = new DashboardState();
    const client = fakeClient();
    const env = environment({ value: 'visible' }, true);
    const stop = new StatusSync(state, client, { sleep: noSleep }).start(env);

    env.timers[0]();

    expect(client.vpnSnapshot).not.toHaveBeenCalled();
    stop();
  });

  it('takes queued in-application actions after each changed status revision', async () => {
    const state = new DashboardState();
    const client = fakeClient({
      waitForVpnStatus: vi.fn()
        .mockResolvedValueOnce({ revision: 2 })
        .mockResolvedValueOnce({ revision: 2 })
        .mockResolvedValueOnce({ revision: 3 })
        .mockImplementation(() => new Promise<VpnStatusEvent>(() => undefined))
    });
    const onRevision = vi.fn();
    const stop = new StatusSync(state, client, { sleep: noSleep }).start({ ...environment({ value: 'visible' }), onRevision });

    // The first answer is the baseline and the repeat is no change; only 3 is.
    await vi.waitFor(() => expect(client.waitForVpnStatus).toHaveBeenCalledTimes(4));
    expect(client.vpnSnapshot).toHaveBeenCalledTimes(1);
    expect(onRevision).toHaveBeenCalledTimes(1);
    stop();
  });

  it('refreshes when the host reports a different status revision', async () => {
    const state = new DashboardState();
    const events: Array<(event: VpnStatusEvent) => void> = [];
    const client = fakeClient({
      waitForVpnStatus: vi.fn(() => new Promise<VpnStatusEvent>((resolve) => { events.push(resolve); }))
    });
    const stop = new StatusSync(state, client, { sleep: noSleep }).start(environment({ value: 'visible' }));

    // The first answer only sets the baseline: the page load already read the snapshot.
    await vi.waitFor(() => expect(events).toHaveLength(1));
    events[0]({ revision: 7 });
    await vi.waitFor(() => expect(client.waitForVpnStatus).toHaveBeenLastCalledWith(7));
    expect(client.vpnSnapshot).not.toHaveBeenCalled();

    // A restarted backend counts from zero again; a lower revision is still a change.
    events[1]({ revision: 2 });
    await vi.waitFor(() => expect(client.vpnSnapshot).toHaveBeenCalledTimes(1));
    await vi.waitFor(() => expect(client.waitForVpnStatus).toHaveBeenLastCalledWith(2));
    stop();
    events[2]({ revision: 4 });
    await Promise.resolve();
    expect(client.vpnSnapshot).toHaveBeenCalledTimes(1);
  });

  it('does not long-poll while the page is hidden', async () => {
    const state = new DashboardState();
    const client = fakeClient();
    const visible = { value: 'hidden' as DocumentVisibilityState };
    let wake: () => void = () => undefined;
    const sleep = vi.fn(() => new Promise<void>((resolve) => { wake = resolve; }));
    const stop = new StatusSync(state, client, { sleep }).start(environment(visible));

    await vi.waitFor(() => expect(sleep).toHaveBeenCalled());
    expect(client.waitForVpnStatus).not.toHaveBeenCalled();
    visible.value = 'visible';
    wake();
    await vi.waitFor(() => expect(client.waitForVpnStatus).toHaveBeenCalledWith(0));
    stop();
  });
});

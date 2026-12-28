// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { OperationRecord, PrerequisiteReport } from '#lib/api/types.ts';
import { formatMessage, t } from '#lib/i18n.ts';
import { newestOperation, pendingOperation } from '#lib/operationProgress.ts';
import {
  VPN_STATUS_POLL_INTERVAL_MS,
  shouldPollVpnStatus,
  shouldRefreshTroubleshooting
} from '#lib/statusPolling.ts';
import { userFacingError } from '#lib/userError.ts';
import { reconnectedVpnNames } from '#lib/vpnTypes.ts';
import { serviceStateFrom, type DashboardState } from './dashboardState.svelte.ts';

export type StatusClient = Pick<
  TunnelBoardClient,
  'vpnSnapshot' | 'routeApplyStatus' | 'hostTunProvider' | 'prerequisites' | 'operation' | 'waitForVpnStatus'
>;

export const OPERATION_POLL_INTERVAL_MS = 650;
export const STATUS_EVENT_RETRY_MS = 1_000;
/** Consecutive failed reads of an operation record before tracking gives up. */
export const OPERATION_POLL_ATTEMPTS = 4;

export interface StatusSyncOptions {
  sleep?: (milliseconds: number) => Promise<void>;
}

export interface StatusPollingEnvironment {
  /** Whether the wizard is open; polling pauses while it is. */
  wizardOpen: () => boolean;
  visibilityState?: () => DocumentVisibilityState;
  setInterval?: (callback: () => void, milliseconds: number) => number;
  clearInterval?: (handle: number) => void;
  addVisibilityListener?: (listener: () => void) => void;
  removeVisibilityListener?: (listener: () => void) => void;
  /**
   * Called after each newer status revision. The desktop shell queues in-application
   * actions, such as a notification's route review, behind a revision bump.
   */
  onRevision?: () => void | Promise<void>;
}

/**
 * Keeps the dashboard state in step with the host.
 *
 * Three things feed it: a periodic poll while the page is visible and idle, a
 * long-poll on the host's status revision, and the operation records the dashboard
 * is waiting on. Overlapping refresh requests are coalesced into one more pass.
 */
export class StatusSync {
  // Plain, not reactive: only whether one more refresh pass is owed.
  private refreshRequested = false;
  private troubleshootingRequested = false;
  private refreshInFlight: Promise<void> | null = null;
  private readonly sleep: (milliseconds: number) => Promise<void>;

  constructor(
    private readonly state: DashboardState,
    private readonly client: StatusClient,
    options: StatusSyncOptions = {}
  ) {
    this.sleep = options.sleep ?? ((milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds)));
  }

  /**
   * Refreshes connections, routing and host status. A call made while a refresh is
   * running asks for one more pass and resolves when that pass is done; a request
   * to refresh the troubleshooting checks is carried into it, never dropped.
   */
  refreshVpns(refreshTroubleshooting = false): Promise<void> {
    const state = this.state;
    if (state.statusRefreshSuspended) return Promise.resolve();
    this.troubleshootingRequested ||= refreshTroubleshooting;
    if (this.refreshInFlight) {
      this.refreshRequested = true;
      return this.refreshInFlight;
    }
    this.refreshInFlight = this.runRefresh().finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  private async runRefresh() {
    const state = this.state;
    state.refreshingVpns = true;
    try {
      do {
        this.refreshRequested = false;
        const refreshTroubleshooting = this.troubleshootingRequested;
        this.troubleshootingRequested = false;
        const previousRuntimeState = state.containerRuntime?.state ?? null;
        const previousVpns = state.vpns;
        const sequence = state.beginSnapshot();
        const [vpnSnapshot, nextRouteStatus, nextHostTun] = await Promise.all([
          this.client.vpnSnapshot(),
          this.client.routeApplyStatus(),
          this.client.hostTunProvider()
        ]);
        // Reconcile progress before showing the status snapshot. A connection
        // event can arrive before the next scheduled operation poll.
        await this.refreshOperationProgress();
        if (!state.applySnapshot(sequence, vpnSnapshot)) {
          this.troubleshootingRequested ||= refreshTroubleshooting;
          continue;
        }
        state.routeApplyStatus = nextRouteStatus;
        const latestServiceState = nextHostTun.state === 'ready' ? 'running'
          : nextHostTun.state === 'missing' ? 'not_configured' : nextHostTun.state;
        const routingChanged = serviceStateFrom(state.prerequisites) !== latestServiceState;
        state.hostTun = nextHostTun;
        const reconnected = reconnectedVpnNames(previousVpns, vpnSnapshot.items);
        if (reconnected.length > 0) {
          state.noticeTitle = t('page_reconnected_title');
          state.notice = reconnected.length === 1
            ? t('page_reconnected_one', { name: reconnected[0] })
            : t('page_reconnected_other', { count: reconnected.length });
        }
        if (
          refreshTroubleshooting || routingChanged ||
          shouldRefreshTroubleshooting(previousRuntimeState, vpnSnapshot.runtime.state)
        ) {
          state.prerequisites = await this.client.prerequisites();
        }
      } while (this.refreshRequested);
    } catch (reason) {
      if (!state.statusRefreshSuspended) {
        state.reportFailure(t('page_status_refresh_failed'), userFacingError(reason, t('page_connection_refresh_failed')), () => this.refreshVpns(true));
      }
    } finally {
      state.refreshingVpns = false;
    }
  }

  async refreshRoutingState(): Promise<PrerequisiteReport> {
    const state = this.state;
    const sequence = state.beginSnapshot();
    const [nextPrerequisites, vpnSnapshot, nextHostTun, nextRouteStatus] = await Promise.all([
      this.client.prerequisites(),
      this.client.vpnSnapshot(),
      this.client.hostTunProvider(),
      this.client.routeApplyStatus()
    ]);
    state.prerequisites = nextPrerequisites;
    state.applySnapshot(sequence, vpnSnapshot);
    state.hostTun = nextHostTun;
    state.routeApplyStatus = nextRouteStatus;
    return nextPrerequisites;
  }

  acceptOperationProgress(incoming: OperationRecord) {
    const state = this.state;
    if (state.activeOperation?.id === incoming.id) {
      state.activeOperation = newestOperation(state.activeOperation, incoming);
    }
    for (const [name, current] of Object.entries(state.vpnOperations)) {
      if (current.id === incoming.id) {
        state.vpnOperations = { ...state.vpnOperations, [name]: newestOperation(current, incoming) };
      }
    }
  }

  async refreshOperationProgress() {
    const state = this.state;
    const operations = [state.activeOperation, ...Object.values(state.vpnOperations)]
      .filter((operation): operation is OperationRecord => pendingOperation([operation]) !== null);
    const updates = await Promise.allSettled(
      operations.map((operation) => this.client.operation(operation.id))
    );
    for (const update of updates) {
      if (update.status === 'fulfilled') this.acceptOperationProgress(update.value);
      // The owning operation poll reports read failures through its usual error UI.
    }
  }

  /**
   * Reads an operation record, riding out a few transient failures (a busy host, a
   * dropped request) instead of abandoning an operation that is still running.
   */
  private async pollOperation(id: string): Promise<OperationRecord> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.client.operation(id);
      } catch (reason) {
        if (attempt >= OPERATION_POLL_ATTEMPTS) throw reason;
        await this.sleep(OPERATION_POLL_INTERVAL_MS);
      }
    }
  }

  async waitForOperation(
    operation: OperationRecord,
    operationFailureTitle = t('operation_failed'),
    onfailure?: (message: string) => void | Promise<void>,
    refreshAfterSuccess = true
  ): Promise<OperationRecord | null> {
    const state = this.state;
    state.activeOperation = operation;
    // This call's own record: another operation may take the shared slot meanwhile.
    let current = operation;
    try {
      for (;;) {
        const polled = await this.pollOperation(operation.id);
        current = newestOperation(current, polled);
        this.acceptOperationProgress(polled);
        // An operation that pauses for a sign-in carries the challenge on its own
        // record, so polling it is all the UI needs to know to ask. A challenge the
        // operator hid is not asked again until they ask for it from the connection.
        const pending = current.challenge ?? null;
        if (!pending) {
          state.presentChallenge(null);
        } else if (pending.id !== state.hiddenChallenge) {
          state.presentChallenge(pending);
        }
        if (current.status === 'succeeded') {
          state.presentChallenge(null);
          if (refreshAfterSuccess) await this.refreshVpns();
          return current;
        }
        if (current.status === 'failed') {
          state.presentChallenge(null);
          const operationError = formatMessage(
            current.error_code,
            current.error_arguments
          );
          state.reportFailure(operationFailureTitle, operationError, null, current.error_code);
          this.releaseActiveOperation(operation.id);
          await onfailure?.(operationError);
          return null;
        }
        await this.sleep(OPERATION_POLL_INTERVAL_MS);
      }
    } finally {
      this.releaseActiveOperation(operation.id);
    }
  }

  private releaseActiveOperation(id: string) {
    if (this.state.activeOperation?.id === id) this.state.activeOperation = null;
  }

  async waitForVpnOperation(
    vpnName: string,
    operation: OperationRecord,
    operationFailureTitle: string,
    onfailure?: (message: string) => void | Promise<void>
  ) {
    const state = this.state;
    state.vpnOperations = { ...state.vpnOperations, [vpnName]: operation };
    // The slot shows the newest operation of this connection; this call decides
    // from its own record so an overlapping operation cannot steer it.
    let current = operation;
    try {
      for (;;) {
        const polled = await this.pollOperation(operation.id);
        current = newestOperation(current, polled);
        this.acceptOperationProgress(polled);
        const pending = current.challenge ?? null;
        if (!pending) {
          if (state.visibleChallenge?.client === vpnName) state.presentChallenge(null);
        } else if (pending.id !== state.hiddenChallenge) {
          state.presentChallenge(pending);
        }
        if (current.status === 'succeeded') {
          if (state.visibleChallenge?.client === vpnName) state.presentChallenge(null);
          await this.refreshVpns();
          return;
        }
        if (current.status === 'failed') {
          if (state.visibleChallenge?.client === vpnName) state.presentChallenge(null);
          if (!state.interruptedVpnOperations[vpnName]) {
            const operationError = formatMessage(current.error_code, current.error_arguments);
            state.reportFailure(operationFailureTitle, operationError, null, current.error_code);
            await onfailure?.(operationError);
          }
          return;
        }
        await this.sleep(OPERATION_POLL_INTERVAL_MS);
      }
    } finally {
      if (state.vpnOperations[vpnName]?.id === operation.id) {
        const { [vpnName]: _finished, ...remaining } = state.vpnOperations;
        state.vpnOperations = remaining;
        const { [vpnName]: _interrupted, ...uninterrupted } = state.interruptedVpnOperations;
        state.interruptedVpnOperations = uninterrupted;
      }
    }
  }

  /**
   * Poll while the page is visible and idle, and follow the host's status revision.
   * Returns the function that stops both.
   */
  start(environment: StatusPollingEnvironment): () => void {
    const state = this.state;
    const visibility = environment.visibilityState ?? (() => document.visibilityState);
    const every = environment.setInterval ?? ((callback, milliseconds) => window.setInterval(callback, milliseconds));
    const cancel = environment.clearInterval ?? ((handle) => window.clearInterval(handle));
    const listen = environment.addVisibilityListener ?? ((listener) => document.addEventListener('visibilitychange', listener));
    const unlisten = environment.removeVisibilityListener ?? ((listener) => document.removeEventListener('visibilitychange', listener));
    let disposed = false;
    const refreshWhenVisible = () => {
      if (shouldPollVpnStatus(
        visibility(),
        environment.wizardOpen(),
        state.activeOperation !== null || state.hasVpnOperations,
        state.statusRefreshSuspended
      )) {
        void this.refreshVpns();
      }
    };
    const polling = every(() => {
      refreshWhenVisible();
    }, VPN_STATUS_POLL_INTERVAL_MS);
    const watchVpnStatus = async () => {
      let revision: number | null = null;
      while (!disposed) {
        // A hidden page has nothing to show; the visibility listener refreshes it
        // when it returns, so the long-poll waits instead of holding a request.
        if (visibility() !== 'visible') {
          await this.sleep(STATUS_EVENT_RETRY_MS);
          continue;
        }
        try {
          const event = await this.client.waitForVpnStatus(revision ?? 0);
          if (disposed) return;
          // The first answer is only the baseline: the page load read the snapshot.
          // Any different revision is a change, including a lower one after the
          // backend restarted and began counting again.
          const changed = revision !== null && event.revision !== revision;
          revision = event.revision;
          if (changed) {
            if (!state.statusRefreshSuspended) await this.refreshVpns();
            await environment.onRevision?.();
          }
        } catch {
          await this.sleep(STATUS_EVENT_RETRY_MS);
        }
      }
    };
    void watchVpnStatus();
    listen(refreshWhenVisible);
    return () => {
      disposed = true;
      cancel(polling);
      unlisten(refreshWhenVisible);
    };
  }
}

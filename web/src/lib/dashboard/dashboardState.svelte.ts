// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type {
  AuthChallenge,
  ConnectionGroup,
  ContainerRuntimeStatus,
  DriverInfo,
  HostTunProvider,
  OperationRecord,
  PrerequisiteReport,
  RouteApplyStatus,
  SystemInfo,
  VpnRouteOverlap,
  VpnSnapshot,
  VpnSummary
} from '#lib/api/types.ts';
import { t } from '#lib/i18n.ts';
import { routingHistoryAvailable } from '#lib/backendNotices.ts';
import { connectionOperationBusy, visibleOperations } from '#lib/operationProgress.ts';
import { visibleDashboardFailure } from '#lib/statusPolling.ts';
import { hostRoutingGuidance, identityWarning, pendingOperatorSignIn } from '#lib/vpnTypes.ts';
import type { StatusFilter } from '#lib/connectionSearch.ts';
import { needsRouteReview } from '#lib/routeSyncStatus.ts';

export type WorkspaceTab = 'connections' | 'troubleshooting';

const INACTIVE_ROUTING_STATES = new Set<HostTunProvider['state']>(['stopped', 'failed', 'outdated']);
const ORGANIZATION_COLLAPSE_KEY = 'TUNNELBOARD_ORGANIZATION_COLLAPSE';

export function serviceStateFrom(report: PrerequisiteReport | null): string {
  return String(
    report?.checks.find((check) => check.id === 'sing_box_service')?.details.service_state
      ?? 'not_configured'
  );
}

/**
 * What the dashboard knows and shows, shared by the page and the parts it composes.
 *
 * It holds the last snapshot, the operations in progress, the sign-in being asked,
 * the failure and notice banners, and the presentation state of the connection list.
 * Reading and writing it never calls the backend; the status and action modules do.
 */
export class DashboardState {
  prerequisites = $state<PrerequisiteReport | null>(null);
  vpns = $state<VpnSummary[]>([]);
  containerRuntime = $state<ContainerRuntimeStatus | null>(null);
  routeApplyStatus = $state<RouteApplyStatus | null>(null);
  /** Connections whose "Check now" is in flight. */
  routeSyncChecking = $state<Record<string, true>>({});
  hostTun = $state<HostTunProvider | null>(null);
  drivers = $state<DriverInfo[]>([]);
  organizationRevision = $state('');
  /** False while the routing history cannot be read; see `VpnSnapshot`. */
  routingHistoryAvailable = $state(true);
  systemInfo = $state<SystemInfo | null>(null);
  loading = $state(true);
  checking = $state(false);
  statusRefreshSuspended = $state(false);
  refreshingVpns = $state(false);
  uptimeNow = $state(Date.now());

  activeTab = $state<WorkspaceTab>('connections');
  focusedVpnId = $state('');
  searchQuery = $state('');
  /** Set to ask the connections workspace to focus its search field once it is shown. */
  searchFocusRequested = $state(false);
  statusFilter = $state<StatusFilter>('all');
  collapsedOrganizationGroups = $state<Record<string, boolean>>({});
  organizationBusy = $state(false);

  activeOperation = $state<OperationRecord | null>(null);
  vpnOperations = $state<Record<string, OperationRecord>>({});
  pendingVpnActions = $state<Record<string, boolean>>({});
  interruptedVpnOperations = $state<Record<string, boolean>>({});
  cancellingVpns = $state<Record<string, boolean>>({});

  challenge = $state<AuthChallenge | null>(null);
  certificateChallenge = $state<AuthChallenge | null>(null);
  // An answer or a cancellation takes a poll to reach the operation record. Remember
  // that specific challenge meanwhile so its dialog does not reopen before then. A new
  // request has a new id and is still shown. Kept per connection, because several can
  // be signing in at once.
  hiddenChallenges = $state<Record<string, string>>({});

  failure = $state('');
  failureRetry = $state<(() => Promise<void>) | null>(null);
  failureTitle = $state(t('error_generic'));
  /** The code of the shown failure, for the ones the interface can solve. */
  failureCode = $state<string | null>(null);
  /** Podman is being switched to rootful mode, and what went wrong last time. */
  rootfulSwitching = $state(false);
  rootfulFailure = $state('');
  notice = $state('');
  noticeTitle = $state(t('page_routes_activated'));

  displayedFailure = $derived(visibleDashboardFailure(this.failure, this.statusRefreshSuspended));
  singBoxServiceReady = $derived(
    this.prerequisites?.checks.find((check) => check.id === 'sing_box_service')?.status === 'ready'
  );
  routingServiceState = $derived(serviceStateFrom(this.prerequisites));
  routingServiceUpdateRequired = $derived(
    this.prerequisites?.checks.find((check) => check.id === 'sing_box_service')?.details.service_state === 'outdated'
  );
  containerRuntimeReady = $derived(this.containerRuntime?.ready === true);
  /** Installed host routing is not active, so the host refuses to start a connection. */
  routingBlocksStart = $derived(
    this.hostTun !== null &&
      INACTIVE_ROUTING_STATES.has(this.hostTun.state) &&
      this.hostTun.details?.operation_in_progress !== true
  );
  routingResourcesReady = $derived(
    this.prerequisites?.checks.find((check) => check.id === 'routing_service_resources')?.status === 'ready'
  );
  pendingRouteGuidance = $derived(
    hostRoutingGuidance(this.routingResourcesReady, this.routingServiceUpdateRequired)
  );
  focusedVpn = $derived(this.vpns.find((vpn) => vpn.id === this.focusedVpnId) ?? null);
  attentionVpns = $derived(this.vpns.filter((vpn) =>
    pendingOperatorSignIn(vpn) !== null ||
    vpn.status === 'failed' || vpn.status === 'untrusted' || vpn.status === 'degraded' ||
    Boolean(vpn.operator_error_code) || Boolean(identityWarning(vpn))
  ));
  runningVpns = $derived(this.vpns.filter((vpn) =>
    !this.attentionVpns.includes(vpn) && vpn.status !== 'stopped' && vpn.status !== 'unknown'
  ));
  attentionIds = $derived(new Set(this.attentionVpns.map((vpn) => vpn.id)));
  runningIds = $derived(new Set(this.runningVpns.map((vpn) => vpn.id)));
  /** Connections whose VPN offers networks the operator has not reviewed. */
  routeReviewIds = $derived(new Set(this.vpns.filter(needsRouteReview).map((vpn) => vpn.id)));
  organizationGroups = $derived.by(() => {
    const counts = new Map<string, number>();
    for (const vpn of this.vpns) if (vpn.group) counts.set(vpn.group, (counts.get(vpn.group) ?? 0) + 1);
    return [...counts].map(([name, count]) => ({ name, count } as ConnectionGroup))
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  });
  latestVpnUpdate = $derived.by(() => {
    const timestamps = this.vpns.map((vpn) => new Date(vpn.updated_at).getTime()).filter(Number.isFinite);
    return timestamps.length ? new Date(Math.max(...timestamps)) : null;
  });
  hasPendingRoutes = $derived(
    this.routeApplyStatus?.route_changes_pending ??
      this.vpns.some((vpn) => vpn.routes_pending_apply)
  );
  localNetworks = $derived.by(() => {
    const reported = this.prerequisites?.checks.find(
      (check) => check.id === 'vpn_route_networks'
    )?.details.local_networks;
    return Array.isArray(reported) && reported.every((value) => typeof value === 'string')
      ? reported
      : [];
  });
  routeOverlaps = $derived.by(() => {
    const reported = this.prerequisites?.checks.find(
      (check) => check.id === 'vpn_route_networks'
    )?.details.overlaps;
    if (!Array.isArray(reported)) return [];
    return reported.filter((item): item is VpnRouteOverlap =>
      typeof item === 'object' && item !== null &&
      typeof item.client === 'string' &&
      typeof item.route === 'string' &&
      typeof item.local_network === 'string'
    );
  });
  hasVpnOperations = $derived(Object.keys(this.vpnOperations).length > 0);
  hasPendingVpnActions = $derived(Object.keys(this.pendingVpnActions).length > 0);
  connectionActionsBusy = $derived(
    this.activeOperation !== null || this.hasVpnOperations || this.hasPendingVpnActions
  );
  displayedOperations = $derived(visibleOperations(this.activeOperation, this.vpnOperations));
  visibleChallenge = $derived(this.certificateChallenge ?? this.challenge);
  attentionCount = $derived.by(() => {
    if (!this.prerequisites) return 0;
    const visibleCheckIds = new Set([
      'container_runtime',
      'routing_service_resources',
      'sing_box_service',
      'tun_network',
      'vpn_route_networks'
    ]);
    let count = this.prerequisites.checks.filter((check) =>
      visibleCheckIds.has(check.id) &&
      check.status !== 'ready'
    ).length;
    const hostTun = this.hostTun;
    if (hostTun && (
      !hostTun.intercepts_host_applications ||
      !hostTun.capabilities.manages_system_resolver ||
      Boolean(hostTun.details.resolver_warning_code)
    )) {
      count += 1;
    }
    return count;
  });
  unavailableServiceCount = $derived(
    this.vpns.reduce(
      (count, vpn) => count + vpn.services.filter((service) => service.probe?.status === 'unavailable' && !service.probe.stale).length,
      0
    )
  );

  // Plain counters: snapshot requests can finish out of order, and a slow, older
  // response must not replace the connections a newer one already showed.
  private snapshotsRequested = 0;
  private snapshotApplied = 0;

  /** Numbers a connection snapshot request; call it before sending the request. */
  beginSnapshot(): number {
    return ++this.snapshotsRequested;
  }

  /** Shows a snapshot unless one requested after it is already on screen. */
  applySnapshot(sequence: number, snapshot: VpnSnapshot): boolean {
    if (sequence < this.snapshotApplied) return false;
    this.snapshotApplied = sequence;
    this.vpns = snapshot.items;
    this.organizationRevision = snapshot.organization_revision;
    this.routingHistoryAvailable = routingHistoryAvailable(snapshot);
    this.containerRuntime = snapshot.runtime;
    return true;
  }

  /**
   * Shows what the page load read. Routing starts while the page loads, so a status
   * refresh requested later can finish first; the older routing state must not
   * replace the one it already showed.
   */
  applyPageLoad(
    sequence: number,
    snapshot: VpnSnapshot,
    host: {
      prerequisites: PrerequisiteReport;
      hostTun: HostTunProvider;
      routeApplyStatus: RouteApplyStatus;
    }
  ) {
    if (this.applySnapshot(sequence, snapshot)) {
      this.prerequisites = host.prerequisites;
      this.hostTun = host.hostTun;
      this.routeApplyStatus = host.routeApplyStatus;
      return;
    }
    this.prerequisites ??= host.prerequisites;
    this.hostTun ??= host.hostTun;
    this.routeApplyStatus ??= host.routeApplyStatus;
  }

  /**
   * Shows a failure. The title is required so a failure never inherits the title of
   * an earlier, unrelated one.
   */
  reportFailure(title: string, message: string, retry: (() => Promise<void>) | null = null, code: string | null = null) {
    this.failureCode = code;
    this.failureTitle = title;
    this.failure = message;
    // A failed operation must not inherit the recovery action of an earlier read.
    this.failureRetry = retry;
  }

  clearFailure() {
    this.failure = '';
    this.failureCode = null;
    this.failureRetry = null;
  }

  retryFailedRead() {
    const retry = this.failureRetry;
    this.clearFailure();
    void retry?.();
  }

  vpnActionBusy(vpnName: string): boolean {
    return connectionOperationBusy(vpnName, this.activeOperation, this.vpnOperations, this.pendingVpnActions);
  }

  /** The name a connection is shown under, or its id while it is not listed yet. */
  connectionName(client: string): string {
    return this.vpns.find((vpn) => vpn.id === client)?.name ?? client;
  }

  /**
   * Shows a connection's sign-in request, unless the operator closed it or another
   * connection is already asking. Replacing that one would discard what is being typed
   * and move the answer to a different connection. The request that waits is offered
   * again by the next poll of its own operation.
   */
  presentChallenge(pending: AuthChallenge) {
    if (pending.id === this.hiddenChallenges[pending.client]) return;
    const visible = this.visibleChallenge;
    if (visible && visible.client !== pending.client) return;
    if (pending.gateway_certificate_sha256) {
      this.challenge = null;
      this.certificateChallenge = pending;
    } else {
      this.certificateChallenge = null;
      this.challenge = pending;
    }
  }

  /** Shows a request the operator asked for, even one closed before. */
  revealChallenge(pending: AuthChallenge) {
    const { [pending.client]: _hidden, ...remaining } = this.hiddenChallenges;
    this.hiddenChallenges = remaining;
    this.challenge = null;
    this.certificateChallenge = null;
    this.presentChallenge(pending);
  }

  /** Withdraws the request of one connection, leaving any other on screen. */
  dismissChallenge(client: string) {
    if (this.visibleChallenge?.client !== client) return;
    this.challenge = null;
    this.certificateChallenge = null;
  }

  /** Closes the dialog of a request the operator answered or cancelled. */
  closeChallenge(answered: AuthChallenge, cancelled: boolean) {
    if (cancelled && this.vpnOperations[answered.client]) {
      this.interruptedVpnOperations = { ...this.interruptedVpnOperations, [answered.client]: true };
    }
    this.hiddenChallenges = { ...this.hiddenChallenges, [answered.client]: answered.id };
    if (this.visibleChallenge?.id === answered.id) this.dismissChallenge(answered.client);
  }

  toggleOrganizationGroup(group: string) {
    this.collapsedOrganizationGroups = {
      ...this.collapsedOrganizationGroups,
      [group]: !this.collapsedOrganizationGroups[group]
    };
    localStorage.setItem(ORGANIZATION_COLLAPSE_KEY, JSON.stringify(this.collapsedOrganizationGroups));
  }

  restoreOrganizationGroups() {
    try {
      const stored = JSON.parse(localStorage.getItem(ORGANIZATION_COLLAPSE_KEY) ?? '{}');
      if (stored && typeof stored === 'object' && !Array.isArray(stored)) {
        this.collapsedOrganizationGroups = Object.fromEntries(
          Object.entries(stored).filter((entry): entry is [string, boolean] => typeof entry[1] === 'boolean')
        );
      }
    } catch {
      this.collapsedOrganizationGroups = {};
    }
  }
}

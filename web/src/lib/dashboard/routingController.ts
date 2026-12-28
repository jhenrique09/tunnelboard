// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { TunnelBoardClient } from '#lib/api/client.ts';
import type {
  DestinationDiagnosis,
  DestinationDiagnosticAction,
  OperationRecord,
  RouteChangeReview
} from '#lib/api/types.ts';
import { formatPlural, t, type MessageId } from '#lib/i18n.ts';
import { userFacingError } from '#lib/userError.ts';
import { uninstallLeftCertificateTrusted } from '#lib/backendNotices.ts';
import { serviceStateFrom, type DashboardState } from './dashboardState.svelte.ts';
import type { DialogState } from './dialogState.svelte.ts';
import type { StatusSync } from './statusSync.svelte.ts';

/**
 * Host routing: the system check, route review and activation, the routing
 * service lifecycle, and route edits. Every privileged step is an operation the
 * host runs after the operator confirms it here.
 */
export class RoutingController {
  private reviewRequest = 0;

  constructor(
    private readonly dashboard: DashboardState,
    private readonly statusSync: StatusSync,
    private readonly dialogs: DialogState,
    private readonly client: TunnelBoardClient
  ) {}

  diagnosticAction(
    action: DestinationDiagnosticAction,
    _result: DestinationDiagnosis
  ) {
    const target = this.dashboard.vpns.find((item) => item.id === (action.client ?? this.dialogs.debugSessionVpn?.id));
    this.dialogs.closeDiagnostics();
    if (action.kind === 'open_route_editor' && target && action.route_kind && action.route_value) {
      this.dialogs.openRoutes(target, { kind: action.route_kind, value: action.route_value });
    } else if (action.kind === 'apply_routes') {
      this.applyRoutes();
    } else if (action.kind === 'open_connection' && target) {
      this.dashboard.focusedVpnId = target.id;
    } else if (action.kind === 'open_routing_setup') {
      this.setupSingBoxService();
    }
  }

  async check() {
    this.dashboard.checking = true;
    this.dashboard.clearFailure();
    try {
      this.dashboard.prerequisites = await this.client.checkPrerequisites();
      const sequence = this.dashboard.beginSnapshot();
      this.dashboard.applySnapshot(sequence, await this.client.vpnSnapshot());
    } catch (reason) {
      this.dashboard.reportFailure(t('page_system_check_failed'), userFacingError(reason, t('page_health_refresh_failed')), () => this.check());
    } finally {
      this.dashboard.checking = false;
    }
  }

  async applyRoutes(force = false) {
    if (this.dialogs.routeReviewLoading) return;
    this.dashboard.clearFailure();
    // Reading the review asks the container engine, which can take seconds: the
    // dialog opens first, and closing it meanwhile discards the answer.
    this.dialogs.routeReviewForce = force;
    this.dialogs.routeReviewLoading = true;
    const request = ++this.reviewRequest;
    const abandoned = () => request !== this.reviewRequest || !this.dialogs.routeReviewLoading;
    try {
      const review = await this.client.routeChangeReview();
      if (abandoned()) return;
      this.dialogs.routeReview = review;
      this.dialogs.routeReviewLoading = false;
    } catch (reason) {
      if (abandoned()) return;
      this.dialogs.routeReviewLoading = false;
      this.dashboard.reportFailure(t('page_route_activation_failed'), userFacingError(reason, t('route_review_load_failed')));
    }
  }

  async performRouteApply(force: boolean, review: RouteChangeReview) {
    this.dialogs.routeReview = null;
    this.dashboard.clearFailure();
    this.dashboard.notice = '';
    this.dashboard.noticeTitle = t('page_routes_activated');
    try {
      const completed = await this.statusSync.waitForOperation(
        await this.client.applyRoutes(review, force),
        t('page_route_activation_failed')
      );
      if (completed) {
        const restarted = Number(completed.result?.restarted_connections ?? 0);
        const partial = completed.result?.reconnection_partial === true;
        const activation = force
          ? t('page_routes_reapplied')
          : t('page_routes_applied');
        this.dashboard.notice = partial
          ? t('page_routes_applied_reconnection_partial', {
              count: Number(completed.result?.restart_failure_count ?? 0)
            })
          : restarted > 0
          ? formatPlural(
              restarted,
              {
                one: 'page_one_connection_restarted_notice',
                other: 'page_connections_restarted_notice'
              },
              { summary: activation }
            )
          : activation;
      } else {
        this.dialogs.routeReview = await this.client.routeChangeReview();
        this.dialogs.routeReviewForce = force;
      }
    } catch (reason) {
      this.dashboard.activeOperation = null;
      this.dashboard.reportFailure(t('page_route_activation_failed'), userFacingError(reason, t('page_routes_apply_failed')));
      try {
        this.dialogs.routeReview = await this.client.routeChangeReview();
        this.dialogs.routeReviewForce = force;
      } catch {
        // The regular status refresh remains available when review also fails.
      }
    } finally {
      try {
        this.dashboard.prerequisites = await this.client.prerequisites();
      } catch {
        // Preserve the activation result; the next explicit check can retry diagnostics.
      }
    }
  }

  async routingRevisionRestored() {
    this.dialogs.routingHistoryOpen = false;
    this.dashboard.routeApplyStatus = await this.client.routeApplyStatus();
    await this.applyRoutes(false);
  }

  setupSingBoxService() {
    const action = this.dashboard.routingServiceState === 'outdated'
      ? 'update'
      : this.dashboard.routingServiceState === 'failed'
        ? 'repair'
        : this.dashboard.routingServiceState === 'stopped'
          ? 'start'
          : 'install';
    const authorization = String(this.dashboard.hostTun?.details.authorization ?? 'unsupported');
    const authorizationMessages: Record<string, MessageId> = {
      macos_administrator: 'page_service_authorization_macos',
      polkit: 'page_service_authorization_linux',
      uac: 'page_service_authorization_windows',
      unsupported: 'page_service_authorization_generic'
    };
    // Only where the system asks for a second confirmation.
    const certificateMessages: Record<string, MessageId> = {
      macos_administrator: 'page_service_certificate_macos',
      uac: 'page_service_certificate_windows'
    };
    const certificateMessage = certificateMessages[authorization];
    const titles: Record<string, MessageId> = {
      install: 'page_service_install_title',
      update: 'page_service_update_title',
      repair: 'page_service_repair_title',
      start: 'page_routing_start_title'
    };
    const actions: Record<string, MessageId> = {
      install: 'page_service_install_action',
      update: 'page_service_update_action',
      repair: 'page_service_repair_action',
      start: 'page_routing_start_action'
    };
    this.dialogs.confirm({
      eyebrow: t('page_host_routing'),
      title: t(titles[action]),
      message: action === 'start'
        ? t('page_routing_start_description')
        : [
            t('page_service_install_description'),
            t(authorizationMessages[authorization] ?? authorizationMessages.unsupported),
            ...(certificateMessage ? [t(certificateMessage)] : [])
          ].join(' '),
      confirmLabel: t(actions[action]),
      action: () => void this.performRoutingServiceSetup()
    });
  }

  private async performRoutingServiceSetup() {
    const updatedService = this.dashboard.routingServiceUpdateRequired;
    let completed: OperationRecord | null = null;
    this.dashboard.checking = true;
    this.dashboard.clearFailure();
    this.dashboard.notice = '';
    try {
      completed = await this.statusSync.waitForOperation(
        await this.client.setupRoutingService(),
        t('page_routing_setup_failed'),
        undefined,
        false
      );
    } catch (reason) {
      this.dashboard.activeOperation = null;
      this.dashboard.reportFailure(t('page_routing_setup_failed'), userFacingError(reason, t('page_routing_setup_failed')));
    } finally {
      try {
        const refreshedPrerequisites = await this.statusSync.refreshRoutingState();
        const refreshedServiceState = serviceStateFrom(refreshedPrerequisites);
        if (this.dashboard.failure && updatedService && refreshedServiceState !== 'outdated') {
          this.dashboard.reportFailure(t('page_route_activation_failed'), t('page_route_activation_failed'));
        } else if (completed && refreshedServiceState !== 'running') {
          this.dashboard.reportFailure(t('page_routing_setup_failed'), t('page_routing_not_active_after_setup'));
        } else if (completed && refreshedServiceState === 'running') {
          const restarted = Number(completed.result?.restarted_connections ?? 0);
          this.dashboard.noticeTitle = updatedService ? t('page_service_updated') : t('page_routing_ready');
          this.dashboard.notice = updatedService
            ? t('page_service_updated_description')
            : t('page_routing_ready_description');
          if (restarted > 0) {
            this.dashboard.notice = formatPlural(
              restarted,
              {
                one: 'page_one_connection_restarted_notice',
                other: 'page_connections_restarted_notice'
              },
              { summary: this.dashboard.notice }
            );
          }
        }
      } catch (reason) {
        if (!this.dashboard.failure) {
          this.dashboard.reportFailure(t('page_status_refresh_failed'), userFacingError(
            reason,
            t('page_routing_refresh_failed')
          ), () => this.statusSync.refreshVpns(true));
        }
      }
      this.dashboard.checking = false;
    }
  }

  stopSingBoxService() {
    this.dialogs.confirm({
      eyebrow: t('page_host_routing'),
      title: t('page_routing_stop_title'),
      message: t('page_routing_stop_description'),
      confirmLabel: t('page_routing_stop_action'),
      danger: true,
      action: () => void this.performRoutingServiceStop()
    });
  }

  private async performRoutingServiceStop() {
    this.dashboard.checking = true;
    this.dashboard.clearFailure();
    try {
      await this.statusSync.waitForOperation(
        await this.client.stopRoutingService(),
        t('page_routing_stop_failed')
      );
    } catch (reason) {
      this.dashboard.activeOperation = null;
      this.dashboard.reportFailure(t('page_routing_stop_failed'), userFacingError(reason, t('page_routing_stop_failed')));
    } finally {
      try {
        this.dashboard.prerequisites = await this.client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      this.dashboard.checking = false;
    }
  }

  uninstallSingBoxService() {
    this.dialogs.confirm({
      eyebrow: t('removal_eyebrow'),
      title: t('page_service_remove_title'),
      message: t('page_service_remove_description'),
      confirmLabel: t('page_service_remove_action'),
      danger: true,
      action: () => void this.performRoutingServiceUninstall()
    });
  }

  private async performRoutingServiceUninstall() {
    this.dashboard.checking = true;
    this.dashboard.clearFailure();
    try {
      const completed = await this.statusSync.waitForOperation(
        await this.client.uninstallRoutingService(),
        t('page_service_remove_failed')
      );
      if (uninstallLeftCertificateTrusted(completed?.result?.unavailable_page_certificate)) {
        // The uninstall succeeded; only the page authority's trust is left behind.
        this.dashboard.noticeTitle = t('page_service_removed');
        this.dashboard.notice = t('page_service_certificate_left_trusted');
      }
    } catch (reason) {
      this.dashboard.activeOperation = null;
      this.dashboard.reportFailure(t('page_service_remove_failed'), userFacingError(reason, t('page_service_remove_failed')));
    } finally {
      try {
        this.dashboard.prerequisites = await this.client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      this.dashboard.checking = false;
    }
  }

  /**
   * Shows a saved route. The save already succeeded, so a failed refresh is reported
   * as a refresh failure by the status sync instead of failing the save.
   */
  async routeSaved() {
    const selectedId = this.dialogs.selectedVpn?.id;
    await this.statusSync.refreshVpns(true);
    if (this.dialogs.selectedVpn?.id === selectedId) {
      this.dialogs.selectedVpn = this.dashboard.vpns.find((vpn) => vpn.id === selectedId) ?? null;
    }
  }

  applyRoutesFromOverlaps() {
    this.dialogs.routeOverlapDialogOpen = false;
    this.applyRoutes(!this.dashboard.hasPendingRoutes);
  }
}

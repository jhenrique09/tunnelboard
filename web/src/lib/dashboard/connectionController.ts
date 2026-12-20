// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { FavoriteService, FavoriteServiceInput, RouteSyncMode, VpnSummary } from '#lib/api/types.ts';
import type { ConnectionActions, FavoriteServiceCommand, LifecycleAction } from '#lib/connectionActions.ts';
import { formatMessage, t, type MessageId } from '#lib/i18n.ts';
import { userFacingError } from '#lib/userError.ts';
import { pendingOperatorSignIn } from '#lib/vpnTypes.ts';
import type { DashboardState } from './dashboardState.svelte.ts';
import type { DialogState } from './dialogState.svelte.ts';
import { OPERATION_POLL_INTERVAL_MS, type StatusSync } from './statusSync.svelte.ts';

const actionFailureTitles: Record<LifecycleAction, MessageId> = {
  start: 'page_start_failed',
  stop: 'page_stop_failed',
  restart: 'page_restart_failed',
  'remove-container': 'page_container_removal_failed'
} as const;
function actionFailureTitle(
  vpn: VpnSummary,
  action: LifecycleAction
): string {
  return t(actionFailureTitles[action], { name: vpn.name });
}

/**
 * What a connection row and the details panel can do, carried out against the
 * dashboard: lifecycle operations, sign-in, favorite services, and the dialogs a
 * connection opens.
 */
export class ConnectionController implements ConnectionActions {
  constructor(
    private readonly dashboard: DashboardState,
    private readonly statusSync: StatusSync,
    private readonly dialogs: DialogState,
    private readonly client: TunnelBoardClient
  ) {}

  select(vpn: VpnSummary) {
    this.dashboard.focusedVpnId = vpn.id;
  }

  closeDetails() {
    this.dashboard.focusedVpnId = '';
  }

  signIn(vpn: VpnSummary) {
    this.dashboard.hiddenChallenge = null;
    this.dashboard.presentChallenge(vpn.challenge);
  }

  routes(vpn: VpnSummary) {
    this.dialogs.openRoutes(vpn);
  }

  reviewRouteUpdates(vpn: VpnSummary) {
    this.dialogs.requestRouteSyncReview(vpn.id);
  }

  async checkRouteUpdates(vpn: VpnSummary) {
    // One check per connection at a time; the button shows it is in flight.
    if (this.dashboard.routeSyncChecking[vpn.id]) return;
    this.dashboard.routeSyncChecking = { ...this.dashboard.routeSyncChecking, [vpn.id]: true };
    this.dashboard.clearFailure();
    try {
      await this.client.routeSyncCheck(vpn.id);
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.reportFailure(t('route_sync_check_failed'), userFacingError(reason, t('route_sync_check_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = this.dashboard.routeSyncChecking;
      this.dashboard.routeSyncChecking = remaining;
    }
  }

  async setRouteUpdateMode(vpn: VpnSummary, mode: RouteSyncMode): Promise<boolean> {
    this.dashboard.clearFailure();
    try {
      await this.client.routeSyncSettings(vpn.id, mode);
    } catch (reason) {
      this.dashboard.reportFailure(t('route_sync_mode_failed'), userFacingError(reason, t('route_sync_mode_failed')));
      return false;
    }
    try {
      await this.statusSync.refreshVpns();
    } catch {
      // Saved; the next status revision shows it.
    }
    return true;
  }

  logs(vpn: VpnSummary) {
    this.dialogs.openLogs(vpn);
  }

  debug(vpn: VpnSummary) {
    this.dialogs.openDiagnostics(vpn);
  }

  configure(vpn: VpnSummary) {
    this.dialogs.vpnToConfigure = vpn;
  }

  organize(vpn: VpnSummary) {
    this.dialogs.vpnToOrganize = vpn;
  }

  finishSetup(vpn: VpnSummary) {
    this.dialogs.resourceSetupVpn = vpn;
  }

  remove(vpn: VpnSummary) {
    this.dialogs.vpnToRemove = vpn;
  }

  async saveService(
    vpn: VpnSummary,
    service: FavoriteService | null,
    value: FavoriteServiceInput
  ): Promise<string | null> {
    try {
      if (service) await this.client.editFavoriteService(vpn.id, service.id, value);
      else await this.client.addFavoriteService(vpn.id, value);
    } catch (reason) {
      // The dialog stays open with the operator's input and shows this message.
      return userFacingError(reason, t('services_save_failed'));
    }
    await this.statusSync.refreshVpns();
    return null;
  }

  async removeService(vpn: VpnSummary, service: FavoriteService) {
    try {
      await this.client.removeFavoriteService(vpn.id, service.id);
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.reportFailure(t('services_remove_failed'), userFacingError(reason, t('services_remove_failed')));
    }
  }

  async testService(vpn: VpnSummary, service: FavoriteService) {
    // Mark the connection busy before the request so a second click (on this or
    // another service) cannot start an overlapping operation in the gap.
    if (this.dashboard.vpnActionBusy(vpn.id)) return;
    this.dashboard.pendingVpnActions = { ...this.dashboard.pendingVpnActions, [vpn.id]: true };
    try {
      const operation = await this.client.testFavoriteService(vpn.id, service.id);
      await this.statusSync.waitForVpnOperation(vpn.id, operation, t('services_test_failed'));
    } catch (reason) {
      this.dashboard.reportFailure(t('services_test_failed'), userFacingError(reason, t('services_test_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = this.dashboard.pendingVpnActions;
      this.dashboard.pendingVpnActions = remaining;
    }
  }

  async runServiceAction(vpn: VpnSummary, service: FavoriteService, action: FavoriteServiceCommand) {
    try {
      const result = await this.client.favoriteServiceAction(vpn.id, service.id, action);
      if (result.action === 'copy') {
        await this.client.writeClipboardText(result.value);
        this.dashboard.noticeTitle = t('services_copy');
        this.dashboard.notice = t('services_copied');
      } else {
        await this.client.openExternal(result.value);
      }
    } catch (reason) {
      this.dashboard.reportFailure(t('services_action_failed'), userFacingError(reason, t('services_action_failed')));
    }
  }

  diagnoseService(vpn: VpnSummary, service: FavoriteService) {
    this.dialogs.openDiagnostics(vpn, { destination: service.host, port: service.port });
  }

  async convertLegacyServices(vpn: VpnSummary) {
    try {
      const preview = await this.client.previewLegacyServiceConversion(vpn.id) as {
        services?: unknown[]; legacy_dns_checks?: unknown[]; routing_changes?: boolean;
      };
      const serviceCount = preview.services?.length ?? 0;
      const dnsCount = preview.legacy_dns_checks?.length ?? 0;
      this.dialogs.confirm({
        title: t('services_convert_legacy'),
        message: t('services_convert_confirm', {
          services: serviceCount, dns: dnsCount,
          routing: preview.routing_changes ? t('common_yes') : t('common_no')
        }),
        confirmLabel: t('services_convert_legacy'),
        action: () => void (async () => {
          try {
            await this.client.convertLegacyServices(vpn.id);
            await this.statusSync.refreshVpns(true);
          } catch (reason) {
            this.dashboard.reportFailure(t('services_convert_failed'), userFacingError(reason, t('services_convert_failed')));
          }
        })()
      });
    } catch (reason) {
      this.dashboard.reportFailure(t('services_convert_failed'), userFacingError(reason, t('services_convert_failed')));
    }
  }

  async toggleFavorite(vpn: VpnSummary) {
    this.dashboard.organizationBusy = true;
    try {
      const result = await this.client.setFavorite(vpn.id, !vpn.favorite, this.dashboard.organizationRevision);
      this.dashboard.organizationRevision = result.revision;
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.reportFailure(t('organization_update_failed'), userFacingError(reason, t('organization_update_failed')));
    } finally {
      this.dashboard.organizationBusy = false;
    }
  }

  async lifecycle(
    vpn: VpnSummary,
    action: LifecycleAction
  ) {
    if (this.dashboard.vpnActionBusy(vpn.id)) return;
    if (action === 'remove-container') {
      this.dialogs.confirm({
        eyebrow: t('page_disposable_container'),
        title: t('page_container_delete_title', { name: vpn.name }),
        message: t('page_container_delete_description'),
        confirmLabel: t('card_delete_container'),
        danger: true,
        action: () => void this.performVpnAction(vpn, action)
      });
      return;
    }
    await this.performVpnAction(vpn, action);
  }

  private async performVpnAction(
    vpn: VpnSummary,
    action: LifecycleAction
  ) {
    if (this.dashboard.vpnActionBusy(vpn.id)) return;
    this.dashboard.pendingVpnActions = { ...this.dashboard.pendingVpnActions, [vpn.id]: true };
    this.dashboard.clearFailure();
    try {
      await this.statusSync.waitForVpnOperation(
        vpn.id,
        await this.client.lifecycle(vpn.id, action),
        actionFailureTitle(vpn, action)
      );
    } catch (reason) {
      this.dashboard.reportFailure(actionFailureTitle(vpn, action), userFacingError(reason, t('page_container_action_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = this.dashboard.pendingVpnActions;
      this.dashboard.pendingVpnActions = remaining;
    }
  }

  /**
   * Abandon a connection attempt: decline a pending sign-in, or stop a container that
   * is still connecting.
   *
   * Unlike the other actions this does not wait for the connection to be idle. The
   * attempt being abandoned is usually this connection's own start operation, and that
   * operation is what keeps it busy; the operation is marked interrupted so its
   * resulting failure is not reported as an error the operator did not cause.
   */
  async cancel(vpn: VpnSummary) {
    if (this.dashboard.cancellingVpns[vpn.id]) return;
    this.dashboard.cancellingVpns = { ...this.dashboard.cancellingVpns, [vpn.id]: true };
    const interrupted = Boolean(this.dashboard.vpnOperations[vpn.id]);
    if (interrupted) {
      this.dashboard.interruptedVpnOperations = { ...this.dashboard.interruptedVpnOperations, [vpn.id]: true };
    }
    this.dashboard.clearFailure();
    try {
      const pending = pendingOperatorSignIn(vpn);
      if (pending) {
        await this.client.cancelAuth(vpn.id, pending.id);
        if (this.dashboard.visibleChallenge?.id === pending.id) this.dashboard.presentChallenge(null);
      } else {
        let operation = await this.client.lifecycle(vpn.id, 'stop');
        while (operation.status !== 'succeeded' && operation.status !== 'failed') {
          await new Promise((resolve) => setTimeout(resolve, OPERATION_POLL_INTERVAL_MS));
          operation = await this.client.operation(operation.id);
        }
        if (operation.status === 'failed') {
          this.dashboard.reportFailure(actionFailureTitle(vpn, 'stop'), formatMessage(operation.error_code, operation.error_arguments));
        }
      }
      await this.statusSync.refreshVpns();
    } catch (reason) {
      if (interrupted) {
        const { [vpn.id]: _restored, ...remaining } = this.dashboard.interruptedVpnOperations;
        this.dashboard.interruptedVpnOperations = remaining;
      }
      this.dashboard.reportFailure(actionFailureTitle(vpn, 'stop'), userFacingError(reason, t('sign_in_cancel_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = this.dashboard.cancellingVpns;
      this.dashboard.cancellingVpns = remaining;
    }
  }

  async removeVpn(vpn: VpnSummary, confirmationText: string) {
    if (this.dashboard.vpnActionBusy(vpn.id)) return;
    this.dashboard.pendingVpnActions = { ...this.dashboard.pendingVpnActions, [vpn.id]: true };
    this.dashboard.clearFailure();
    try {
      const operation = await this.client.removeVpn(vpn.id, confirmationText);
      this.dialogs.vpnToRemove = null;
      await this.statusSync.waitForVpnOperation(
        vpn.id,
        operation,
        t('page_vpn_removal_failed', { name: vpn.name })
      );
    } catch (reason) {
      this.dashboard.reportFailure(t('page_vpn_removal_failed', { name: vpn.name }), userFacingError(reason, t('page_connection_remove_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = this.dashboard.pendingVpnActions;
      this.dashboard.pendingVpnActions = remaining;
      try {
        this.dashboard.prerequisites = await this.client.prerequisites();
      } catch (reason) {
        if (!this.dashboard.failure) {
          this.dashboard.reportFailure(t('page_troubleshooting_refresh_failed'), userFacingError(reason, t('page_troubleshooting_refresh_description')), () => this.statusSync.refreshVpns(true));
        }
      }
    }
  }
}

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { ConnectionGroupOperationResult, VpnSummary } from '#lib/api/types.ts';
import { t } from '#lib/i18n.ts';
import { userFacingError } from '#lib/userError.ts';
import type { DashboardState } from './dashboardState.svelte.ts';
import type { DialogState } from './dialogState.svelte.ts';
import type { StatusSync } from './statusSync.svelte.ts';

export type GroupLifecycleAction = 'start' | 'stop' | 'restart';

function parseGroupOperationResult(
  value: Record<string, unknown> | null
): ConnectionGroupOperationResult | null {
  if (!value || !['start', 'stop', 'restart'].includes(String(value.action))) return null;
  if (!Array.isArray(value.outcomes) || typeof value.counts !== 'object' || value.counts === null) return null;
  const statuses = new Set(['succeeded', 'failed', 'skipped', 'authentication_cancelled']);
  if (!value.outcomes.every((outcome) =>
    typeof outcome === 'object' && outcome !== null
    && typeof (outcome as Record<string, unknown>).connection === 'string'
    && statuses.has(String((outcome as Record<string, unknown>).status))
  )) return null;
  return value as unknown as ConnectionGroupOperationResult;
}

/**
 * Favorites, working groups, and group lifecycle actions. Every change carries the
 * organization revision the dashboard last read, so a concurrent edit is refused
 * rather than overwritten.
 */
export class OrganizationController {
  constructor(
    private readonly dashboard: DashboardState,
    private readonly statusSync: StatusSync,
    private readonly dialogs: DialogState,
    private readonly client: TunnelBoardClient
  ) {}

  async saveOrganization(vpn: VpnSummary, favorite: boolean, group: string | null) {
    this.dashboard.organizationBusy = true;
    this.dashboard.setFailure('');
    try {
      let result = await this.client.setFavorite(vpn.id, favorite, this.dashboard.organizationRevision);
      this.dashboard.organizationRevision = result.revision;
      result = await this.client.assignGroup(vpn.id, group, this.dashboard.organizationRevision);
      this.dashboard.organizationRevision = result.revision;
      this.dialogs.vpnToOrganize = null;
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.failureTitle = t('organization_update_failed');
      this.dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
      await this.statusSync.refreshVpns();
    } finally {
      this.dashboard.organizationBusy = false;
    }
  }

  async renameGroup(group: string, replacement: string) {
    this.dashboard.organizationBusy = true;
    try {
      const result = await this.client.renameGroup(group, replacement.trim(), this.dashboard.organizationRevision);
      this.dashboard.organizationRevision = result.revision;
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.failureTitle = t('organization_update_failed');
      this.dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
    } finally { this.dashboard.organizationBusy = false; }
  }

  async updateGroupMembership(connection: string, group: string | null) {
    this.dashboard.organizationBusy = true;
    try {
      const result = await this.client.assignGroup(connection, group, this.dashboard.organizationRevision);
      this.dashboard.organizationRevision = result.revision;
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.failureTitle = t('organization_update_failed');
      this.dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
      await this.statusSync.refreshVpns();
    } finally { this.dashboard.organizationBusy = false; }
  }

  clearGroup(group: string) {
    const count = this.dashboard.organizationGroups.find((item) => item.name === group)?.count ?? 0;
    this.dialogs.confirm({
      eyebrow: t('organization_eyebrow'),
      title: t('organization_clear_group'),
      message: t('organization_clear_confirm', { count }),
      confirmLabel: t('organization_clear_group'),
      danger: true,
      action: () => void this.performClearGroup(group)
    });
  }

  private async performClearGroup(group: string) {
    this.dashboard.organizationBusy = true;
    try {
      const result = await this.client.removeGroup(group, this.dashboard.organizationRevision);
      this.dashboard.organizationRevision = result.revision;
      await this.statusSync.refreshVpns();
    } catch (reason) {
      this.dashboard.failureTitle = t('organization_update_failed');
      this.dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
    } finally { this.dashboard.organizationBusy = false; }
  }

  async runGroupAction(group: string, action: GroupLifecycleAction) {
    if (this.dashboard.connectionActionsBusy) return;
    try {
      const completed = await this.statusSync.waitForOperation(
        await this.client.groupLifecycle(group, action),
        t('organization_group_action_failed')
      );
      const result = parseGroupOperationResult(completed?.result ?? null);
      const summary = result ? t('organization_group_result_summary', {
        succeeded: result.counts.succeeded,
        failed: result.counts.failed,
        cancelled: result.counts.authentication_cancelled,
        skipped: result.counts.skipped
      }) : '';
      if (result?.partial_failure) {
        this.dashboard.failureTitle = t('organization_group_action_partial');
        this.dashboard.setFailure(summary);
      } else if (result) {
        this.dashboard.noticeTitle = t('organization_group_action_complete');
        this.dashboard.notice = summary;
      }
    } catch (reason) {
      this.dashboard.failureTitle = t('organization_group_action_failed');
      this.dashboard.setFailure(userFacingError(reason, t('organization_group_action_failed')));
    }
  }
}

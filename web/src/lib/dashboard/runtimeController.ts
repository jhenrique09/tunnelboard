// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { TunnelBoardClient } from '#lib/api/client.ts';
import { formatList, t } from '#lib/i18n.ts';
import { userFacingError } from '#lib/userError.ts';
import type { DashboardState } from './dashboardState.svelte.ts';
import type { DialogState } from './dialogState.svelte.ts';
import type { StatusSync } from './statusSync.svelte.ts';

/** Changes to the container engine itself, each confirmed by the operator first. */
export class RuntimeController {
  constructor(
    private readonly dashboard: DashboardState,
    private readonly statusSync: StatusSync,
    private readonly dialogs: DialogState,
    private readonly client: TunnelBoardClient
  ) {}

  enableRootful() {
    if (this.dashboard.rootfulSwitching) return;
    this.dialogs.confirm({
      title: t('rootful_title'),
      // On a Linux host the switch needs an administrator and has other effects.
      message: t(this.dashboard.containerRuntime?.system_service ? 'rootful_message_system' : 'rootful_message'),
      confirmLabel: t('rootful_action'),
      action: () => void this.performEnableRootful()
    });
  }

  private async performEnableRootful() {
    if (this.dashboard.rootfulSwitching) return;
    this.dashboard.rootfulSwitching = true;
    this.dashboard.rootfulFailure = '';
    this.dashboard.clearFailure();
    this.dashboard.notice = '';
    try {
      const completed = await this.statusSync.waitForOperation(
        await this.client.enableRootfulPodman(),
        t('rootful_failed'),
        // The wizard covers the dashboard's banner, so it shows the reason itself.
        (message) => { this.dashboard.rootfulFailure = message; }
      );
      if (completed) {
        const failed = (completed.result?.failed_connections as string[] | undefined) ?? [];
        this.dashboard.noticeTitle = t('rootful_done');
        this.dashboard.notice = failed.length
          ? t('rootful_partial', { names: formatList(failed) })
          : t('rootful_ready');
      }
    } catch (reason) {
      this.dashboard.activeOperation = null;
      this.dashboard.rootfulFailure = userFacingError(reason, t('rootful_failed'));
      this.dashboard.reportFailure(t('rootful_failed'), this.dashboard.rootfulFailure);
    } finally {
      this.dashboard.rootfulSwitching = false;
    }
  }
}

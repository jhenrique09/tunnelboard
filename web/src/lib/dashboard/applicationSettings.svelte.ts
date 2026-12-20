// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { ApplicationPreferences, OperationRecord, UnavailablePageInfo } from '#lib/api/types.ts';
import type { UnavailablePageLoad } from '#lib/unavailablePage.ts';
import { applyLocale, t, type MessageId } from '#lib/i18n.ts';
import { applyThemePreference, themePreference, type ThemePreference } from '#lib/theme.ts';
import { userFacingError } from '#lib/userError.ts';
import type { DashboardState } from './dashboardState.svelte.ts';
import type { DialogState } from './dialogState.svelte.ts';
import type { StatusSync } from './statusSync.svelte.ts';

/**
 * The application preferences, the settings dialog's state, and the uninstall
 * preparation it offers. The theme is read once the page has initialized it.
 */
export class ApplicationSettings {
  preferences = $state<ApplicationPreferences | null>(null);
  loading = $state(false);
  saving = $state(false);
  failure = $state('');
  theme = $state<ThemePreference>(themePreference());
  unavailablePage = $state<UnavailablePageInfo | null>(null);
  unavailablePageLoad = $state<UnavailablePageLoad>('loading');
  certificateBusy = $state(false);
  // Plain, not reactive: the one preferences read in flight, shared by its callers.
  private request: Promise<void> | null = null;

  constructor(
    private readonly dashboard: DashboardState,
    private readonly statusSync: StatusSync,
    private readonly dialogs: DialogState,
    private readonly client: TunnelBoardClient
  ) {}

  refresh(reportFailure = true): Promise<void> {
    if (this.request) return this.request;
    this.loading = true;
    this.request = (async () => {
      try {
        this.preferences = await this.client.applicationPreferences();
        const previousLocale = document.documentElement.lang;
        const nextLocale = applyLocale(this.preferences.locale, this.dashboard.systemInfo?.effective_locale);
        if (previousLocale && previousLocale !== nextLocale) window.location.reload();
      } catch (reason) {
        if (reportFailure) {
          this.dashboard.reportFailure(t('page_settings_unavailable'), userFacingError(reason, t('page_settings_load_failed')), () => this.open());
        }
      } finally {
        this.loading = false;
        this.request = null;
      }
    })();
    return this.request;
  }

  async open() {
    this.dialogs.applicationMenuOpen = false;
    if (!this.preferences) await this.refresh();
    if (this.preferences) {
      this.dialogs.settingsOpen = true;
      void this.refreshUnavailablePage();
    } else {
      this.dashboard.reportFailure(t('page_settings_unavailable'), t('page_settings_load_failed'), () => this.open());
    }
  }

  async save(nextPreferences: ApplicationPreferences, nextTheme: ThemePreference) {
    this.saving = true;
    this.dashboard.clearFailure();
    try {
      const localeChanged = this.preferences?.locale !== nextPreferences.locale;
      this.preferences = await this.client.updateApplicationPreferences(nextPreferences);
      applyLocale(this.preferences.locale, this.dashboard.systemInfo?.effective_locale);
      this.theme = nextTheme;
      applyThemePreference(nextTheme);
      this.dialogs.settingsOpen = false;
      if (localeChanged) {
        window.location.reload();
        return;
      }
      this.dashboard.noticeTitle = t('page_settings_saved');
      this.dashboard.notice = t('page_settings_saved_description');
    } catch (reason) {
      this.dashboard.reportFailure(t('page_settings_update_failed'), userFacingError(reason, t('page_settings_save_failed')));
    } finally {
      this.saving = false;
    }
  }

  /** Read the page and certificate state; it may run the macOS trust check. */
  async refreshUnavailablePage() {
    if (!this.unavailablePage) this.unavailablePageLoad = 'loading';
    try {
      this.unavailablePage = await this.client.unavailablePage();
      this.unavailablePageLoad = 'ready';
    } catch {
      // A failed read is said as such, never left as "checking" forever.
      this.unavailablePage = null;
      this.unavailablePageLoad = 'failed';
    }
  }

  installCertificate() {
    void this.changeCertificate(
      () => this.client.installUnavailablePageCertificate(),
      'settings_unavailable_page_installed_title',
      'settings_unavailable_page_installed_description'
    );
  }

  removeCertificate() {
    void this.changeCertificate(
      () => this.client.removeUnavailablePageCertificate(),
      'settings_unavailable_page_removed_title',
      'settings_unavailable_page_removed_description'
    );
  }

  private async changeCertificate(start: () => Promise<OperationRecord>, title: MessageId, description: MessageId) {
    this.certificateBusy = true;
    this.failure = '';
    try {
      const completed = await this.statusSync.waitForOperation(
        await start(),
        t('settings_unavailable_page_certificate_failed'),
        (message) => {
          this.failure = message;
        },
        false
      );
      if (completed) {
        this.dashboard.noticeTitle = t(title);
        this.dashboard.notice = t(description);
      }
    } catch (reason) {
      this.failure = userFacingError(reason, t('settings_unavailable_page_certificate_failed'));
    } finally {
      await this.refreshUnavailablePage();
      this.certificateBusy = false;
    }
  }

  prepareUninstall() {
    this.failure = '';
    this.dialogs.confirm({
      eyebrow: t('settings_uninstall_title'),
      title: t('settings_uninstall_confirm_title'),
      message: t('settings_uninstall_confirm_description'),
      confirmLabel: t('settings_uninstall_action'),
      danger: true,
      action: () => void this.performUninstallPreparation()
    });
  }

  private async performUninstallPreparation() {
    this.dashboard.statusRefreshSuspended = true;
    this.saving = true;
    this.dashboard.clearFailure();
    this.failure = '';
    try {
      const completed = await this.statusSync.waitForOperation(
        await this.client.prepareUninstall(),
        t('settings_uninstall_failed'),
        (message) => {
          this.failure = message;
        },
        // Runtime and routing resources were intentionally removed, so the normal
        // post-operation connection refresh would report their absence as a failure.
        false
      );
      if (!completed) {
        this.dashboard.statusRefreshSuspended = false;
        return;
      }
      this.dashboard.clearFailure();
      this.dialogs.settingsOpen = false;
      this.dashboard.noticeTitle = t('settings_uninstall_ready_title');
      const platform = this.dashboard.systemInfo?.window_controls.platform
        ?? (this.dashboard.systemInfo?.build_target?.startsWith('macos-')
          ? 'macos'
          : this.dashboard.systemInfo?.build_target?.startsWith('windows-')
            ? 'windows'
            : 'linux');
      this.dashboard.notice = t(`settings_uninstall_ready_description_${platform}`);
    } catch (reason) {
      this.dashboard.statusRefreshSuspended = false;
      this.dashboard.activeOperation = null;
      this.dashboard.reportFailure(t('settings_uninstall_failed'), userFacingError(reason, t('settings_uninstall_failed')));
      this.failure = this.dashboard.failure;
    } finally {
      await this.refresh(false);
      this.saving = false;
    }
  }

  close() {
    this.dialogs.settingsOpen = false;
    this.failure = '';
  }
}

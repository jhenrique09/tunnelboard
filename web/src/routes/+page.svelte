<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount } from 'svelte';
  import { Network } from '@lucide/svelte';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import type {
    DesktopWindowAction,
    DesktopWindowActionResult,
    DestinationDiagnosis,
    DestinationDiagnosticAction,
    HostTunProvider,
    OperationRecord,
    RouteChangeReview,
    VpnSummary,
    SystemInfo
  } from '#lib/api/types.ts';
  import PrerequisitePanel from '#lib/components/PrerequisitePanel.svelte';
  import DialogHost from '#lib/components/DialogHost.svelte';
  import CommandPalette from '#lib/components/CommandPalette.svelte';
  import ConnectionsWorkspace from '#lib/components/ConnectionsWorkspace.svelte';
  import WorkspaceBar from '#lib/components/WorkspaceBar.svelte';
  import OperationProgressBanner from '#lib/components/OperationProgressBanner.svelte';
  import { userFacingError } from '#lib/userError.ts';
  import { offersRootfulSwitch } from '#lib/rootlessRuntime.ts';
  import { RuntimeController } from '#lib/dashboard/runtimeController.ts';
  import { credentialSaveNotices } from '#lib/vpnTypes.ts';
  import { unsupportedHostRouting } from '#lib/backendNotices.ts';
  import { applyLocale, formatMessage, formatPlural, t, type MessageId } from '#lib/i18n.ts';
  import { runtimeRemediation } from '#lib/prerequisiteChecks.ts';
  import { initializeTheme } from '#lib/theme.ts';
  import { hasOpenDialog } from '#lib/dialogFocus.ts';
  import { DashboardState, serviceStateFrom } from '#lib/dashboard/dashboardState.svelte.ts';
  import { StatusSync } from '#lib/dashboard/statusSync.svelte.ts';
  import { DialogState } from '#lib/dashboard/dialogState.svelte.ts';
  import { ConnectionController } from '#lib/dashboard/connectionController.ts';
  import { OrganizationController } from '#lib/dashboard/organizationController.ts';
  import { RoutingController } from '#lib/dashboard/routingController.ts';
  import { ApplicationSettings } from '#lib/dashboard/applicationSettings.svelte.ts';
  import { latestRouteReview, routeReviewFromHash, routeReviewsFromUiActions } from '#lib/routeReviewIntent.ts';

  const INFORMATION_BANNER_TIMEOUT_MS = 5_000;
  const client = new TunnelBoardClient();
  const dashboard = new DashboardState();
  const statusSync = new StatusSync(dashboard, client);
  const dialogs = new DialogState();
  const connections = new ConnectionController(dashboard, statusSync, dialogs, client);
  const organization = new OrganizationController(dashboard, statusSync, dialogs, client);
  const routing = new RoutingController(dashboard, statusSync, dialogs, client);
  // Plain, not reactive: it only remembers which save outcomes were announced.
  let seenCredentialSaves: Record<string, number> | null = null;
  $effect(() => {
    const { seen, notices } = credentialSaveNotices(seenCredentialSaves, dashboard.vpns);
    seenCredentialSaves = seen;
    for (const item of notices) {
      if (item.outcome === 'saved') {
        dashboard.noticeTitle = t('credential_saved_title');
        dashboard.notice = t('credential_saved', { name: item.name });
      } else {
        dashboard.reportFailure(t('credential_save_failed_title'), t('credential_save_failed', { name: item.name }));
      }
    }
  });
  let rememberedWindowControls = $state<SystemInfo['window_controls'] | null>(
    typeof window !== 'undefined' ? client.rememberedWindowControls() : null
  );
  initializeTheme();
  const containerEngine = new RuntimeController(dashboard, statusSync, dialogs, client);
  const settings = new ApplicationSettings(dashboard, statusSync, dialogs, client);
  $effect(() => {
    if (!dashboard.notice) return;
    const timer = window.setTimeout(() => {
      dashboard.notice = '';
    }, INFORMATION_BANNER_TIMEOUT_MS);
    return () => window.clearTimeout(timer);
  });

  function openDesktopLink(event: MouseEvent) {
    const anchor = event.target instanceof Element
      ? event.target.closest<HTMLAnchorElement>('a[target="_blank"]')
      : null;
    if (!anchor?.href || !client.opensLinksExternally()) return;
    event.preventDefault();
    void client.openExternal(anchor.href).catch(() => undefined);
  }

  const windowControls = $derived(
    dashboard.systemInfo?.window_controls.enabled && dashboard.systemInfo.window_controls.platform
      ? dashboard.systemInfo.window_controls
      : rememberedWindowControls
  );
  const unsupportedHostTun = $derived(unsupportedHostRouting(dashboard.hostTun));
  function hostProviderLabel(provider: HostTunProvider): string {
    const labels: Record<string, MessageId> = {
      'macos-launchd': 'host_provider_macos',
      'linux-systemd': 'host_provider_linux',
      'windows-scm': 'host_provider_windows',
      unsupported: 'host_provider_unsupported'
    };
    return t(labels[provider.kind] ?? 'host_provider_generic');
  }

  async function controlDesktopWindow(
    action: DesktopWindowAction
  ): Promise<DesktopWindowActionResult | null> {
    try {
      return await client.windowAction(action);
    } catch (reason) {
      dashboard.reportFailure(t('window_action_failed_title'), userFacingError(reason, t('window_action_failed')));
      return null;
    }
  }

  function clearFocusedVpnOutside(event: MouseEvent) {
    const target = event.target;
    // A click on a modal's backdrop must not unmount the details panel, which
    // would take a dialog it opened (and the operator's input) with it.
    if (hasOpenDialog()) return;
    if (
      !(target instanceof Element) ||
      !target.closest('#dashboard') ||
      target.closest('[data-vpn-card], [data-vpn-details], [role="dialog"]')
    ) return;
    dashboard.focusedVpnId = '';
  }

  async function load() {
    dashboard.loading = true;
    dashboard.clearFailure();
    const preferencesRequest = settings.refresh(false);
    try {
      const nextSystemInfo = await client.system();
      dashboard.systemInfo = nextSystemInfo;
      if (nextSystemInfo.window_controls.enabled && nextSystemInfo.window_controls.platform) {
        rememberedWindowControls = nextSystemInfo.window_controls;
        client.rememberWindowControls(nextSystemInfo.window_controls);
      }
      const sequence = dashboard.beginSnapshot();
      const [nextPrerequisites, vpnSnapshot, nextDrivers, nextHostTun, nextRouteStatus] = await Promise.all([
        client.prerequisites(),
        client.vpnSnapshot(),
        client.drivers(),
        client.hostTunProvider(),
        client.routeApplyStatus()
      ]);
      dashboard.applyPageLoad(sequence, vpnSnapshot, {
        prerequisites: nextPrerequisites,
        hostTun: nextHostTun,
        routeApplyStatus: nextRouteStatus
      });
      dashboard.drivers = nextDrivers;
    } catch (reason) {
      dashboard.reportFailure(t('page_api_unavailable'), userFacingError(reason, t('page_open_failed')), load);
    } finally {
      await preferencesRequest;
      if (settings.preferences) {
        const previousLocale = document.documentElement.lang;
        const nextLocale = applyLocale(settings.preferences.locale, dashboard.systemInfo?.effective_locale);
        if (previousLocale && previousLocale !== nextLocale) window.location.reload();
      }
      dashboard.loading = false;
    }
  }

  // A dialog opened from a card carries whatever challenge that poll reported, and the
  // driver can issue a new one underneath it: a restart, an expiry, a cancelled
  // attempt. The link in a stale dialog is then refused every single time it is
  // opened — the state it carries belongs to a sign-in that no longer exists — so the
  // open dialog follows the connection instead of holding a snapshot.
  //
  // Only while no operation is running: its record owns the challenge even when
  // a connection event refreshes the dashboard during that operation.
  $effect(() => {
    if (!dashboard.visibleChallenge || dashboard.activeOperation || dashboard.vpnOperations[dashboard.visibleChallenge.client]) return;
    const connection = dashboard.vpns.find((item) => item.id === dashboard.visibleChallenge?.client);
    const current = connection?.challenge ?? null;
    if (!current) {
      dashboard.presentChallenge(null);
      // Closing the dialog is not an explanation. A completed sign-in needs none —
      // the card turns green — but a connection that stopped waiting looks exactly
      // the same from here unless it is said out loud.
      if (connection && (connection.status === 'stopped' || connection.status === 'failed')) {
        // The driver's own reason when it has one — it knows whether the window
        // expired, the credential was refused, or the client stopped.
        dashboard.reportFailure(
          t('page_sign_in_incomplete'),
          (connection.error_code ? formatMessage(`driver.error.${connection.error_code}`) : null) ??
          t('page_sign_in_stopped', { name: connection.name })
        );
      }
    } else if (current.id !== dashboard.visibleChallenge.id) {
      dashboard.hiddenChallenge = null;
      dashboard.presentChallenge(current);
    }
  });

  // A route-update notification asks for the review of its connection: the browser
  // shell through the URL hash, the desktop shell through a queued action.
  function openRouteReviewFromHash() {
    const name = routeReviewFromHash(window.location.hash);
    if (!name) return;
    history.replaceState(history.state, '', `${window.location.pathname}${window.location.search}`);
    dashboard.activeTab = 'connections';
    dialogs.requestRouteSyncReview(name);
  }

  async function takeUiActions() {
    try {
      const name = latestRouteReview(routeReviewsFromUiActions(await client.takeUiActions()));
      if (!name) return;
      dashboard.activeTab = 'connections';
      dialogs.requestRouteSyncReview(name);
    } catch {
      // The next status revision asks again; a missed action only means no dialog.
    }
  }

  // A review asked for while another dialog was open waits for it to close.
  $effect(() => {
    dialogs.openPendingRouteSyncReview();
  });

  async function vpnCreated(_name: string) {
    // A refresh, not load(): reloading remounts the workspace and refetches the
    // drivers, system information and preferences that did not change.
    await statusSync.refreshVpns(true);
  }

  async function connectionsImported(operation: OperationRecord) {
    const completed = await statusSync.waitForOperation(operation, t('transfer_import_failed'));
    if (completed) {
      dashboard.noticeTitle = t('transfer_import_complete_title');
      dashboard.notice = formatPlural(
        Array.isArray(completed.result?.connections)
          ? completed.result.connections.length
          : 0,
        {
          zero: 'transfer_import_complete_none',
          one: 'transfer_import_complete_one',
          other: 'transfer_import_complete'
        }
      );
    }
  }

  async function configurationSaved() {
    dialogs.vpnToConfigure = null;
    await statusSync.refreshVpns();
  }

  onMount(() => {
    dashboard.restoreOrganizationGroups();
    void load();
    document.addEventListener('click', openDesktopLink);
    const openTrayConnection = (event: Event) => {
      const name = (event as CustomEvent<unknown>).detail;
      if (typeof name === 'string') {
        dashboard.activeTab = 'connections';
        dashboard.focusedVpnId = name;
      }
    };
    window.addEventListener('tunnelboard:open-connection', openTrayConnection);
    window.addEventListener('hashchange', openRouteReviewFromHash);
    openRouteReviewFromHash();
    void takeUiActions();
    let uptimeTimer: number | null = null;
    const syncUptimeClock = () => {
      if (uptimeTimer !== null) {
        window.clearInterval(uptimeTimer);
        uptimeTimer = null;
      }
      if (document.visibilityState !== 'visible') return;
      dashboard.uptimeNow = Date.now();
      uptimeTimer = window.setInterval(() => {
        dashboard.uptimeNow = Date.now();
      }, 1_000);
    };
    syncUptimeClock();
    document.addEventListener('visibilitychange', syncUptimeClock);
    const stopStatusSync = statusSync.start({ wizardOpen: () => dialogs.showWizard, onRevision: takeUiActions });
    return () => {
      stopStatusSync();
      if (uptimeTimer !== null) window.clearInterval(uptimeTimer);
      document.removeEventListener('visibilitychange', syncUptimeClock);
      document.removeEventListener('click', openDesktopLink);
      window.removeEventListener('tunnelboard:open-connection', openTrayConnection);
      window.removeEventListener('hashchange', openRouteReviewFromHash);
    };
  });
</script>

<svelte:window onclick={clearFocusedVpnOutside} />

<svelte:head>
  <title>{t('page_document_title')}</title>
  <meta name="description" content={t('page_document_description')} />
</svelte:head>

<div class="shell">
  <main id="dashboard">
    <WorkspaceBar
      {dashboard}
      {dialogs}
      {windowControls}
      loadingPreferences={settings.loading}
      onapplyroutes={(force) => void routing.applyRoutes(force)}
      onopensettings={() => void settings.open()}
      onwindowaction={controlDesktopWindow}
    />

    <div
      class="content"
      class:empty-workspace={!dashboard.loading && dashboard.activeTab === 'connections' && dashboard.vpns.length === 0}
      class:troubleshooting-content={dashboard.activeTab === 'troubleshooting'}
    >
      {#if dashboard.displayedFailure}
        <div class="banner" role="alert">
          <div><strong>{dashboard.failureTitle}</strong><p>{dashboard.displayedFailure}</p></div>
          {#if dashboard.failureRetry}
            <button class="button secondary" onclick={() => dashboard.retryFailedRead()}>{t('common_retry')}</button>
          {:else}
            <div class="banner-actions">
              {#if offersRootfulSwitch(dashboard.failureCode)}
                <button class="button" disabled={dashboard.connectionActionsBusy} onclick={() => containerEngine.enableRootful()}>{t('rootful_action')}</button>
              {/if}
              <button class="button secondary" onclick={() => dashboard.clearFailure()}>{t('common_dismiss')}</button>
            </div>
          {/if}
        </div>
      {/if}
      {#if dashboard.notice}
        <div class="banner success" role="status">
          <div><strong>{dashboard.noticeTitle}</strong><p>{dashboard.notice}</p></div>
          <button class="button secondary" onclick={() => (dashboard.notice = '')}>{t('common_dismiss')}</button>
        </div>
      {/if}
      {#if dashboard.activeTab === 'connections'}
        {#if dashboard.containerRuntime && !dashboard.containerRuntimeReady}
          <div class="banner runtime" role="status">
            <div>
              <strong>
                {dashboard.containerRuntime.state === 'stopped'
                  ? t('page_runtime_not_running')
                  : t('error_runtime_unavailable')}
              </strong>
              <p>{runtimeRemediation(dashboard.containerRuntime.remediation_code)}</p>
            </div>
            <button class="button secondary" disabled={dashboard.refreshingVpns} onclick={() => statusSync.refreshVpns(true)}>
              {t('prerequisite_check_again')}
            </button>
          </div>
        {/if}
        {#if dashboard.routingBlocksStart && !dashboard.checking}
          <div class="banner provider" role="status">
            <div>
              <strong>{t('page_routing_inactive')}</strong>
              <p>{t('page_routing_inactive_description')}</p>
            </div>
            <button class="button" disabled={dashboard.connectionActionsBusy} onclick={() => routing.setupSingBoxService()}>
              {dashboard.hostTun?.state === 'outdated'
                ? t('prerequisite_update_service')
                : dashboard.hostTun?.state === 'failed'
                  ? t('prerequisite_repair_service')
                  : t('prerequisite_start_routing')}
            </button>
          </div>
        {/if}
        {#if !dashboard.routingHistoryAvailable}
          <div class="banner provider" role="status">
            <div>
              <strong>{t('page_routing_history_unavailable')}</strong>
              <p>{t('page_routing_history_unavailable_description')}</p>
            </div>
          </div>
        {/if}
        {#if unsupportedHostTun}
          <div class="banner provider" role="alert">
            <div>
              <strong>{t('page_host_not_intercepted')}</strong>
              <p>{unsupportedHostTun.message}</p>
              {#if unsupportedHostTun.remediation}<p>{unsupportedHostTun.remediation}</p>{/if}
            </div>
          </div>
        {:else if dashboard.hostTun && !dashboard.hostTun.intercepts_host_applications}
          <div class="banner provider" role="alert">
            <div>
              <strong>{t('page_host_not_intercepted')}</strong>
              <p>
                {t('page_host_not_intercepted_description', { provider: hostProviderLabel(dashboard.hostTun) })}
              </p>
            </div>
          </div>
        {:else if dashboard.hostTun && !dashboard.hostTun.capabilities.manages_system_resolver}
          <div class="banner provider" role="status">
            <div>
              <strong>{t('page_resolver_missing')}</strong>
              <p>
                {t('page_resolver_missing_description', { provider: hostProviderLabel(dashboard.hostTun) })}
              </p>
            </div>
          </div>
        {:else if dashboard.hostTun?.details.resolver_warning_code === 'host_tun.resolver.windows_policy'}
          <div class="banner provider" role="alert">
            <div>
              <strong>{t('page_resolver_policy_blocked')}</strong>
              <p>{t('page_resolver_policy_blocked_description')}</p>
            </div>
          </div>
        {/if}
      {/if}
      {#if dashboard.displayedOperations.length}
        <div class="operation-banners" aria-live="polite">
          {#each dashboard.displayedOperations as item (item.operation.id)}
            <OperationProgressBanner
              operation={item.operation}
              connection={item.connection}
            />
          {/each}
        </div>
      {/if}

      {#if dashboard.loading}
        <section class="loading-state">
          <span></span><p>{t('page_loading')}</p>
        </section>
      {:else}
        {#if dashboard.activeTab === 'connections'}
          {#if dashboard.vpns.length}
            <ConnectionsWorkspace
              {dashboard}
              actions={connections}
              ongroupaction={(group, action) => void organization.runGroupAction(group, action)}
              onmanagegroups={() => (dialogs.groupManagerOpen = true)}
            />
          {:else}
            <div class="empty-state">
              <div class="empty-mark"><Network size={25} /></div>
              <h3>{t('page_empty_title')}</h3>
              <p>{t('page_empty_description')}</p>
              <button class="button" disabled={dashboard.connectionActionsBusy} onclick={() => (dialogs.showWizard = true)}>{t('page_add_first')}</button>
            </div>
          {/if}
        {:else if dashboard.prerequisites}
          <div id="troubleshooting" role="tabpanel">
            <PrerequisitePanel
              report={dashboard.prerequisites}
              provider={dashboard.hostTun}
              busy={dashboard.checking || dashboard.connectionActionsBusy}
              checking={dashboard.checking}
              oncheck={() => void routing.check()}
              onsetup={() => routing.setupSingBoxService()}
              onstop={() => routing.stopSingBoxService()}
              onuninstall={() => routing.uninstallSingBoxService()}
              onlogs={() => (dialogs.showServiceLogs = true)}
              onoverlaps={() => (dialogs.routeOverlapDialogOpen = true)}
            />
          </div>
        {/if}
      {/if}
    </div>
  </main>
</div>

<CommandPalette {dashboard} {dialogs} actions={connections} />

<DialogHost
  {client}
  {dashboard}
  {dialogs}
  preferences={settings.preferences}
  themePreference={settings.theme}
  savingPreferences={settings.saving}
  settingsFailure={settings.failure}
  handlers={{
    applyReviewedRoutes: (force, review) => void routing.performRouteApply(force, review),
    routingRevisionRestored: () => void routing.routingRevisionRestored(),
    routeSaved: () => routing.routeSaved(),
    applyRoutesFromOverlaps: () => routing.applyRoutesFromOverlaps(),
    applyPendingRoutes: () => void routing.applyRoutes(),
    diagnosticAction: (action, result) => routing.diagnosticAction(action, result),
    removeVpn: (vpn, confirmationText) => void connections.removeVpn(vpn, confirmationText),
    saveOrganization: (vpn, favorite, group) => void organization.saveOrganization(vpn, favorite, group),
    renameGroup: (group, replacement) => void organization.renameGroup(group, replacement),
    clearGroup: (group) => organization.clearGroup(group),
    updateGroupMembership: (connection, group) => void organization.updateGroupMembership(connection, group),
    configurationSaved,
    vpnCreated,
    connectionsImported: (operation) => void connectionsImported(operation),
    enableRootful: () => containerEngine.enableRootful(),
    saveApplicationPreferences: (nextPreferences, nextTheme) => void settings.save(nextPreferences, nextTheme),
    prepareApplicationUninstall: () => settings.prepareUninstall(),
    closeApplicationSettings: () => settings.close()
  }}
/>

<style>
  .banner-actions { display: flex; flex: 0 0 auto; gap: 0.5rem; }
  .operation-banners { position: fixed; right: 1.2rem; bottom: 1.2rem; z-index: 70; display: grid; gap: 0.55rem; width: min(24rem, calc(100vw - 2.4rem)); }
  .banner.provider { border-color: color-mix(in srgb, var(--warn) 35%, transparent); background: color-mix(in srgb, var(--warn) 6%, transparent); }
  .banner.provider strong { color: var(--warn); }
  .banner.runtime { border-color: var(--line2); background: var(--sunk); }
  .banner.runtime strong { color: var(--acc); }
  .banner.success { border-color: color-mix(in srgb, var(--ok) 35%, transparent); background: color-mix(in srgb, var(--ok) 6%, transparent); }
  .banner.success strong { color: var(--ok); }
</style>

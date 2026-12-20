<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount } from 'svelte';
  import { windowDragRegion } from '#lib/windowDragRegion.ts';
  import { ChevronDown, ChevronRight, Download, Folder, FolderCog, Info, Inbox, Network, Play, Plus, RefreshCw, RotateCw, Route as RouteIcon, Search, Settings, Square, Star, Upload, Wrench, X } from '@lucide/svelte';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import type {
    ApplicationPreferences,
    ConnectionGroupOperationResult,
    DesktopWindowAction,
    DesktopWindowActionResult,
    DestinationDiagnosis,
    DestinationDiagnosticAction,
    FavoriteService,
    FavoriteServiceInput,
    HostTunProvider,
    OperationRecord,
    RouteChangeReview,
    VpnSummary,
    SystemInfo
  } from '#lib/api/types.ts';
  import AboutDialog from '#lib/components/AboutDialog.svelte';
  import ApplicationSettingsDialog from '#lib/components/ApplicationSettingsDialog.svelte';
  import AuthChallengeDialog from '#lib/components/AuthChallengeDialog.svelte';
  import PrerequisitePanel from '#lib/components/PrerequisitePanel.svelte';
  import ComposeLogsDialog from '#lib/components/ComposeLogsDialog.svelte';
  import ConfirmationDialog from '#lib/components/ConfirmationDialog.svelte';
  import ConnectionSettingsDialog from '#lib/components/ConnectionSettingsDialog.svelte';
  import ConnectionOrganizationDialog from '#lib/components/ConnectionOrganizationDialog.svelte';
  import ConnectionGroupManager from '#lib/components/ConnectionGroupManager.svelte';
  import ConnectionTransferDialog from '#lib/components/ConnectionTransferDialog.svelte';
  import GatewayCertificateDialog from '#lib/components/GatewayCertificateDialog.svelte';
  import DiagnosticsDialog from '#lib/components/DiagnosticsDialog.svelte';
  import ConnectionWizard from '#lib/components/ConnectionWizard.svelte';
  import RouteDialog from '#lib/components/RouteDialog.svelte';
  import RouteOverlapDialog from '#lib/components/RouteOverlapDialog.svelte';
  import RouteChangeReviewDialog from '#lib/components/RouteChangeReviewDialog.svelte';
  import RoutingHistoryDialog from '#lib/components/RoutingHistoryDialog.svelte';
  import RemoveVpnDialog from '#lib/components/RemoveVpnDialog.svelte';
  import ServiceLogsDialog from '#lib/components/ServiceLogsDialog.svelte';
  import VpnCard from '#lib/components/VpnCard.svelte';
  import VpnDetailsPanel from '#lib/components/VpnDetailsPanel.svelte';
  import WindowControls from '#lib/components/WindowControls.svelte';
  import OperationProgressBanner from '#lib/components/OperationProgressBanner.svelte';
  import { openExternalUrl } from '#lib/api/pywebviewTransport.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { credentialSaveNotices, groupActionCounts, type GroupActionCounts, pendingOperatorSignIn } from '#lib/vpnTypes.ts';
  import { applyLocale, formatMessage, formatPlural, formatTime, t, type MessageId } from '#lib/i18n.ts';
  import { applyThemePreference, initializeTheme, themePreference, type ThemePreference } from '#lib/theme.ts';
  import { closeDropdownMenusOutside } from '#lib/dropdownMenus.ts';
  import { organizedConnections, searchConnections, type StatusFilter } from '#lib/connectionSearch.ts';
  import { DashboardState, serviceStateFrom } from '#lib/dashboard/dashboardState.svelte.ts';
  import { StatusSync } from '#lib/dashboard/statusSync.svelte.ts';

  const INFORMATION_BANNER_TIMEOUT_MS = 5_000;
  const client = new TunnelBoardClient();
  const dashboard = new DashboardState();
  const statusSync = new StatusSync(dashboard, client);
  let selectedVpn = $state<VpnSummary | null>(null);
  let routeCandidate = $state<{ kind: 'domain' | 'ip' | 'network'; value: string } | null>(null);
  let routeOverlapDialogOpen = $state(false);
  let routeReview = $state<RouteChangeReview | null>(null);
  let routeReviewForce = $state(false);
  let routingHistoryOpen = $state(false);
  let returnToRouteOverlaps = $state(false);
  let vpnToRemove = $state<VpnSummary | null>(null);
  let vpnToConfigure = $state<VpnSummary | null>(null);
  let vpnToOrganize = $state<VpnSummary | null>(null);
  let groupManagerOpen = $state(false);
  let debugSessionVpn = $state<VpnSummary | null>(null);
  let diagnosticsOpen = $state(false);
  let diagnosticPrefill = $state<{ destination: string; port: number } | null>(null);
  let logVpnName = $state('');
  let logReason = $state('');
  let showServiceLogs = $state(false);
  let showWizard = $state(false);
  let resourceSetupVpn = $state<VpnSummary | null>(null);
  let transferMode = $state<'export' | 'import' | null>(null);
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
        dashboard.failureTitle = t('credential_save_failed_title');
        dashboard.setFailure(t('credential_save_failed', { name: item.name }));
      }
    }
  });
  let rememberedWindowControls = $state<SystemInfo['window_controls'] | null>(
    typeof window !== 'undefined' &&
    (window.location.hash.includes('tunnelboard_transport=pywebview') ||
      new URLSearchParams(window.location.search).get('tunnelboard_transport') === 'pywebview') &&
    window.__TUNNELBOARD_WINDOW_PLATFORM__
      ? { enabled: true, platform: window.__TUNNELBOARD_WINDOW_PLATFORM__ }
      : null
  );
  let preferences = $state<ApplicationPreferences | null>(null);
  let aboutOpen = $state(false);
  let settingsOpen = $state(false);
  let savingPreferences = $state(false);
  let applicationMenuOpen = $state(false);
  let loadingPreferences = $state(false);
  let settingsFailure = $state('');
  let preferencesRequest: Promise<void> | null = null;
  initializeTheme();
  let currentThemePreference = $state<ThemePreference>(themePreference());
  let confirmation = $state<{
    eyebrow?: string;
    title: string;
    message: string;
    confirmLabel: string;
    danger?: boolean;
    action: () => void;
  } | null>(null);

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
    if (!anchor?.href) return;
    const desktopRequested =
      new URLSearchParams(window.location.search).get('tunnelboard_transport') === 'pywebview' ||
      window.location.hash.includes('tunnelboard_transport=pywebview');
    if (!desktopRequested) {
      return;
    }
    event.preventDefault();
    void openExternalUrl(anchor.href);
  }

  function closeDropdownMenus(event: MouseEvent) {
    if (!(event.target instanceof Node)) return;
    closeDropdownMenusOutside(
      event.target,
      document.querySelectorAll<HTMLDetailsElement>(
        'details.application-menu[open], details.settings-menu[open]'
      )
    );
  }
  const windowControls = $derived(
    dashboard.systemInfo?.window_controls.enabled && dashboard.systemInfo.window_controls.platform
      ? dashboard.systemInfo.window_controls
      : rememberedWindowControls
  );
  const organizedVpnGroups = $derived(
    organizedConnections(dashboard.vpns, dashboard.statusFilter, dashboard.attentionIds, dashboard.runningIds)
  );
  // Counted from each group's full membership, which is what a group action acts on.
  const groupCounts = $derived(
    new Map(organizedVpnGroups.map((group) => [group.key, groupActionCounts(group.members)]))
  );
  const noGroupActions: GroupActionCounts = { start: 0, stop: 0, restart: 0 };
  function countsFor(key: string): GroupActionCounts {
    return groupCounts.get(key) ?? noGroupActions;
  }
  const searchMatches = $derived(searchConnections(
    organizedVpnGroups.flatMap((group) => group.items).filter(
      (vpn, index, items) => items.findIndex((candidate) => candidate.id === vpn.id) === index
    ),
    dashboard.searchQuery
  ));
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
      dashboard.failureTitle = t('window_action_failed_title');
      dashboard.setFailure(userFacingError(reason, t('window_action_failed')));
      return null;
    }
  }
  const actionFailureTitles: Record<'start' | 'stop' | 'restart' | 'remove-container', MessageId> = {
    start: 'page_start_failed',
    stop: 'page_stop_failed',
    restart: 'page_restart_failed',
    'remove-container': 'page_container_removal_failed'
  } as const;
  function actionFailureTitle(
    vpn: VpnSummary,
    action: 'start' | 'stop' | 'restart' | 'remove-container'
  ): string {
    return t(actionFailureTitles[action], { name: vpn.name });
  }
  const statusFilters: Array<{ key: StatusFilter; label: MessageId }> = [
    { key: 'all', label: 'organization_filter_all' },
    { key: 'attention', label: 'organization_filter_attention' },
    { key: 'active', label: 'organization_filter_active' },
    { key: 'idle', label: 'organization_filter_idle' }
  ];

  function openDiagnostics(vpn: VpnSummary) {
    debugSessionVpn = vpn;
    diagnosticPrefill = null;
    diagnosticsOpen = true;
  }

  async function saveFavoriteService(vpn: VpnSummary, service: FavoriteService | null, value: FavoriteServiceInput) {
    try {
      if (service) await client.editFavoriteService(vpn.id, service.id, value);
      else await client.addFavoriteService(vpn.id, value);
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.setFailure(userFacingError(reason, t('services_save_failed')));
    }
  }

  async function removeFavoriteService(vpn: VpnSummary, service: FavoriteService) {
    try {
      await client.removeFavoriteService(vpn.id, service.id);
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.setFailure(userFacingError(reason, t('services_remove_failed')));
    }
  }

  async function testFavoriteService(vpn: VpnSummary, service: FavoriteService) {
    try {
      const operation = await client.testFavoriteService(vpn.id, service.id);
      await statusSync.waitForVpnOperation(vpn.id, operation, t('services_test_failed'));
    } catch (reason) {
      dashboard.setFailure(userFacingError(reason, t('services_test_failed')));
    }
  }

  async function runFavoriteServiceAction(vpn: VpnSummary, service: FavoriteService, action: 'open' | 'copy') {
    try {
      const result = await client.favoriteServiceAction(vpn.id, service.id, action);
      if (result.action === 'copy') {
        await navigator.clipboard.writeText(result.value);
        dashboard.noticeTitle = t('services_copy');
        dashboard.notice = t('services_copied');
      } else if (!(await openExternalUrl(result.value))) {
        window.open(result.value, '_blank', 'noopener,noreferrer');
      }
    } catch (reason) {
      dashboard.setFailure(userFacingError(reason, t('services_action_failed')));
    }
  }

  function diagnoseFavoriteService(vpn: VpnSummary, service: FavoriteService) {
    debugSessionVpn = vpn;
    diagnosticPrefill = { destination: service.host, port: service.port };
    diagnosticsOpen = true;
  }

  async function convertLegacyServices(vpn: VpnSummary) {
    try {
      const preview = await client.previewLegacyServiceConversion(vpn.id) as {
        services?: unknown[]; legacy_dns_checks?: unknown[]; routing_changes?: boolean;
      };
      const serviceCount = preview.services?.length ?? 0;
      const dnsCount = preview.legacy_dns_checks?.length ?? 0;
      confirmAction({
        title: t('services_convert_legacy'),
        message: t('services_convert_confirm', {
          services: serviceCount, dns: dnsCount,
          routing: preview.routing_changes ? t('common_yes') : t('common_no')
        }),
        confirmLabel: t('services_convert_legacy'),
        action: () => void (async () => {
          try {
            await client.convertLegacyServices(vpn.id);
            await statusSync.refreshVpns(true);
          } catch (reason) {
            dashboard.setFailure(userFacingError(reason, t('services_convert_failed')));
          }
        })()
      });
    } catch (reason) {
      dashboard.setFailure(userFacingError(reason, t('services_convert_failed')));
    }
  }

  function openRoutes(vpn: VpnSummary, candidate: typeof routeCandidate = null) {
    returnToRouteOverlaps = false;
    routeCandidate = candidate;
    selectedVpn = vpn;
  }

  function handleDiagnosticAction(
    action: DestinationDiagnosticAction,
    _result: DestinationDiagnosis
  ) {
    const target = dashboard.vpns.find((item) => item.id === (action.client ?? debugSessionVpn?.id));
    diagnosticsOpen = false;
    if (action.kind === 'open_route_editor' && target && action.route_kind && action.route_value) {
      openRoutes(target, { kind: action.route_kind, value: action.route_value });
    } else if (action.kind === 'apply_routes') {
      applyRoutes();
    } else if (action.kind === 'open_connection' && target) {
      dashboard.focusedVpnId = target.id;
    } else if (action.kind === 'open_routing_setup') {
      setupSingBoxService();
    }
  }

  function clearFocusedVpnOutside(event: MouseEvent) {
    const target = event.target;
    if (
      !(target instanceof Element) ||
      !target.closest('#dashboard') ||
      target.closest('[data-vpn-card], [data-vpn-details], [role="dialog"]')
    ) return;
    dashboard.focusedVpnId = '';
  }

  function refreshApplicationPreferences(reportFailure = true): Promise<void> {
    if (preferencesRequest) return preferencesRequest;
    loadingPreferences = true;
    preferencesRequest = (async () => {
      try {
        preferences = await client.applicationPreferences();
        const previousLocale = document.documentElement.lang;
        const nextLocale = applyLocale(preferences.locale, dashboard.systemInfo?.effective_locale);
        if (previousLocale && previousLocale !== nextLocale) window.location.reload();
      } catch (reason) {
        if (reportFailure) {
          dashboard.failureTitle = t('page_settings_unavailable');
          dashboard.setFailure(userFacingError(reason, t('page_settings_load_failed')), openApplicationSettings);
        }
      } finally {
        loadingPreferences = false;
        preferencesRequest = null;
      }
    })();
    return preferencesRequest;
  }

  async function openApplicationSettings() {
    applicationMenuOpen = false;
    if (!preferences) await refreshApplicationPreferences();
    if (preferences) {
      settingsOpen = true;
    } else {
      dashboard.failureTitle = t('page_settings_unavailable');
      dashboard.setFailure(t('page_settings_load_failed'), openApplicationSettings);
    }
  }

  async function load() {
    dashboard.loading = true;
    dashboard.setFailure('');
    const preferencesRequest = refreshApplicationPreferences(false);
    try {
      const nextSystemInfo = await client.system();
      dashboard.systemInfo = nextSystemInfo;
      if (nextSystemInfo.window_controls.enabled && nextSystemInfo.window_controls.platform) {
        rememberedWindowControls = nextSystemInfo.window_controls;
        window.__TUNNELBOARD_WINDOW_PLATFORM__ = nextSystemInfo.window_controls.platform;
      }
      const [nextPrerequisites, vpnSnapshot, nextDrivers, nextHostTun, nextRouteStatus] = await Promise.all([
        client.prerequisites(),
        client.vpnSnapshot(),
        client.drivers(),
        client.hostTunProvider(),
        client.routeApplyStatus()
      ]);
      dashboard.prerequisites = nextPrerequisites;
      dashboard.vpns = vpnSnapshot.items;
      dashboard.organizationRevision = vpnSnapshot.organization_revision;
      dashboard.containerRuntime = vpnSnapshot.runtime;
      dashboard.drivers = nextDrivers;
      dashboard.hostTun = nextHostTun;
      dashboard.routeApplyStatus = nextRouteStatus;
    } catch (reason) {
      dashboard.failureTitle = t('page_api_unavailable');
      dashboard.setFailure(userFacingError(reason, t('page_open_failed')), load);
    } finally {
      await preferencesRequest;
      if (preferences) {
        const previousLocale = document.documentElement.lang;
        const nextLocale = applyLocale(preferences.locale, dashboard.systemInfo?.effective_locale);
        if (previousLocale && previousLocale !== nextLocale) window.location.reload();
      }
      dashboard.loading = false;
    }
  }

  async function saveApplicationPreferences(nextPreferences: ApplicationPreferences, nextTheme: ThemePreference) {
    savingPreferences = true;
    dashboard.setFailure('');
    try {
      const localeChanged = preferences?.locale !== nextPreferences.locale;
      preferences = await client.updateApplicationPreferences(nextPreferences);
      applyLocale(preferences.locale, dashboard.systemInfo?.effective_locale);
      currentThemePreference = nextTheme;
      applyThemePreference(nextTheme);
      settingsOpen = false;
      if (localeChanged) {
        window.location.reload();
        return;
      }
      dashboard.noticeTitle = t('page_settings_saved');
      dashboard.notice = t('page_settings_saved_description');
    } catch (reason) {
      dashboard.failureTitle = t('page_settings_update_failed');
      dashboard.setFailure(userFacingError(reason, t('page_settings_save_failed')));
    } finally {
      savingPreferences = false;
    }
  }

  function prepareApplicationUninstall() {
    settingsFailure = '';
    confirmAction({
      eyebrow: t('settings_uninstall_title'),
      title: t('settings_uninstall_confirm_title'),
      message: t('settings_uninstall_confirm_description'),
      confirmLabel: t('settings_uninstall_action'),
      danger: true,
      action: () => void performApplicationUninstallPreparation()
    });
  }

  async function performApplicationUninstallPreparation() {
    dashboard.statusRefreshSuspended = true;
    savingPreferences = true;
    dashboard.setFailure('');
    settingsFailure = '';
    try {
      const completed = await statusSync.waitForOperation(
        await client.prepareUninstall(),
        t('settings_uninstall_failed'),
        (message) => {
          settingsFailure = message;
        },
        // Runtime and routing resources were intentionally removed, so the normal
        // post-operation connection refresh would report their absence as a failure.
        false
      );
      if (!completed) {
        dashboard.statusRefreshSuspended = false;
        return;
      }
      dashboard.setFailure('');
      settingsOpen = false;
      dashboard.noticeTitle = t('settings_uninstall_ready_title');
      const platform = dashboard.systemInfo?.window_controls.platform
        ?? (dashboard.systemInfo?.build_target?.startsWith('macos-')
          ? 'macos'
          : dashboard.systemInfo?.build_target?.startsWith('windows-')
            ? 'windows'
            : 'linux');
      dashboard.notice = t(`settings_uninstall_ready_description_${platform}`);
    } catch (reason) {
      dashboard.statusRefreshSuspended = false;
      dashboard.activeOperation = null;
      dashboard.failureTitle = t('settings_uninstall_failed');
      dashboard.setFailure(userFacingError(reason, t('settings_uninstall_failed')));
      settingsFailure = dashboard.failure;
    } finally {
      await refreshApplicationPreferences(false);
      savingPreferences = false;
    }
  }

  async function saveOrganization(vpn: VpnSummary, favorite: boolean, group: string | null) {
    dashboard.organizationBusy = true;
    dashboard.setFailure('');
    try {
      let result = await client.setFavorite(vpn.id, favorite, dashboard.organizationRevision);
      dashboard.organizationRevision = result.revision;
      result = await client.assignGroup(vpn.id, group, dashboard.organizationRevision);
      dashboard.organizationRevision = result.revision;
      vpnToOrganize = null;
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.failureTitle = t('organization_update_failed');
      dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
      await statusSync.refreshVpns();
    } finally {
      dashboard.organizationBusy = false;
    }
  }

  async function toggleFavorite(vpn: VpnSummary) {
    dashboard.organizationBusy = true;
    try {
      const result = await client.setFavorite(vpn.id, !vpn.favorite, dashboard.organizationRevision);
      dashboard.organizationRevision = result.revision;
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.failureTitle = t('organization_update_failed');
      dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
    } finally {
      dashboard.organizationBusy = false;
    }
  }

  async function renameGroup(group: string, replacement: string) {
    dashboard.organizationBusy = true;
    try {
      const result = await client.renameGroup(group, replacement.trim(), dashboard.organizationRevision);
      dashboard.organizationRevision = result.revision;
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.failureTitle = t('organization_update_failed');
      dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
    } finally { dashboard.organizationBusy = false; }
  }

  async function updateGroupMembership(connection: string, group: string | null) {
    dashboard.organizationBusy = true;
    try {
      const result = await client.assignGroup(connection, group, dashboard.organizationRevision);
      dashboard.organizationRevision = result.revision;
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.failureTitle = t('organization_update_failed');
      dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
      await statusSync.refreshVpns();
    } finally { dashboard.organizationBusy = false; }
  }

  function clearGroup(group: string) {
    const count = dashboard.organizationGroups.find((item) => item.name === group)?.count ?? 0;
    confirmAction({
      eyebrow: t('organization_eyebrow'),
      title: t('organization_clear_group'),
      message: t('organization_clear_confirm', { count }),
      confirmLabel: t('organization_clear_group'),
      danger: true,
      action: () => void performClearGroup(group)
    });
  }

  async function performClearGroup(group: string) {
    dashboard.organizationBusy = true;
    try {
      const result = await client.removeGroup(group, dashboard.organizationRevision);
      dashboard.organizationRevision = result.revision;
      await statusSync.refreshVpns();
    } catch (reason) {
      dashboard.failureTitle = t('organization_update_failed');
      dashboard.setFailure(userFacingError(reason, t('organization_update_failed')));
    } finally { dashboard.organizationBusy = false; }
  }

  async function runGroupAction(group: string, action: 'start' | 'stop' | 'restart') {
    if (dashboard.connectionActionsBusy) return;
    try {
      const completed = await statusSync.waitForOperation(
        await client.groupLifecycle(group, action),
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
        dashboard.failureTitle = t('organization_group_action_partial');
        dashboard.setFailure(summary);
      } else if (result) {
        dashboard.noticeTitle = t('organization_group_action_complete');
        dashboard.notice = summary;
      }
    } catch (reason) {
      dashboard.failureTitle = t('organization_group_action_failed');
      dashboard.setFailure(userFacingError(reason, t('organization_group_action_failed')));
    }
  }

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
        dashboard.failureTitle = t('page_sign_in_incomplete');
        // The driver's own reason when it has one — it knows whether the window
        // expired, the credential was refused, or the client stopped.
        dashboard.setFailure(
          (connection.error_code ? formatMessage(`driver.error.${connection.error_code}`) : null) ??
          t('page_sign_in_stopped', { name: connection.name })
        );
      }
    } else if (current.id !== dashboard.visibleChallenge.id) {
      dashboard.hiddenChallenge = null;
      dashboard.presentChallenge(current);
    }
  });

  async function check() {
    dashboard.checking = true;
    dashboard.setFailure('');
    try {
      dashboard.prerequisites = await client.checkPrerequisites();
      const vpnSnapshot = await client.vpnSnapshot();
      dashboard.vpns = vpnSnapshot.items;
      dashboard.organizationRevision = vpnSnapshot.organization_revision;
      dashboard.containerRuntime = vpnSnapshot.runtime;
    } catch (reason) {
      dashboard.failureTitle = t('page_system_check_failed');
      dashboard.setFailure(userFacingError(reason, t('page_health_refresh_failed')), check);
    } finally {
      dashboard.checking = false;
    }
  }

  function confirmAction(next: NonNullable<typeof confirmation>) {
    confirmation = next;
  }

  function acceptConfirmation() {
    const action = confirmation?.action;
    confirmation = null;
    action?.();
  }

  async function applyRoutes(force = false) {
    dashboard.setFailure('');
    try {
      routeReview = await client.routeChangeReview();
      routeReviewForce = force;
    } catch (reason) {
      dashboard.failureTitle = t('page_route_activation_failed');
      dashboard.setFailure(userFacingError(reason, t('route_review_load_failed')));
    }
  }

  async function performRouteApply(force: boolean, review: RouteChangeReview) {
    routeReview = null;
    dashboard.setFailure('');
    dashboard.notice = '';
    dashboard.noticeTitle = t('page_routes_activated');
    try {
      const completed = await statusSync.waitForOperation(
        await client.applyRoutes(review, force),
        t('page_route_activation_failed')
      );
      if (completed) {
        const restarted = Number(completed.result?.restarted_connections ?? 0);
        const partial = completed.result?.reconnection_partial === true;
        const activation = force
          ? t('page_routes_reapplied')
          : t('page_routes_applied');
        dashboard.notice = partial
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
        routeReview = await client.routeChangeReview();
        routeReviewForce = force;
      }
    } catch (reason) {
      dashboard.activeOperation = null;
      dashboard.failureTitle = t('page_route_activation_failed');
      dashboard.setFailure(userFacingError(reason, t('page_routes_apply_failed')));
      try {
        routeReview = await client.routeChangeReview();
        routeReviewForce = force;
      } catch {
        // The regular status refresh remains available when review also fails.
      }
    } finally {
      try {
        dashboard.prerequisites = await client.prerequisites();
      } catch {
        // Preserve the activation result; the next explicit check can retry diagnostics.
      }
    }
  }

  async function routingRevisionRestored() {
    routingHistoryOpen = false;
    dashboard.routeApplyStatus = await client.routeApplyStatus();
    await applyRoutes(false);
  }

  function setupSingBoxService() {
    const action = dashboard.routingServiceState === 'outdated'
      ? 'update'
      : dashboard.routingServiceState === 'failed'
        ? 'repair'
        : dashboard.routingServiceState === 'stopped'
          ? 'start'
          : 'install';
    const authorization = String(dashboard.hostTun?.details.authorization ?? 'unsupported');
    const authorizationMessages: Record<string, MessageId> = {
      macos_administrator: 'page_service_authorization_macos',
      polkit: 'page_service_authorization_linux',
      uac: 'page_service_authorization_windows',
      unsupported: 'page_service_authorization_generic'
    };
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
    confirmAction({
      eyebrow: t('page_host_routing'),
      title: t(titles[action]),
      message: action === 'start'
        ? t('page_routing_start_description')
        : `${t('page_service_install_description')} ${t(authorizationMessages[authorization] ?? authorizationMessages.unsupported)}`,
      confirmLabel: t(actions[action]),
      action: () => void performRoutingServiceSetup()
    });
  }

  async function performRoutingServiceSetup() {
    const updatedService = dashboard.routingServiceUpdateRequired;
    let completed: OperationRecord | null = null;
    dashboard.checking = true;
    dashboard.setFailure('');
    dashboard.notice = '';
    try {
      completed = await statusSync.waitForOperation(
        await client.setupRoutingService(),
        t('page_routing_setup_failed'),
        undefined,
        false
      );
    } catch (reason) {
      dashboard.activeOperation = null;
      dashboard.failureTitle = t('page_routing_setup_failed');
      dashboard.setFailure(userFacingError(reason, t('page_routing_setup_failed')));
    } finally {
      try {
        const refreshedPrerequisites = await statusSync.refreshRoutingState();
        const refreshedServiceState = serviceStateFrom(refreshedPrerequisites);
        if (dashboard.failure && updatedService && refreshedServiceState !== 'outdated') {
          dashboard.failureTitle = t('page_route_activation_failed');
          dashboard.setFailure(t('page_route_activation_failed'));
        } else if (completed && refreshedServiceState !== 'running') {
          dashboard.failureTitle = t('page_routing_setup_failed');
          dashboard.setFailure(t('page_routing_not_active_after_setup'));
        } else if (completed && refreshedServiceState === 'running') {
          const restarted = Number(completed.result?.restarted_connections ?? 0);
          dashboard.noticeTitle = updatedService ? t('page_service_updated') : t('page_routing_ready');
          dashboard.notice = updatedService
            ? t('page_service_updated_description')
            : t('page_routing_ready_description');
          if (restarted > 0) {
            dashboard.notice = formatPlural(
              restarted,
              {
                one: 'page_one_connection_restarted_notice',
                other: 'page_connections_restarted_notice'
              },
              { summary: dashboard.notice }
            );
          }
        }
      } catch (reason) {
        if (!dashboard.failure) {
          dashboard.failureTitle = t('page_status_refresh_failed');
          dashboard.setFailure(userFacingError(
            reason,
            t('page_routing_refresh_failed')
          ), () => statusSync.refreshVpns(true));
        }
      }
      dashboard.checking = false;
    }
  }

  function stopSingBoxService() {
    confirmAction({
      eyebrow: t('page_host_routing'),
      title: t('page_routing_stop_title'),
      message: t('page_routing_stop_description'),
      confirmLabel: t('page_routing_stop_action'),
      danger: true,
      action: () => void performRoutingServiceStop()
    });
  }

  async function performRoutingServiceStop() {
    dashboard.checking = true;
    dashboard.setFailure('');
    try {
      await statusSync.waitForOperation(
        await client.stopRoutingService(),
        t('page_routing_stop_failed')
      );
    } catch (reason) {
      dashboard.activeOperation = null;
      dashboard.failureTitle = t('page_routing_stop_failed');
      dashboard.setFailure(userFacingError(reason, t('page_routing_stop_failed')));
    } finally {
      try {
        dashboard.prerequisites = await client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      dashboard.checking = false;
    }
  }

  function uninstallSingBoxService() {
    confirmAction({
      eyebrow: t('removal_eyebrow'),
      title: t('page_service_remove_title'),
      message: t('page_service_remove_description'),
      confirmLabel: t('page_service_remove_action'),
      danger: true,
      action: () => void performRoutingServiceUninstall()
    });
  }

  async function performRoutingServiceUninstall() {
    dashboard.checking = true;
    dashboard.setFailure('');
    try {
      await statusSync.waitForOperation(
        await client.uninstallRoutingService(),
        t('page_service_remove_failed')
      );
    } catch (reason) {
      dashboard.activeOperation = null;
      dashboard.failureTitle = t('page_service_remove_failed');
      dashboard.setFailure(userFacingError(reason, t('page_service_remove_failed')));
    } finally {
      try {
        dashboard.prerequisites = await client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      dashboard.checking = false;
    }
  }

  async function routeSaved() {
    const selectedId = selectedVpn?.id;
    [dashboard.vpns, dashboard.routeApplyStatus, dashboard.prerequisites] = await Promise.all([
      client.vpns(),
      client.routeApplyStatus(),
      client.prerequisites()
    ]);
    selectedVpn = dashboard.vpns.find((vpn) => vpn.id === selectedId) ?? null;
  }

  function editOverlappingRoutes(vpn: VpnSummary) {
    returnToRouteOverlaps = true;
    routeOverlapDialogOpen = false;
    selectedVpn = vpn;
  }

  function closeRouteDialog() {
    selectedVpn = null;
    routeCandidate = null;
    if (returnToRouteOverlaps) {
      returnToRouteOverlaps = false;
      routeOverlapDialogOpen = true;
    }
  }

  function applyRoutesFromOverlapDialog() {
    routeOverlapDialogOpen = false;
    applyRoutes(!dashboard.hasPendingRoutes);
  }

  async function vpnCreated(_name: string) {
    await load();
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

  async function runAction(
    vpn: VpnSummary,
    action: 'start' | 'stop' | 'restart' | 'remove-container'
  ) {
    if (dashboard.vpnActionBusy(vpn.id)) return;
    if (action === 'remove-container') {
      confirmAction({
        eyebrow: t('page_disposable_container'),
        title: t('page_container_delete_title', { name: vpn.name }),
        message: t('page_container_delete_description'),
        confirmLabel: t('card_delete_container'),
        danger: true,
        action: () => void performVpnAction(vpn, action)
      });
      return;
    }
    await performVpnAction(vpn, action);
  }

  async function performVpnAction(
    vpn: VpnSummary,
    action: 'start' | 'stop' | 'restart' | 'remove-container'
  ) {
    if (dashboard.vpnActionBusy(vpn.id)) return;
    dashboard.pendingVpnActions = { ...dashboard.pendingVpnActions, [vpn.id]: true };
    dashboard.setFailure('');
    try {
      await statusSync.waitForVpnOperation(
        vpn.id,
        await client.lifecycle(vpn.id, action),
        actionFailureTitle(vpn, action)
      );
    } catch (reason) {
      dashboard.failureTitle = actionFailureTitle(vpn, action);
      dashboard.setFailure(userFacingError(reason, t('page_container_action_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = dashboard.pendingVpnActions;
      dashboard.pendingVpnActions = remaining;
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
  async function cancelConnection(vpn: VpnSummary) {
    if (dashboard.cancellingVpns[vpn.id]) return;
    dashboard.cancellingVpns = { ...dashboard.cancellingVpns, [vpn.id]: true };
    const interrupted = Boolean(dashboard.vpnOperations[vpn.id]);
    if (interrupted) {
      dashboard.interruptedVpnOperations = { ...dashboard.interruptedVpnOperations, [vpn.id]: true };
    }
    dashboard.setFailure('');
    try {
      const pending = pendingOperatorSignIn(vpn);
      if (pending) {
        await client.cancelAuth(vpn.id, pending.id);
        if (dashboard.visibleChallenge?.id === pending.id) dashboard.presentChallenge(null);
      } else {
        let operation = await client.lifecycle(vpn.id, 'stop');
        while (operation.status !== 'succeeded' && operation.status !== 'failed') {
          await new Promise((resolve) => setTimeout(resolve, 650));
          operation = await client.operation(operation.id);
        }
        if (operation.status === 'failed') {
          dashboard.failureTitle = actionFailureTitle(vpn, 'stop');
          dashboard.setFailure(formatMessage(operation.error_code, operation.error_arguments));
        }
      }
      await statusSync.refreshVpns();
    } catch (reason) {
      if (interrupted) {
        const { [vpn.id]: _restored, ...remaining } = dashboard.interruptedVpnOperations;
        dashboard.interruptedVpnOperations = remaining;
      }
      dashboard.failureTitle = actionFailureTitle(vpn, 'stop');
      dashboard.setFailure(userFacingError(reason, t('sign_in_cancel_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = dashboard.cancellingVpns;
      dashboard.cancellingVpns = remaining;
    }
  }

  async function removeVpn(vpn: VpnSummary, confirmation: string) {
    if (dashboard.vpnActionBusy(vpn.id)) return;
    dashboard.pendingVpnActions = { ...dashboard.pendingVpnActions, [vpn.id]: true };
    dashboard.setFailure('');
    try {
      const operation = await client.removeVpn(vpn.id, confirmation);
      vpnToRemove = null;
      await statusSync.waitForVpnOperation(
        vpn.id,
        operation,
        t('page_vpn_removal_failed', { name: vpn.name })
      );
    } catch (reason) {
      dashboard.failureTitle = t('page_vpn_removal_failed', { name: vpn.name });
      dashboard.setFailure(userFacingError(reason, t('page_connection_remove_failed')));
    } finally {
      const { [vpn.id]: _finished, ...remaining } = dashboard.pendingVpnActions;
      dashboard.pendingVpnActions = remaining;
      try {
        dashboard.prerequisites = await client.prerequisites();
      } catch (reason) {
        if (!dashboard.failure) {
          dashboard.failureTitle = t('page_troubleshooting_refresh_failed');
          dashboard.setFailure(userFacingError(reason, t('page_troubleshooting_refresh_description')), () => statusSync.refreshVpns(true));
        }
      }
    }
  }

  async function configurationSaved() {
    vpnToConfigure = null;
    await statusSync.refreshVpns();
  }

  onMount(() => {
    dashboard.restoreOrganizationGroups();
    void load();
    document.addEventListener('click', openDesktopLink);
    document.addEventListener('click', closeDropdownMenus);
    const openTrayConnection = (event: Event) => {
      const name = (event as CustomEvent<unknown>).detail;
      if (typeof name === 'string') {
        dashboard.activeTab = 'connections';
        dashboard.focusedVpnId = name;
      }
    };
    window.addEventListener('tunnelboard:open-connection', openTrayConnection);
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
    const stopStatusSync = statusSync.start({ wizardOpen: () => showWizard });
    return () => {
      stopStatusSync();
      if (uptimeTimer !== null) window.clearInterval(uptimeTimer);
      document.removeEventListener('visibilitychange', syncUptimeClock);
      document.removeEventListener('click', openDesktopLink);
      document.removeEventListener('click', closeDropdownMenus);
      window.removeEventListener('tunnelboard:open-connection', openTrayConnection);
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
    <div
      class="workspace-bar"
      use:windowDragRegion={Boolean(windowControls)}
      class:desktop-window={Boolean(windowControls)}
      class:right-window-controls={Boolean(windowControls && windowControls.platform !== 'macos')}
    >
      {#if windowControls?.platform === 'macos'}
        <WindowControls platform={windowControls.platform} onaction={controlDesktopWindow} />
      {/if}
      <div class="brand"><img src="./favicon-32.png" alt="" /><span>{t('app_name')}</span></div>
      <div class="tabs" aria-label={t('page_workspace')} role="tablist">
        <button role="tab" aria-selected={dashboard.activeTab === 'connections'} class:active={dashboard.activeTab === 'connections'} onclick={() => (dashboard.activeTab = 'connections')}>{t('page_connections')}{#if dashboard.unavailableServiceCount > 0}<span class="attention" aria-label={t('services_unavailable_count', { count: dashboard.unavailableServiceCount })}>{dashboard.unavailableServiceCount}</span>{/if}</button>
        <button role="tab" aria-selected={dashboard.activeTab === 'troubleshooting'} class:active={dashboard.activeTab === 'troubleshooting'} onclick={() => (dashboard.activeTab = 'troubleshooting')}>
          {t('page_troubleshooting')}
          {#if dashboard.attentionCount > 0}<span class="attention" aria-label={t('page_attention_count', { count: dashboard.attentionCount })}>{dashboard.attentionCount}</span>{/if}
        </button>
      </div>
      <div class="window-drag-region" aria-hidden="true"></div>
      <div class="workspace-actions">
        {#if dashboard.activeTab === 'connections'}
          {#if dashboard.hasPendingRoutes}
            <button
              class="button top-route-action"
              disabled={dashboard.connectionActionsBusy || !dashboard.singBoxServiceReady}
              title={!dashboard.singBoxServiceReady ? t('routing_must_run_apply') : undefined}
              onclick={() => applyRoutes(false)}
            ><RouteIcon size={15} /> <span>{t('page_apply_route_changes')}</span></button>
          {/if}
          <button
            class="button add-connection"
            disabled={!dashboard.containerRuntimeReady || dashboard.connectionActionsBusy}
            title={!dashboard.containerRuntimeReady ? t('error_runtime_unavailable') : undefined}
            onclick={() => (showWizard = true)}
          ><Plus size={15} /> <span>{t('wizard_title')}</span></button>
        {/if}
        <details
          class="application-menu"
          open={applicationMenuOpen}
          ontoggle={(event) => (applicationMenuOpen = event.currentTarget.open)}
        >
          <summary aria-label={t('page_menu_open')} title={t('page_menu_title')}>
            <Settings size={17} />
          </summary>
          <div class="application-menu-popover">
            <button
              disabled={dashboard.connectionActionsBusy || !dashboard.singBoxServiceReady}
              title={!dashboard.singBoxServiceReady ? t('page_routing_must_run_reapply') : undefined}
              onclick={() => { applicationMenuOpen = false; void applyRoutes(true); }}
            ><span class="menu-label"><RefreshCw size={15} /> {t('page_reapply_action')}</span></button>
            <button onclick={() => { applicationMenuOpen = false; routingHistoryOpen = true; }}><span class="menu-label"><RouteIcon size={15} /> {t('route_history_title')}</span></button>
            <button
              onclick={() => { applicationMenuOpen = false; dashboard.activeTab = 'troubleshooting'; }}
            ><span class="menu-label"><Wrench size={15} /> {t('page_routing_setup_action')}</span></button>
            <button
              aria-busy={loadingPreferences}
              onclick={openApplicationSettings}
            ><span class="menu-label"><Settings size={15} /> {t('settings_title')}</span></button>
            <div class="menu-separator"></div>
            <button disabled={dashboard.vpns.length === 0 || dashboard.connectionActionsBusy} onclick={() => { applicationMenuOpen = false; transferMode = 'export'; }}><span class="menu-label"><Download size={15} /> {t('transfer_export_title')}</span></button>
            <button disabled={dashboard.connectionActionsBusy} onclick={() => { applicationMenuOpen = false; transferMode = 'import'; }}><span class="menu-label"><Upload size={15} /> {t('transfer_import_title')}</span></button>
            <div class="menu-separator"></div>
            <button disabled title={t('page_updates_future')}><span class="menu-label"><RefreshCw size={15} /> {t('page_check_updates')}</span></button>
            <button onclick={() => { applicationMenuOpen = false; aboutOpen = true; }}><span class="menu-label"><Info size={15} /> {t('about_title')}</span></button>
          </div>
        </details>
      </div>
      {#if windowControls?.platform === 'windows' || windowControls?.platform === 'linux'}
        <WindowControls platform={windowControls.platform} onaction={controlDesktopWindow} />
      {/if}
    </div>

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
            <button class="button secondary" onclick={() => dashboard.setFailure('')}>{t('common_dismiss')}</button>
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
              <p>{t('page_runtime_unavailable_description')}</p>
            </div>
            <button class="button secondary" disabled={dashboard.refreshingVpns} onclick={() => statusSync.refreshVpns(true)}>
              {t('prerequisite_check_again')}
            </button>
          </div>
        {/if}
        {#if dashboard.hostTun && !dashboard.hostTun.intercepts_host_applications}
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
            <div class="connections-workspace">
              <section class="connection-list" aria-label={t('page_connection_summary')}>
                <div class="overview">
                  <p>
                    <span class:warning={dashboard.attentionVpns.length > 0}>
                      {dashboard.attentionVpns.length === 0
                        ? t(dashboard.runningVpns.length === 0 ? 'page_no_active_connections' : 'page_no_attention')
                        : t(dashboard.attentionVpns.length === 1 ? 'page_attention_one' : 'page_attention_other', { count: dashboard.attentionVpns.length })}
                    </span>
                    {#if dashboard.hasPendingRoutes}
                      {t('page_pending_routes')}
                    {/if}
                  </p>
                  <div class="overview-actions">
                    {#if dashboard.latestVpnUpdate}<small>{t('page_updated_at', { time: formatTime(dashboard.latestVpnUpdate) })}</small>{/if}
                  </div>
                  {#if dashboard.hasPendingRoutes && !dashboard.singBoxServiceReady}
                    <div class="route-guidance">
                      {dashboard.pendingRouteGuidance.message}
                      <button onclick={() => (dashboard.activeTab = 'troubleshooting')}>{dashboard.pendingRouteGuidance.action}</button>
                    </div>
                  {/if}
                </div>

                <div class="organization-toolbar">
                  <label class="search-field">
                    <Search size={15} />
                    <span class="sr-only">{t('organization_search')}</span>
                    <input bind:value={dashboard.searchQuery} type="search" placeholder={t('organization_search_placeholder')} />
                    {#if dashboard.searchQuery}<button aria-label={t('organization_clear_search')} onclick={() => (dashboard.searchQuery = '')}><X size={14} /></button>{/if}
                  </label>
                  <div class="organization-toolbar-actions">
                    <div class="status-filters" role="group" aria-label={t('organization_status_filter')}>
                      {#each statusFilters as filter}
                        <button class:active={dashboard.statusFilter === filter.key} aria-pressed={dashboard.statusFilter === filter.key} onclick={() => (dashboard.statusFilter = filter.key)}>{t(filter.label)}</button>
                      {/each}
                    </div>
                    <button class="manage-groups" aria-haspopup="dialog" onclick={() => (groupManagerOpen = true)}><FolderCog size={14} /> <span>{t('organization_manage_groups')}</span></button>
                  </div>
                </div>

                <div class="groups">
                  {#if dashboard.searchQuery.trim()}
                    <p class="result-count" aria-live="polite">{t('organization_result_count', { count: searchMatches.length })}</p>
                    {#if searchMatches.length}
                      <section class="connection-group search-results" aria-labelledby="search-results-heading">
                        <h2 id="search-results-heading">{t('organization_search_results')}</h2>
                        <div class="rows">
                          {#each searchMatches as match (match.vpn.id)}
                            <div class="search-result">
                              {#if match.matchedBy}<small>{t('organization_matched_by', { value: match.matchedBy })}</small>{/if}
                              <VpnCard
                                vpn={match.vpn}
                                now={dashboard.uptimeNow}
                                selected={dashboard.focusedVpn?.id === match.vpn.id}
                                runtimeAvailable={dashboard.containerRuntimeReady}
                                busy={dashboard.vpnActionBusy(match.vpn.id) || dashboard.organizationBusy}
                                cancelling={Boolean(dashboard.cancellingVpns[match.vpn.id])}
                                onselect={(item) => (dashboard.focusedVpnId = item.id)}
                                onroutes={openRoutes}
                                onlogs={(item) => { logVpnName = item.id; logReason = ''; }}
                                ondebug={openDiagnostics}
                                onaction={runAction}
                                onconfigure={(item) => (vpnToConfigure = item)}
                                onorganize={(item) => (vpnToOrganize = item)}
                                onsetup={(item) => (resourceSetupVpn = item)}
                                onfavorite={toggleFavorite}
                                onremove={(item) => (vpnToRemove = item)}
                                onsignin={(item) => { dashboard.hiddenChallenge = null; dashboard.presentChallenge(item.challenge); }}
                                oncancel={cancelConnection}
                              />
                            </div>
                          {/each}
                        </div>
                      </section>
                    {:else}<p class="empty-search">{t('organization_no_results')}</p>{/if}
                  {:else}
                  {#each organizedVpnGroups as group (group.key)}
                    {#if group.items.length || group.key.startsWith('group:')}
                      <section
                        class="connection-group card-group"
                        class:favorite-group={group.key === 'favorites'}
                        class:ungrouped={group.key === 'ungrouped'}
                        aria-labelledby={`group-${group.key}`}
                      >
                        <h2 class:open={!dashboard.collapsedOrganizationGroups[group.key]}>
                          <button
                            class="group-toggle"
                            aria-expanded={!dashboard.collapsedOrganizationGroups[group.key]}
                            aria-controls={group.items.length ? `rows-${group.key}` : undefined}
                            onclick={() => dashboard.toggleOrganizationGroup(group.key)}
                          >
                            <span class="group-chevron" aria-hidden="true">
                              {#if !dashboard.collapsedOrganizationGroups[group.key]}<ChevronDown size={15} />{:else}<ChevronRight size={15} />{/if}
                            </span>
                            <span class="group-icon" aria-hidden="true">
                              {#if group.key === 'favorites'}
                                <Star size={15} fill="currentColor" />
                              {:else if group.key === 'ungrouped'}
                                <Inbox size={15} />
                              {:else}
                                <Folder size={15} fill="currentColor" />
                              {/if}
                            </span>
                            <span class="group-name" id={`group-${group.key}`}>{group.key === 'favorites' ? t('organization_favorites') : group.key === 'ungrouped' ? t('organization_ungrouped') : group.label}</span>
                            <span class="group-count">{group.items.length === group.members.length ? group.items.length : t('organization_group_count_filtered', { visible: group.items.length, total: group.members.length })}</span>
                          </button>
                          {#if group.key.startsWith('group:') && (countsFor(group.key).start || countsFor(group.key).stop || countsFor(group.key).restart)}
                            <span class="group-actions" role="group" aria-label={t('organization_group_actions', { group: group.label })}>
                              {#if countsFor(group.key).start}
                                <button class="start" aria-label={t('organization_group_start_available', { group: group.label, count: countsFor(group.key).start })} title={t('organization_group_start_available', { group: group.label, count: countsFor(group.key).start })} disabled={!dashboard.containerRuntimeReady || dashboard.connectionActionsBusy} onclick={() => runGroupAction(group.label, 'start')}><Play size={13} /><span>{t('card_start')}</span><small>{countsFor(group.key).start}</small></button>
                              {/if}
                              {#if countsFor(group.key).stop}
                                <button aria-label={t('organization_group_stop_available', { group: group.label, count: countsFor(group.key).stop })} title={t('organization_group_stop_available', { group: group.label, count: countsFor(group.key).stop })} disabled={!dashboard.containerRuntimeReady || dashboard.connectionActionsBusy} onclick={() => runGroupAction(group.label, 'stop')}><Square size={12} /><span>{t('card_stop')}</span><small>{countsFor(group.key).stop}</small></button>
                              {/if}
                              {#if countsFor(group.key).restart}
                                <button aria-label={t('organization_group_restart_available', { group: group.label, count: countsFor(group.key).restart })} title={t('organization_group_restart_available', { group: group.label, count: countsFor(group.key).restart })} disabled={!dashboard.containerRuntimeReady || dashboard.connectionActionsBusy} onclick={() => runGroupAction(group.label, 'restart')}><RotateCw size={13} /><span>{t('card_restart')}</span><small>{countsFor(group.key).restart}</small></button>
                              {/if}
                            </span>
                          {/if}
                        </h2>
                        {#if !dashboard.collapsedOrganizationGroups[group.key] && group.items.length}
                          <div class="rows" id={`rows-${group.key}`}>
                            {#each group.items as vpn (vpn.id)}
                              <VpnCard
                                {vpn}
                                now={dashboard.uptimeNow}
                                selected={dashboard.focusedVpn?.id === vpn.id}
                                runtimeAvailable={dashboard.containerRuntimeReady}
                                busy={dashboard.vpnActionBusy(vpn.id) || dashboard.organizationBusy}
                                cancelling={Boolean(dashboard.cancellingVpns[vpn.id])}
                                onselect={(item) => (dashboard.focusedVpnId = item.id)}
                                onroutes={openRoutes}
                                onlogs={(item) => { logVpnName = item.id; logReason = ''; }}
                                ondebug={openDiagnostics}
                                onaction={runAction}
                                onconfigure={(item) => (vpnToConfigure = item)}
                                onorganize={(item) => (vpnToOrganize = item)}
                                onsetup={(item) => (resourceSetupVpn = item)}
                                onfavorite={toggleFavorite}
                                onremove={(item) => (vpnToRemove = item)}
                                onsignin={(item) => { dashboard.hiddenChallenge = null; dashboard.presentChallenge(item.challenge); }}
                                oncancel={cancelConnection}
                              />
                            {/each}
                          </div>
                        {/if}
                      </section>
                    {/if}
                  {/each}
                  {/if}
                </div>
              </section>

              {#if dashboard.focusedVpn}
                <VpnDetailsPanel
                  vpn={dashboard.focusedVpn}
                  now={dashboard.uptimeNow}
                  runtimeAvailable={dashboard.containerRuntimeReady}
                  busy={dashboard.vpnActionBusy(dashboard.focusedVpn.id)}
                  onroutes={openRoutes}
                  onlogs={(item) => { logVpnName = item.id; logReason = ''; }}
                  ondebug={openDiagnostics}
                  onconfigure={(item) => (vpnToConfigure = item)}
                  onorganize={(item) => (vpnToOrganize = item)}
                  onsetup={(item) => (resourceSetupVpn = item)}
                  onremove={(item) => (vpnToRemove = item)}
                  onservicesave={saveFavoriteService}
                  onserviceremove={removeFavoriteService}
                  onservicetest={testFavoriteService}
                  onserviceaction={runFavoriteServiceAction}
                  onservicediagnose={diagnoseFavoriteService}
                  onlegacyconvert={convertLegacyServices}
                  onclose={() => (dashboard.focusedVpnId = '')}
                />
              {/if}
            </div>
          {:else}
            <div class="empty-state">
              <div class="empty-mark"><Network size={25} /></div>
              <h3>{t('page_empty_title')}</h3>
              <p>{t('page_empty_description')}</p>
              <button class="button" disabled={dashboard.connectionActionsBusy} onclick={() => (showWizard = true)}>{t('page_add_first')}</button>
            </div>
          {/if}
        {:else if dashboard.prerequisites}
          <div id="troubleshooting" role="tabpanel">
            <PrerequisitePanel
              report={dashboard.prerequisites}
              provider={dashboard.hostTun}
              busy={dashboard.checking || dashboard.connectionActionsBusy}
              checking={dashboard.checking}
              oncheck={check}
              onsetup={setupSingBoxService}
              onstop={stopSingBoxService}
              onuninstall={uninstallSingBoxService}
              onlogs={() => (showServiceLogs = true)}
              onoverlaps={() => (routeOverlapDialogOpen = true)}
            />
          </div>
        {/if}
      {/if}
    </div>
  </main>
</div>

{#if routeReview}
  <RouteChangeReviewDialog
    review={routeReview}
    force={routeReviewForce}
    busy={dashboard.connectionActionsBusy}
    onclose={() => (routeReview = null)}
    onconfirm={() => performRouteApply(routeReviewForce, routeReview!)}
    onhistory={() => { routeReview = null; routingHistoryOpen = true; }}
  />
{/if}

{#if routingHistoryOpen}
  <RoutingHistoryDialog
    {client}
    onclose={() => (routingHistoryOpen = false)}
    onrestored={routingRevisionRestored}
  />
{/if}

{#if selectedVpn}
  <RouteDialog
    vpn={selectedVpn}
    vpns={dashboard.vpns}
    localNetworks={dashboard.localNetworks}
    {client}
    initialRoute={routeCandidate}
    onclose={closeRouteDialog}
    onsaved={routeSaved}
  />
{/if}

{#if routeOverlapDialogOpen}
  <RouteOverlapDialog
    overlaps={dashboard.routeOverlaps}
    vpns={dashboard.vpns}
    busy={dashboard.connectionActionsBusy}
    canApply={dashboard.singBoxServiceReady}
    onclose={() => (routeOverlapDialogOpen = false)}
    onedit={editOverlappingRoutes}
    onapply={applyRoutesFromOverlapDialog}
  />
{/if}

{#if debugSessionVpn}
  {#key debugSessionVpn.id}
    <DiagnosticsDialog
      vpn={debugSessionVpn}
      {client}
      open={diagnosticsOpen}
      initialDestination={diagnosticPrefill?.destination ?? ''}
      initialPort={diagnosticPrefill?.port ?? null}
      onclose={() => (diagnosticsOpen = false)}
      onaction={handleDiagnosticAction}
    />
  {/key}
{/if}

{#if vpnToRemove}
  <RemoveVpnDialog
    vpn={vpnToRemove}
    busy={dashboard.vpnActionBusy(vpnToRemove.id)}
    onclose={() => (vpnToRemove = null)}
    onconfirm={removeVpn}
  />
{/if}

{#if vpnToOrganize}
  <ConnectionOrganizationDialog
    vpn={vpnToOrganize}
    groups={dashboard.organizationGroups.map((group) => group.name)}
    busy={dashboard.organizationBusy}
    onclose={() => (vpnToOrganize = null)}
    onsave={(favorite, group) => vpnToOrganize && saveOrganization(vpnToOrganize, favorite, group)}
  />
{/if}

{#if groupManagerOpen}
  <ConnectionGroupManager
    groups={dashboard.organizationGroups}
    connections={dashboard.vpns}
    busy={dashboard.organizationBusy || dashboard.connectionActionsBusy || Boolean(confirmation)}
    onclose={() => (groupManagerOpen = false)}
    onrename={renameGroup}
    onremove={clearGroup}
    onmembership={updateGroupMembership}
  />
{/if}

{#if vpnToConfigure}
  {@const configurationDriver = dashboard.drivers.find((driver) => driver.kind === vpnToConfigure?.driver)}
  {#if configurationDriver}
    <ConnectionSettingsDialog
      vpn={vpnToConfigure}
      driver={configurationDriver}
      {client}
      onclose={() => (vpnToConfigure = null)}
      onsaved={configurationSaved}
    />
  {/if}
{/if}

{#if showServiceLogs}
  <ServiceLogsDialog {client} onclose={() => (showServiceLogs = false)} />
{/if}

{#if logVpnName}
  <ComposeLogsDialog
    vpnName={logVpnName}
    {client}
    reason={logReason}
    onclose={() => {
      logVpnName = '';
      logReason = '';
    }}
  />
{/if}

<style>
  .operation-banners { position: fixed; right: 1.2rem; bottom: 1.2rem; z-index: 70; display: grid; gap: 0.55rem; width: min(24rem, calc(100vw - 2.4rem)); }
  .banner.provider { border-color: color-mix(in srgb, var(--warn) 35%, transparent); background: color-mix(in srgb, var(--warn) 6%, transparent); }
  .banner.provider strong { color: var(--warn); }
  .banner.runtime { border-color: var(--line2); background: var(--sunk); }
  .banner.runtime strong { color: var(--acc); }
  .banner.success { border-color: color-mix(in srgb, var(--ok) 35%, transparent); background: color-mix(in srgb, var(--ok) 6%, transparent); }
  .banner.success strong { color: var(--ok); }
  .connections-workspace { display: flex; min-height: calc(100vh - 3.75rem); align-items: stretch; }
  .connection-list { min-width: 0; flex: 1; padding: 1.625rem 1.625rem 1.875rem; }
  .organization-toolbar { display: grid; grid-template-columns: minmax(18rem, 1fr) auto; align-items: stretch; gap: .65rem; min-height: 3.45rem; margin: 1rem 0 1.25rem; padding: .42rem; border: 1px solid var(--line); border-radius: 14px; background: var(--sunk); box-shadow: 0 1px 2px color-mix(in srgb, var(--ink) 4%, transparent); }
  .search-field { display: flex; width: 100%; min-width: 0; min-height: 2.55rem; align-items: center; gap: .55rem; padding: .3rem .42rem .3rem .72rem; border: 1px solid var(--line); border-radius: 10px; color: var(--ink3); background: var(--card); transition: border-color .15s ease, box-shadow .15s ease, color .15s ease; }
  .search-field:focus-within { border-color: color-mix(in srgb, var(--acc) 58%, var(--line)); color: var(--acc); box-shadow: 0 0 0 3px var(--acc-soft); }
  .search-field input { min-width: 0; min-height: 1.7rem; flex: 1; padding: 0; border: 0; outline: 0; color: var(--ink); background: transparent; box-shadow: none; }
  .search-field input::-webkit-search-cancel-button { display: none; }
  .search-field input::placeholder { color: var(--ink3); opacity: .9; }
  .search-field button { display: grid; width: 1.75rem; height: 1.75rem; flex: 0 0 auto; padding: 0; border: 0; border-radius: 7px; place-items: center; color: var(--ink3); background: transparent; transition: color .15s ease, background .15s ease; }
  .search-field button:hover { color: var(--ink); background: var(--sunk); }
  .search-field button:focus-visible { outline: 2px solid var(--acc); outline-offset: 1px; }
  .organization-toolbar-actions { display: flex; min-width: 0; align-items: stretch; justify-content: flex-end; gap: .65rem; }
  .status-filters { display: flex; min-height: 2.55rem; flex: 0 0 auto; align-items: center; gap: .18rem; padding: .22rem; border: 1px solid var(--line); border-radius: 10px; background: var(--card); }
  .status-filters button { min-width: 3.55rem; min-height: 2rem; padding: .35rem .66rem; border: 0; border-radius: 7px; color: var(--ink2); background: transparent; font-size: .76rem; font-weight: 500; transition: color .15s ease, background .15s ease, box-shadow .15s ease; }
  .status-filters button:hover:not(.active) { color: var(--ink); background: var(--sunk); }
  .status-filters button.active { color: var(--acc); background: var(--acc-soft); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--acc) 18%, transparent); }
  .status-filters button:focus-visible { outline: 2px solid var(--acc); outline-offset: 1px; }
  .manage-groups { display: inline-flex; min-height: 2.55rem; flex: 0 0 auto; align-items: center; justify-content: center; gap: .48rem; padding: .4rem .82rem; border: 1px solid var(--line); border-radius: 10px; color: var(--ink2); background: var(--card); font-size: .76rem; font-weight: 500; white-space: nowrap; transition: border-color .15s ease, color .15s ease, background .15s ease, box-shadow .15s ease; }
  .manage-groups:hover { border-color: color-mix(in srgb, var(--acc) 38%, var(--line)); color: var(--acc); background: var(--acc-soft); }
  .manage-groups:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .connection-group h2 { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: .75rem; }
  .connection-group.card-group { overflow: hidden; border: 1px solid var(--line); border-radius: 14px; background: color-mix(in srgb, var(--card) 78%, transparent); box-shadow: 0 1px 2px color-mix(in srgb, var(--ink) 5%, transparent); }
  .connection-group.card-group:has(:global(.settings-menu[open])) { position: relative; z-index: 10; overflow: visible; }
  .connection-group.card-group > h2 { margin: 0; padding: .42rem; background: color-mix(in srgb, var(--sunk) 72%, transparent); }
  .connection-group.card-group > h2.open { border-bottom: 1px solid var(--line); }
  .connection-group.card-group > .rows { padding: .35rem .42rem .42rem; }
  .group-actions { display: inline-flex; flex: 0 0 auto; align-items: center; gap: .28rem; padding-left: .42rem; border-left: 1px solid var(--line); }
  .connection-group > h2 .group-actions button { display: inline-flex; min-width: 2.1rem; min-height: 2rem; align-items: center; justify-content: center; gap: .35rem; margin: 0; padding: .32rem .55rem; border: 1px solid transparent; border-radius: 8px; color: var(--ink2); background: transparent; font-size: .72rem; font-weight: 500; white-space: nowrap; transition: border-color .15s ease, color .15s ease, background .15s ease; }
  .connection-group > h2 .group-actions button.start { color: var(--acc); background: var(--acc-soft); }
  .connection-group > h2 .group-actions button:hover:not(:disabled) { border-color: var(--line2); color: var(--ink); background: var(--card); }
  .connection-group > h2 .group-actions button:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .connection-group > h2 .group-actions button:disabled { opacity: .45; }
  .connection-group > h2 .group-actions small { display: inline-grid; min-width: 1rem; height: 1rem; padding: 0 .2rem; place-items: center; border-radius: 999px; color: var(--ink3); background: color-mix(in srgb, var(--ink) 8%, transparent); font-size: .62rem; line-height: 1; }
  .result-count, .empty-search { color: var(--ink3); font-size: .8rem; }
  .search-result > small { display: block; margin: .15rem .85rem 0; color: var(--acc); font-size: .72rem; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  .overview > p { max-width: 42rem; margin: 0; color: var(--ink); font-size: 1.18rem; line-height: 1.75rem; letter-spacing: -0.01em; text-wrap: pretty; }
  .overview > p span.warning { color: var(--warn); }
  .overview-actions { display: flex; align-items: center; gap: 0.85rem; margin-top: 0.75rem; }
  .overview-actions small { color: var(--ink3); font-size: 0.76rem; }
  .top-route-action { min-height: 2rem; padding: 0.4rem 0.95rem; color: var(--paper); background: var(--ok); font-size: 0.84rem; }
  .route-guidance button { padding: 0; border: 0; color: var(--ink2); background: transparent; font-size: 0.8rem; }
  .route-guidance button:hover { color: var(--ink); }
  .route-guidance { display: flex; align-items: center; gap: 0.5rem; margin-top: 0.65rem; color: var(--warn); font-size: 0.76rem; }
  .route-guidance button { color: var(--acc); }
  .groups { margin-top: 1.3rem; }
  .connection-group + .connection-group { margin-top: 1.25rem; }
  .connection-group > h2 { margin: 0 0 0.5rem; color: var(--ink3); font-size: 0.78rem; font-weight: 500; letter-spacing: 0; }
  .connection-group > h2 > .group-toggle { display: flex; width: 100%; min-width: 0; min-height: 2.2rem; align-items: center; gap: .5rem; margin: 0; padding: .28rem .42rem; overflow: hidden; border: 0; border-radius: 9px; color: var(--ink); background: transparent; font: inherit; text-align: left; white-space: nowrap; cursor: pointer; }
  .connection-group > h2 > .group-toggle:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .group-chevron { display: grid; flex: 0 0 auto; place-items: center; color: var(--ink3); }
  .group-icon { display: grid; width: 1.85rem; height: 1.85rem; flex: 0 0 auto; place-items: center; border-radius: 8px; color: var(--acc); background: var(--acc-soft); }
  .group-icon :global(svg) { fill-opacity: .16; }
  .favorite-group .group-icon { color: var(--warn); background: color-mix(in srgb, var(--warn) 11%, transparent); }
  .ungrouped .group-icon { color: var(--ink3); background: color-mix(in srgb, var(--ink) 7%, transparent); }
  .group-name { min-width: 0; overflow: hidden; font-size: .84rem; font-weight: 600; letter-spacing: -.005em; text-overflow: ellipsis; }
  .group-count { display: inline-grid; min-width: 1.45rem; height: 1.35rem; padding: 0 .38rem; place-items: center; border: 1px solid var(--line); border-radius: 999px; color: var(--ink2); background: var(--card); font-size: .68rem; font-weight: 600; }
  .rows { display: flex; flex-direction: column; gap: 2px; }
  .application-menu { position: relative; }
  .application-menu summary { display: grid; width: 2rem; height: 2rem; place-items: center; border: 0; border-radius: 8px; color: var(--ink); background: transparent; cursor: pointer; list-style: none; }
  .application-menu summary::-webkit-details-marker { display: none; }
  .application-menu summary:hover, .application-menu[open] summary { color: var(--ink); background: var(--sunk); }
  .application-menu summary:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .application-menu-popover { position: absolute; top: calc(100% + 0.55rem); right: 0; z-index: 20; display: grid; width: 15.75rem; padding: 0.375rem; border-radius: 12px; background: var(--card); box-shadow: 0 0 0 1px var(--line), 0 16px 44px rgba(20, 22, 25, 0.2); }
  .application-menu-popover button { display: flex; min-height: 2.2rem; align-items: center; justify-content: space-between; gap: 0.8rem; padding: 0.55rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .application-menu-popover button:not(:disabled):hover { background: var(--sunk); }
  .application-menu-popover button:disabled { color: var(--ink3); opacity: 0.6; }
  .menu-label { display: inline-flex; align-items: center; gap: 0.55rem; }
  .menu-separator { height: 1px; margin: 0.3rem 0; background: var(--line); }
  @media (max-width: 980px) { .connections-workspace { flex-direction: column; } }
  @media (max-width: 700px) { .connection-group > h2 { grid-template-columns: minmax(0, 1fr); gap: .25rem; } .group-actions { width: 100%; padding: .3rem .42rem 0; border-top: 1px solid var(--line); border-left: 0; } .connection-group > h2 .group-actions button { flex: 1; } }
  @media (max-width: 480px) { .connection-group > h2 .group-actions button > span { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; } }
  @media (max-width: 820px) { .organization-toolbar { grid-template-columns: minmax(0, 1fr); } .organization-toolbar-actions { width: 100%; justify-content: space-between; } .status-filters { flex: 1; } .status-filters button { min-width: 0; flex: 1; } }
  @media (max-width: 640px) { .connection-list { padding: 1.25rem 0.85rem; } .overview-actions { flex-wrap: wrap; } .overview-actions small { width: 100%; } .status-filters { max-width: 100%; overflow-x: auto; } }
  @media (max-width: 520px) { .organization-toolbar-actions { display: grid; grid-template-columns: minmax(0, 1fr); } .manage-groups { width: 100%; } }
</style>

{#if showWizard || resourceSetupVpn}
  <ConnectionWizard
    {client}
    drivers={dashboard.drivers}
    resumeVpn={resourceSetupVpn}
    onclose={() => { showWizard = false; resourceSetupVpn = null; }}
    oncreated={vpnCreated}
  />
{/if}

{#if transferMode}
  <ConnectionTransferDialog
    mode={transferMode}
    vpns={dashboard.vpns}
    {client}
    onclose={() => (transferMode = null)}
    onimported={(operation) => void connectionsImported(operation)}
  />
{/if}

{#if dashboard.challenge}
  <!-- Keyed, so a challenge replaced underneath gets a fresh dialog rather than one
       still showing what the operator did with the previous request. -->
  {#key dashboard.challenge.id}
    <AuthChallengeDialog
      challenge={dashboard.challenge}
      {client}
      onclose={(cancelled) => {
        if (cancelled && dashboard.vpnOperations[dashboard.challenge?.client ?? '']) {
          dashboard.interruptedVpnOperations = {
            ...dashboard.interruptedVpnOperations,
            [dashboard.challenge?.client ?? '']: true
          };
        }
        dashboard.hiddenChallenge = dashboard.challenge?.id ?? null;
        dashboard.challenge = null;
      }}
    />
  {/key}
{/if}

{#if dashboard.certificateChallenge}
  {#key dashboard.certificateChallenge.id}
    <GatewayCertificateDialog
      challenge={dashboard.certificateChallenge}
      {client}
      onclose={(cancelled) => {
        if (cancelled && dashboard.vpnOperations[dashboard.certificateChallenge?.client ?? '']) {
          dashboard.interruptedVpnOperations = {
            ...dashboard.interruptedVpnOperations,
            [dashboard.certificateChallenge?.client ?? '']: true
          };
        }
        dashboard.hiddenChallenge = dashboard.certificateChallenge?.id ?? null;
        dashboard.certificateChallenge = null;
      }}
    />
  {/key}
{/if}

{#if confirmation}
  <ConfirmationDialog
    eyebrow={confirmation.eyebrow}
    title={confirmation.title}
    message={confirmation.message}
    confirmLabel={confirmation.confirmLabel}
    danger={confirmation.danger}
    onclose={() => (confirmation = null)}
    onconfirm={acceptConfirmation}
  />
{/if}

{#if aboutOpen}
  <AboutDialog
    applicationVersion={dashboard.systemInfo?.application_version ?? 'dev'}
    apiVersion={dashboard.systemInfo?.api_version ?? 'v1'}
    buildChannel={dashboard.systemInfo?.build_channel ?? 'development'}
    sourceCommit={dashboard.systemInfo?.source_commit ?? null}
    buildTarget={dashboard.systemInfo?.build_target ?? null}
    packageFormat={dashboard.systemInfo?.package_format ?? 'checkout'}
    onclose={() => (aboutOpen = false)}
  />
{/if}

{#if settingsOpen && preferences}
  <ApplicationSettingsDialog
    {preferences}
    themePreference={currentThemePreference}
    busy={savingPreferences}
    blocked={Boolean(confirmation)}
    error={settingsFailure}
    onclose={() => { settingsOpen = false; settingsFailure = ''; }}
    onsave={(nextPreferences, nextTheme) => void saveApplicationPreferences(nextPreferences, nextTheme)}
    onprepareuninstall={prepareApplicationUninstall}
  />
{/if}

<script lang="ts">
  import { onMount } from 'svelte';
  import { Info, Network, Plus, RefreshCw, Settings } from '@lucide/svelte';
  import { TunnelBoardClient } from '$lib/api/client';
  import type {
    AuthChallenge,
    ApplicationPreferences,
    ContainerRuntimeStatus,
    DriverInfo,
    HostTunProvider,
    OperationRecord,
    PrerequisiteReport,
    RouteApplyStatus,
    VpnRouteOverlap,
    VpnSummary,
    SystemInfo
  } from '$lib/api/types';
  import AboutDialog from '$lib/components/AboutDialog.svelte';
  import ApplicationSettingsDialog from '$lib/components/ApplicationSettingsDialog.svelte';
  import AuthChallengeDialog from '$lib/components/AuthChallengeDialog.svelte';
  import PrerequisitePanel from '$lib/components/PrerequisitePanel.svelte';
  import ComposeLogsDialog from '$lib/components/ComposeLogsDialog.svelte';
  import ConfirmationDialog from '$lib/components/ConfirmationDialog.svelte';
  import ConnectionSettingsDialog from '$lib/components/ConnectionSettingsDialog.svelte';
  import GatewayCertificateDialog from '$lib/components/GatewayCertificateDialog.svelte';
  import DiagnosticsDialog from '$lib/components/DiagnosticsDialog.svelte';
  import ConnectionWizard from '$lib/components/ConnectionWizard.svelte';
  import RouteDialog from '$lib/components/RouteDialog.svelte';
  import RouteOverlapDialog from '$lib/components/RouteOverlapDialog.svelte';
  import RemoveVpnDialog from '$lib/components/RemoveVpnDialog.svelte';
  import ServiceLogsDialog from '$lib/components/ServiceLogsDialog.svelte';
  import VpnCard from '$lib/components/VpnCard.svelte';
  import {
    VPN_STATUS_POLL_INTERVAL_MS,
    shouldPollVpnStatus,
    shouldRefreshTroubleshooting
  } from '$lib/statusPolling';
  import { openExternalUrl } from '$lib/api/pywebviewTransport';
  import { userFacingError } from '$lib/userError';
  import { hostRoutingGuidance } from '$lib/vpnTypes';
  import { applyLocale, formatMessage, formatPlural, t, type MessageId } from '$lib/i18n';

  const INFORMATION_BANNER_TIMEOUT_MS = 5_000;
  const client = new TunnelBoardClient();
  let prerequisites = $state<PrerequisiteReport | null>(null);
  let vpns = $state<VpnSummary[]>([]);
  let containerRuntime = $state<ContainerRuntimeStatus | null>(null);
  let routeApplyStatus = $state<RouteApplyStatus | null>(null);
  let selectedVpn = $state<VpnSummary | null>(null);
  let routeOverlapDialogOpen = $state(false);
  let returnToRouteOverlaps = $state(false);
  let vpnToRemove = $state<VpnSummary | null>(null);
  let vpnToConfigure = $state<VpnSummary | null>(null);
  let debugSessionVpn = $state<VpnSummary | null>(null);
  let diagnosticsOpen = $state(false);
  let logVpnName = $state('');
  let logReason = $state('');
  let showServiceLogs = $state(false);
  let showWizard = $state(false);
  let drivers = $state<DriverInfo[]>([]);
  let hostTun = $state<HostTunProvider | null>(null);
  let challenge = $state<AuthChallenge | null>(null);
  let certificateChallenge = $state<AuthChallenge | null>(null);
  // Cancellation takes a poll to reach the operation record. Remember that specific
  // challenge meanwhile so the dialog does not reopen between the click and the
  // driver's stopped observation. A new request has a new id and is still shown.
  let hiddenChallenge = $state<string | null>(null);
  let loading = $state(true);
  let checking = $state(false);
  let activeOperation = $state<OperationRecord | null>(null);
  let vpnOperations = $state<Record<string, OperationRecord>>({});
  let connectionActionPending = $state(false);
  let interruptedVpnOperations = $state<Record<string, boolean>>({});
  let failure = $state('');
  let failureTitle = $state(t('error_generic'));
  let notice = $state('');
  let noticeTitle = $state(t('page_routes_activated'));
  let refreshingVpns = $state(false);
  let uptimeNow = $state(Date.now());
  let activeTab = $state<'connections' | 'troubleshooting'>('connections');
  let systemInfo = $state<SystemInfo | null>(null);
  let preferences = $state<ApplicationPreferences | null>(null);
  let aboutOpen = $state(false);
  let settingsOpen = $state(false);
  let savingPreferences = $state(false);
  let applicationMenuOpen = $state(false);
  let loadingPreferences = $state(false);
  let preferencesRequest: Promise<void> | null = null;
  let confirmation = $state<{
    eyebrow?: string;
    title: string;
    message: string;
    confirmLabel: string;
    danger?: boolean;
    action: () => void;
  } | null>(null);

  $effect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => {
      notice = '';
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
  const singBoxServiceReady = $derived(
    prerequisites?.checks.find((check) => check.id === 'sing_box_service')?.status === 'ready'
  );
  const routingHelperUpdateRequired = $derived(
    prerequisites?.checks.find((check) => check.id === 'sing_box_service')?.details.service_state === 'outdated'
  );
  const containerRuntimeReady = $derived(containerRuntime?.ready === true);
  const singBoxBinaryReady = $derived(
    prerequisites?.checks.find((check) => check.id === 'sing_box_binary')?.status === 'ready'
  );
  const pendingRouteGuidance = $derived(
    hostRoutingGuidance(singBoxBinaryReady, routingHelperUpdateRequired)
  );

  function hostProviderLabel(provider: HostTunProvider): string {
    const labels: Record<string, MessageId> = {
      'macos-privileged-helper': 'host_provider_macos',
      'linux-systemd': 'host_provider_linux',
      'windows-service': 'host_provider_windows',
      unsupported: 'host_provider_unsupported'
    };
    return t(labels[provider.kind] ?? 'host_provider_generic');
  }
  const hasPendingRoutes = $derived(
    routeApplyStatus?.pending ?? vpns.some((vpn) => vpn.routes_pending_apply)
  );
  const showRouteControls = $derived(
    vpns.length > 0 || (hasPendingRoutes && routeApplyStatus?.installed_sha256 !== null)
  );
  const localNetworks = $derived.by(() => {
    const reported = prerequisites?.checks.find(
      (check) => check.id === 'vpn_route_networks'
    )?.details.local_networks;
    return Array.isArray(reported) && reported.every((value) => typeof value === 'string')
      ? reported
      : [];
  });
  const routeOverlaps = $derived.by(() => {
    const reported = prerequisites?.checks.find(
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
  const hasVpnOperations = $derived(Object.keys(vpnOperations).length > 0);
  const connectionActionsBusy = $derived(
    connectionActionPending || activeOperation !== null || hasVpnOperations
  );
  const displayedOperation = $derived(
    activeOperation ?? Object.values(vpnOperations)[0] ?? null
  );
  const visibleChallenge = $derived(certificateChallenge ?? challenge);
  const attentionCount = $derived.by(() => {
    if (!prerequisites) return 0;
    const visibleCheckIds = new Set([
      'container_runtime',
      'macos_helper_runtime',
      'sing_box_binary',
      'sing_box_service',
      'tun_network',
      'vpn_route_networks'
    ]);
    let count = prerequisites.checks.filter((check) =>
      visibleCheckIds.has(check.id) &&
      (check.id !== 'macos_helper_runtime' || prerequisites?.platform === 'Darwin') &&
      check.status !== 'ready'
    ).length;
    if (hostTun && (!hostTun.intercepts_host_applications || !hostTun.capabilities.manages_system_resolver)) {
      count += 1;
    }
    return count;
  });

  const actionFailureTitles: Record<'start' | 'stop' | 'restart' | 'remove-container', MessageId> = {
    start: 'page_start_failed',
    stop: 'page_stop_failed',
    restart: 'page_restart_failed',
    'remove-container': 'page_container_removal_failed'
  } as const;

  function presentChallenge(pending: AuthChallenge | null) {
    if (!pending) {
      challenge = null;
      certificateChallenge = null;
      return;
    }
    if (pending.id === hiddenChallenge) return;
    if (pending.gateway_certificate_sha256) {
      challenge = null;
      certificateChallenge = pending;
    } else {
      certificateChallenge = null;
      challenge = pending;
    }
  }

  function openDiagnostics(vpn: VpnSummary) {
    debugSessionVpn = vpn;
    diagnosticsOpen = true;
  }

  function refreshApplicationPreferences(reportFailure = true): Promise<void> {
    if (preferencesRequest) return preferencesRequest;
    loadingPreferences = true;
    preferencesRequest = (async () => {
      try {
        preferences = await client.applicationPreferences();
        applyLocale(preferences.locale, systemInfo?.effective_locale);
      } catch (reason) {
        if (reportFailure) {
          failureTitle = t('page_settings_unavailable');
          failure = userFacingError(reason, t('page_settings_load_failed'));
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
      failureTitle = t('page_settings_unavailable');
      failure = t('page_settings_load_failed');
    }
  }

  async function load() {
    loading = true;
    failure = '';
    const preferencesRequest = refreshApplicationPreferences(false);
    try {
      systemInfo = await client.system();
      const [nextPrerequisites, vpnSnapshot, nextDrivers, nextHostTun, nextRouteStatus] = await Promise.all([
        client.prerequisites(),
        client.vpnSnapshot(),
        client.drivers(),
        client.hostTunProvider(),
        client.routeApplyStatus()
      ]);
      prerequisites = nextPrerequisites;
      vpns = vpnSnapshot.items;
      containerRuntime = vpnSnapshot.runtime;
      drivers = nextDrivers;
      hostTun = nextHostTun;
      routeApplyStatus = nextRouteStatus;
    } catch (reason) {
      failureTitle = t('page_api_unavailable');
      failure = userFacingError(reason, t('page_open_failed'));
    } finally {
      await preferencesRequest;
      if (preferences) applyLocale(preferences.locale, systemInfo?.effective_locale);
      loading = false;
    }
  }

  async function saveApplicationPreferences(nextPreferences: ApplicationPreferences) {
    savingPreferences = true;
    failure = '';
    try {
      preferences = await client.updateApplicationPreferences(nextPreferences);
      applyLocale(preferences.locale, systemInfo?.effective_locale);
      settingsOpen = false;
      noticeTitle = t('page_settings_saved');
      notice = t('page_settings_saved_description');
    } catch (reason) {
      failureTitle = t('page_settings_update_failed');
      failure = userFacingError(reason, t('page_settings_save_failed'));
    } finally {
      savingPreferences = false;
    }
  }

  async function refreshVpns(refreshTroubleshooting = false) {
    if (refreshingVpns) return;
    refreshingVpns = true;
    try {
      const previousRuntimeState = containerRuntime?.state ?? null;
      const [vpnSnapshot, nextRouteStatus] = await Promise.all([
        client.vpnSnapshot(),
        client.routeApplyStatus()
      ]);
      vpns = vpnSnapshot.items;
      containerRuntime = vpnSnapshot.runtime;
      routeApplyStatus = nextRouteStatus;
      if (
        refreshTroubleshooting ||
        shouldRefreshTroubleshooting(previousRuntimeState, vpnSnapshot.runtime.state)
      ) {
        prerequisites = await client.prerequisites();
      }
    } catch (reason) {
      failureTitle = t('page_status_refresh_failed');
      failure = userFacingError(reason, t('page_connection_refresh_failed'));
    } finally {
      refreshingVpns = false;
    }
  }

  async function refreshRoutingState() {
    const [nextPrerequisites, vpnSnapshot, nextHostTun, nextRouteStatus] = await Promise.all([
      client.prerequisites(),
      client.vpnSnapshot(),
      client.hostTunProvider(),
      client.routeApplyStatus()
    ]);
    prerequisites = nextPrerequisites;
    vpns = vpnSnapshot.items;
    containerRuntime = vpnSnapshot.runtime;
    hostTun = nextHostTun;
    routeApplyStatus = nextRouteStatus;
  }

  // A dialog opened from a card carries whatever challenge that poll reported, and the
  // driver can issue a new one underneath it: a restart, an expiry, a cancelled
  // attempt. The link in a stale dialog is then refused every single time it is
  // opened — the state it carries belongs to a sign-in that no longer exists — so the
  // open dialog follows the connection instead of holding a snapshot.
  //
  // Only while no operation is running: an operation is the source of its own
  // challenge, and the connection list is not refreshed while one is in flight.
  $effect(() => {
    if (!visibleChallenge || activeOperation || vpnOperations[visibleChallenge.client]) return;
    const connection = vpns.find((item) => item.id === visibleChallenge?.client);
    const current = connection?.challenge ?? null;
    if (!current) {
      presentChallenge(null);
      // Closing the dialog is not an explanation. A completed sign-in needs none —
      // the card turns green — but a connection that stopped waiting looks exactly
      // the same from here unless it is said out loud.
      if (connection && (connection.status === 'stopped' || connection.status === 'failed')) {
        failureTitle = t('page_sign_in_incomplete');
        // The driver's own reason when it has one — it knows whether the window
        // expired, the credential was refused, or the client stopped.
        failure =
          (connection.error_code ? formatMessage(`driver.error.${connection.error_code}`) : null) ??
          t('page_sign_in_stopped', { name: connection.name });
      }
    } else if (current.id !== visibleChallenge.id) {
      hiddenChallenge = null;
      presentChallenge(current);
    }
  });

  async function check() {
    checking = true;
    failure = '';
    try {
      prerequisites = await client.checkPrerequisites();
      const vpnSnapshot = await client.vpnSnapshot();
      vpns = vpnSnapshot.items;
      containerRuntime = vpnSnapshot.runtime;
    } catch (reason) {
      failureTitle = t('page_system_check_failed');
      failure = userFacingError(reason, t('page_health_refresh_failed'));
    } finally {
      checking = false;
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

  function installSingBox(version: string) {
    confirmAction({
      eyebrow: t('page_local_runtime'),
      title: t('page_install_sing_box_title', { version }),
      message: t('page_install_sing_box_description', { version }),
      confirmLabel: t('page_download_install'),
      action: () => void performSingBoxInstall(version)
    });
  }

  async function performSingBoxInstall(version: string) {
    checking = true;
    failure = '';
    try {
      await waitForOperation(
        await client.installSingBox(version),
        t('page_sing_box_install_failed')
      );
      prerequisites = await client.prerequisites();
    } catch (reason) {
      activeOperation = null;
      failureTitle = t('page_sing_box_install_failed');
      failure = userFacingError(reason, t('page_sing_box_install_failed'));
    } finally {
      checking = false;
    }
  }

  function applyRoutes(force = false) {
    confirmAction({
      eyebrow: t('page_host_routing'),
      title: force ? t('page_reapply_title') : t('page_apply_title'),
      message: force
        ? t('page_reapply_description')
        : t('page_apply_description'),
      confirmLabel: force ? t('page_reapply_action') : t('page_apply_action'),
      action: () => void performRouteApply(force)
    });
  }

  async function performRouteApply(force: boolean) {
    failure = '';
    notice = '';
    noticeTitle = t('page_routes_activated');
    try {
      const completed = await waitForOperation(
        await client.applyRoutes(force),
        t('page_route_activation_failed')
      );
      if (completed) {
        const restarted = Number(completed.result?.restarted_connections ?? 0);
        const activation = force
          ? t('page_routes_reapplied')
          : t('page_routes_applied');
        notice = restarted > 0
          ? formatPlural(
              restarted,
              'page_one_connection_restarted_notice',
              'page_connections_restarted_notice',
              { summary: activation }
            )
          : activation;
      }
    } catch (reason) {
      activeOperation = null;
      failureTitle = t('page_route_activation_failed');
      failure = userFacingError(reason, t('page_routes_apply_failed'));
    } finally {
      try {
        prerequisites = await client.prerequisites();
      } catch {
        // Preserve the activation result; the next explicit check can retry diagnostics.
      }
    }
  }

  function setupSingBoxService() {
    const updatingHelper = routingHelperUpdateRequired;
    confirmAction({
      eyebrow: t('page_host_routing'),
      title: updatingHelper ? t('page_helper_update_title') : t('page_routing_setup_title'),
      message: updatingHelper
        ? t('page_helper_update_description')
        : t('page_routing_setup_description'),
      confirmLabel: updatingHelper ? t('page_helper_update_action') : t('page_routing_setup_action'),
      action: () => void performRoutingServiceSetup()
    });
  }

  async function performRoutingServiceSetup() {
    const updatingHelper = routingHelperUpdateRequired;
    let completed: OperationRecord | null = null;
    checking = true;
    failure = '';
    notice = '';
    try {
      completed = await waitForOperation(
        await client.setupRoutingService(),
        t('page_routing_setup_failed')
      );
      if (completed) {
        const restarted = Number(completed.result?.restarted_connections ?? 0);
        noticeTitle = updatingHelper ? t('page_helper_updated') : t('page_routing_ready');
        notice = updatingHelper
          ? t('page_helper_updated_description')
          : t('page_routing_ready_description');
        if (restarted > 0) {
          notice = formatPlural(
            restarted,
            'page_one_connection_restarted_notice',
            'page_connections_restarted_notice',
            { summary: notice }
          );
        }
      }
    } catch (reason) {
      activeOperation = null;
      failureTitle = t('page_routing_setup_failed');
      failure = userFacingError(reason, t('page_routing_setup_failed'));
    } finally {
      try {
        await refreshRoutingState();
      } catch (reason) {
        if (!failure) {
          failureTitle = t('page_status_refresh_failed');
          failure = userFacingError(
            reason,
            t('page_routing_refresh_failed')
          );
        }
      }
      checking = false;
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
    checking = true;
    failure = '';
    try {
      await waitForOperation(
        await client.stopRoutingService(),
        t('page_routing_stop_failed')
      );
    } catch (reason) {
      activeOperation = null;
      failureTitle = t('page_routing_stop_failed');
      failure = userFacingError(reason, t('page_routing_stop_failed'));
    } finally {
      try {
        prerequisites = await client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      checking = false;
    }
  }

  function uninstallSingBoxService() {
    confirmAction({
      eyebrow: t('removal_eyebrow'),
      title: t('page_helper_remove_title'),
      message: t('page_helper_remove_description'),
      confirmLabel: t('page_helper_remove_action'),
      danger: true,
      action: () => void performRoutingServiceUninstall()
    });
  }

  async function performRoutingServiceUninstall() {
    checking = true;
    failure = '';
    try {
      await waitForOperation(
        await client.uninstallRoutingService(),
        t('page_helper_remove_failed')
      );
    } catch (reason) {
      activeOperation = null;
      failureTitle = t('page_helper_remove_failed');
      failure = userFacingError(reason, t('page_helper_remove_failed'));
    } finally {
      try {
        prerequisites = await client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      checking = false;
    }
  }

  async function routeSaved() {
    const selectedId = selectedVpn?.id;
    [vpns, routeApplyStatus, prerequisites] = await Promise.all([
      client.vpns(),
      client.routeApplyStatus(),
      client.prerequisites()
    ]);
    selectedVpn = vpns.find((vpn) => vpn.id === selectedId) ?? null;
  }

  function editOverlappingRoutes(vpn: VpnSummary) {
    returnToRouteOverlaps = true;
    routeOverlapDialogOpen = false;
    selectedVpn = vpn;
  }

  function closeRouteDialog() {
    selectedVpn = null;
    if (returnToRouteOverlaps) {
      returnToRouteOverlaps = false;
      routeOverlapDialogOpen = true;
    }
  }

  function applyRoutesFromOverlapDialog() {
    routeOverlapDialogOpen = false;
    applyRoutes(!hasPendingRoutes);
  }

  async function vpnCreated() {
    showWizard = false;
    await load();
  }

  async function waitForOperation(
    operation: OperationRecord,
    operationFailureTitle = t('operation_failed'),
    onfailure?: (message: string) => void | Promise<void>
  ) {
    activeOperation = operation;
    for (;;) {
      activeOperation = await client.operation(operation.id);
      // An operation that pauses for a sign-in carries the challenge on its own
      // record, so polling it is all the UI needs to know to ask. A challenge the
      // operator hid is not asked again until they ask for it from the connection.
      const pending = activeOperation.challenge ?? null;
      if (!pending) {
        presentChallenge(null);
      } else if (pending.id !== hiddenChallenge) {
        presentChallenge(pending);
      }
      if (activeOperation.status === 'succeeded') {
        const completed = activeOperation;
        presentChallenge(null);
        await refreshVpns();
        activeOperation = null;
        return completed;
      }
      if (activeOperation.status === 'failed') {
        presentChallenge(null);
        const operationError = formatMessage(
          activeOperation.error_code,
          activeOperation.error_arguments
        );
        failureTitle = operationFailureTitle;
        failure = operationError;
        activeOperation = null;
        await onfailure?.(operationError);
        return null;
      }
      await new Promise((resolve) => setTimeout(resolve, 650));
    }
  }

  async function waitForVpnOperation(
    vpnName: string,
    operation: OperationRecord,
    operationFailureTitle: string,
    onfailure?: (message: string) => void | Promise<void>
  ) {
    vpnOperations = { ...vpnOperations, [vpnName]: operation };
    try {
      for (;;) {
        const current = await client.operation(operation.id);
        vpnOperations = { ...vpnOperations, [vpnName]: current };
        const pending = current.challenge ?? null;
        if (!pending) {
          if (visibleChallenge?.client === vpnName) presentChallenge(null);
        } else if (pending.id !== hiddenChallenge) {
          presentChallenge(pending);
        }
        if (current.status === 'succeeded') {
          if (visibleChallenge?.client === vpnName) presentChallenge(null);
          await refreshVpns();
          return;
        }
        if (current.status === 'failed') {
          if (visibleChallenge?.client === vpnName) presentChallenge(null);
          if (!interruptedVpnOperations[vpnName]) {
            const operationError = formatMessage(current.error_code, current.error_arguments);
            failureTitle = operationFailureTitle;
            failure = operationError;
            await onfailure?.(operationError);
          }
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 650));
      }
    } finally {
      const { [vpnName]: _finished, ...remaining } = vpnOperations;
      vpnOperations = remaining;
      const { [vpnName]: _interrupted, ...uninterrupted } = interruptedVpnOperations;
      interruptedVpnOperations = uninterrupted;
    }
  }

  async function runAction(
    vpn: VpnSummary,
    action: 'start' | 'stop' | 'restart' | 'remove-container'
  ) {
    if (connectionActionsBusy) return;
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
    if (connectionActionsBusy) return;
    connectionActionPending = true;
    failure = '';
    try {
      await waitForVpnOperation(
        vpn.id,
        await client.lifecycle(vpn.id, action),
        t(actionFailureTitles[action])
      );
    } catch (reason) {
      failureTitle = t(actionFailureTitles[action]);
      failure = userFacingError(reason, t('page_container_action_failed'));
    } finally {
      connectionActionPending = false;
    }
  }

  async function removeVpn(vpn: VpnSummary, confirmation: string) {
    if (connectionActionsBusy) return;
    connectionActionPending = true;
    failure = '';
    try {
      const operation = await client.removeVpn(vpn.id, confirmation);
      vpnToRemove = null;
      await waitForVpnOperation(vpn.id, operation, t('page_vpn_removal_failed'));
    } catch (reason) {
      failureTitle = t('page_vpn_removal_failed');
      failure = userFacingError(reason, t('page_connection_remove_failed'));
    } finally {
      connectionActionPending = false;
      try {
        prerequisites = await client.prerequisites();
      } catch (reason) {
        if (!failure) {
          failureTitle = t('page_troubleshooting_refresh_failed');
          failure = userFacingError(reason, t('page_troubleshooting_refresh_description'));
        }
      }
    }
  }

  async function configurationSaved() {
    vpnToConfigure = null;
    await refreshVpns();
  }

  onMount(() => {
    void load();
    document.addEventListener('click', openDesktopLink);
    let uptimeTimer: number | null = null;
    const syncUptimeClock = () => {
      if (uptimeTimer !== null) {
        window.clearInterval(uptimeTimer);
        uptimeTimer = null;
      }
      if (document.visibilityState !== 'visible') return;
      uptimeNow = Date.now();
      uptimeTimer = window.setInterval(() => {
        uptimeNow = Date.now();
      }, 1_000);
    };
    const refreshWhenVisible = () => {
      if (shouldPollVpnStatus(
        document.visibilityState,
        showWizard,
        activeOperation !== null || hasVpnOperations
      )) {
        void refreshVpns();
      }
    };
    const polling = window.setInterval(() => {
      refreshWhenVisible();
    }, VPN_STATUS_POLL_INTERVAL_MS);
    syncUptimeClock();
    document.addEventListener('visibilitychange', syncUptimeClock);
    document.addEventListener('visibilitychange', refreshWhenVisible);
    return () => {
      window.clearInterval(polling);
      if (uptimeTimer !== null) window.clearInterval(uptimeTimer);
      document.removeEventListener('visibilitychange', syncUptimeClock);
      document.removeEventListener('visibilitychange', refreshWhenVisible);
      document.removeEventListener('click', openDesktopLink);
    };
  });
</script>

<svelte:head>
  <title>{t('page_document_title')}</title>
  <meta name="description" content={t('page_document_description')} />
</svelte:head>

<div class="shell">
  <main id="dashboard">
    <div class="workspace-bar">
      <div class="tabs" aria-label={t('page_workspace')} role="tablist">
        <button role="tab" aria-selected={activeTab === 'connections'} class:active={activeTab === 'connections'} onclick={() => (activeTab = 'connections')}>{t('page_connections')}</button>
        <button role="tab" aria-selected={activeTab === 'troubleshooting'} class:active={activeTab === 'troubleshooting'} onclick={() => (activeTab = 'troubleshooting')}>
          {t('page_troubleshooting')}
          {#if attentionCount > 0}<span class="attention" aria-label={t('page_attention_count', { count: attentionCount })}>{attentionCount}</span>{/if}
        </button>
      </div>
      <div class="workspace-actions">
        {#if activeTab === 'connections'}
          <button
            class="button add-connection"
            disabled={!containerRuntimeReady || connectionActionsBusy}
            title={!containerRuntimeReady ? t('error_runtime_unavailable') : undefined}
            onclick={() => (showWizard = true)}
          ><Plus size={15} /> {t('wizard_title')}</button>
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
            <button onclick={() => { applicationMenuOpen = false; aboutOpen = true; }}><span class="menu-label"><Info size={15} /> {t('about_title')}</span></button>
            <button disabled title={t('page_updates_future')}><span class="menu-label"><RefreshCw size={15} /> {t('page_check_updates')}</span><span class="menu-meta">{t('page_coming_soon')}</span></button>
            <div class="menu-separator"></div>
            <button
              aria-busy={loadingPreferences}
              onclick={openApplicationSettings}
            ><span class="menu-label"><Settings size={15} /> {t('settings_title')}</span></button>
          </div>
        </details>
      </div>
    </div>

    <div class="content" class:empty-workspace={!loading && activeTab === 'connections' && vpns.length === 0}>
      {#if failure}
        <div class="banner" role="alert">
          <div><strong>{failureTitle}</strong><p>{failure}</p></div>
          <button class="button secondary" onclick={load}>{t('common_retry')}</button>
        </div>
      {/if}
      {#if notice}
        <div class="banner success" role="status">
          <div><strong>{noticeTitle}</strong><p>{notice}</p></div>
          <button class="button secondary" onclick={() => (notice = '')}>{t('common_dismiss')}</button>
        </div>
      {/if}
      {#if containerRuntime && !containerRuntimeReady}
        <div class="banner runtime" role="status">
          <div>
            <strong>
              {containerRuntime.state === 'stopped'
                ? t('page_runtime_not_running')
                : t('error_runtime_unavailable')}
            </strong>
            <p>{t('page_runtime_unavailable_description')}</p>
          </div>
          <button class="button secondary" disabled={refreshingVpns} onclick={() => refreshVpns(true)}>
            {t('prerequisite_check_again')}
          </button>
        </div>
      {/if}
      {#if hostTun && !hostTun.intercepts_host_applications}
        <div class="banner provider" role="alert">
          <div>
            <strong>{t('page_host_not_intercepted')}</strong>
            <p>
              {t('page_host_not_intercepted_description', { provider: hostProviderLabel(hostTun) })}
            </p>
          </div>
        </div>
      {:else if hostTun && !hostTun.capabilities.manages_system_resolver}
        <div class="banner provider" role="status">
          <div>
            <strong>{t('page_resolver_missing')}</strong>
            <p>
              {t('page_resolver_missing_description', { provider: hostProviderLabel(hostTun) })}
            </p>
          </div>
        </div>
      {/if}
      {#if displayedOperation}
        <div class="operation-banner" aria-live="polite">
          <span></span>
          <div><strong>{formatMessage(displayedOperation.message_code, displayedOperation.message_arguments)}</strong><p>{displayedOperation.step.replaceAll('_', ' ')}</p></div>
        </div>
      {/if}

      {#if loading}
        <section class="loading-state">
          <span></span><p>{t('page_loading')}</p>
        </section>
      {:else}
        {#if activeTab === 'connections'}
          {#if vpns.length}
            <section class="summary" aria-label={t('page_connection_summary')}>
              <div><span>{t('page_configured_connections')}</span><strong>{vpns.length}</strong></div>
              <div><span>{t('status_connected')}</span><strong>{vpns.filter((vpn) => vpn.status === 'connected').length}</strong></div>
              <div><span>{t('page_active_routes')}</span><strong>{vpns.reduce((count, vpn) => count + vpn.routes.length, 0)}</strong></div>
              <div><span>{t('page_system_health')}</span><strong class:ok={attentionCount === 0}>{attentionCount === 0 ? t('status_ready') : t('page_to_review', { count: attentionCount })}</strong></div>
            </section>
          {/if}

          <section id="routes" class="vpn-section" aria-labelledby="vpn-title">
          {#if showRouteControls}
            <div class="section-heading">
              <div>
                <p class="eyebrow">{t('page_isolated_connections')}</p>
                <h2 id="vpn-title">{t('page_your_connections')}</h2>
              </div>
              <div class="route-actions">
                <p>{t('page_destination_ownership')}</p>
                {#if hasPendingRoutes}
                  <button
                    class="button apply"
                    disabled={connectionActionsBusy || !singBoxServiceReady}
                    title={!singBoxServiceReady ? t('routing_must_run_apply') : undefined}
                    onclick={() => applyRoutes(false)}
                  >{t('page_apply_action')}</button>
                  {#if !singBoxServiceReady}
                    <small class="route-recommendation">
                      {pendingRouteGuidance.message}
                      <button class="inline-link" onclick={() => (activeTab = 'troubleshooting')}>
                        {pendingRouteGuidance.action}
                      </button>
                    </small>
                  {/if}
                {:else}
                  <button
                    class="button secondary"
                    disabled={connectionActionsBusy || !singBoxServiceReady}
                    title={!singBoxServiceReady ? t('page_routing_must_run_reapply') : undefined}
                    onclick={() => applyRoutes(true)}
                  >{t('page_reapply_action')}</button>
                {/if}
              </div>
            </div>
          {/if}

          {#if vpns.length}
            <div class="vpn-grid">
              {#each vpns as vpn (vpn.id)}
                <VpnCard
                  {vpn}
                  now={uptimeNow}
                  runtimeAvailable={containerRuntimeReady}
                  busy={connectionActionsBusy}
                  onroutes={(item) => {
                    returnToRouteOverlaps = false;
                    selectedVpn = item;
                  }}
                  onlogs={(item) => {
                    logVpnName = item.id;
                    logReason = '';
                  }}
                  ondebug={openDiagnostics}
                  onaction={runAction}
                  onconfigure={(item) => (vpnToConfigure = item)}
                  onremove={(item) => (vpnToRemove = item)}
                  onsignin={(item) => {
                    // Asked for explicitly, so an earlier dismissal no longer applies.
                    hiddenChallenge = null;
                    presentChallenge(item.challenge);
                  }}
                />
              {/each}
            </div>
          {:else}
            <div class="empty-state">
              <div class="empty-mark"><Network size={25} /></div>
              <h3>{t('page_empty_title')}</h3>
              <p>{t('page_empty_description')}</p>
              <button class="button" disabled={connectionActionsBusy} onclick={() => (showWizard = true)}>{t('page_add_first')}</button>
              <small>{t('page_empty_storage')}</small>
            </div>
          {/if}
          </section>
        {:else if prerequisites}
          <div id="troubleshooting" role="tabpanel">
            <PrerequisitePanel
              report={prerequisites}
              busy={checking || connectionActionsBusy}
              oncheck={check}
              oninstall={installSingBox}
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

{#if selectedVpn}
  <RouteDialog
    vpn={selectedVpn}
    {vpns}
    {localNetworks}
    {client}
    onclose={closeRouteDialog}
    onsaved={routeSaved}
  />
{/if}

{#if routeOverlapDialogOpen}
  <RouteOverlapDialog
    overlaps={routeOverlaps}
    {vpns}
    busy={connectionActionsBusy}
    canApply={singBoxServiceReady}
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
      onclose={() => (diagnosticsOpen = false)}
    />
  {/key}
{/if}

{#if vpnToRemove}
  <RemoveVpnDialog
    vpn={vpnToRemove}
    busy={connectionActionsBusy}
    onclose={() => (vpnToRemove = null)}
    onconfirm={removeVpn}
  />
{/if}

{#if vpnToConfigure}
  {@const configurationDriver = drivers.find((driver) => driver.kind === vpnToConfigure?.driver)}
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
  .operation-banner { position: fixed; right: 1.2rem; bottom: 1.2rem; z-index: 15; display: flex; align-items: center; gap: 0.8rem; width: min(24rem, calc(100vw - 2.4rem)); padding: 0.9rem; border: 1px solid rgba(73, 229, 180, 0.35); background: rgba(8, 18, 25, 0.97); box-shadow: 0 1rem 4rem rgba(0, 0, 0, 0.4); }
  .operation-banner > span { width: 1.15rem; height: 1.15rem; flex: 0 0 auto; border: 2px solid var(--line); border-top-color: var(--mint); border-radius: 50%; animation: spin 0.8s linear infinite; }
  .operation-banner strong { font-size: 0.76rem; }
  .operation-banner p { margin: 0.2rem 0 0; color: var(--muted); font-size: 0.68rem; text-transform: capitalize; }
  @media (prefers-reduced-motion: reduce) {
    .operation-banner > span { animation: none; }
  }
  .banner.provider { border-color: rgba(255, 183, 77, 0.35); background: rgba(255, 183, 77, 0.06); }
  .banner.provider strong { color: var(--amber); }
  .banner.runtime { border-color: var(--line-strong); background: rgba(89, 169, 255, 0.05); }
  .banner.runtime strong { color: var(--blue); }
  .banner.success { border-color: rgba(73, 229, 180, 0.35); background: rgba(73, 229, 180, 0.06); }
  .banner.success strong { color: var(--mint); }
  .route-actions { display: flex; align-items: end; flex-direction: column; gap: 0.65rem; }
  .route-actions p { max-width: 24rem; margin: 0; color: var(--muted); font-size: 0.76rem; text-align: right; }
  .route-recommendation { max-width: 27rem; color: var(--amber); font-size: 0.7rem; line-height: 1.4; text-align: right; }
  .inline-link { display: block; margin: 0.2rem 0 0 auto; padding: 0; border: 0; color: var(--blue); background: transparent; font-size: inherit; font-weight: 700; }
  .inline-link:hover { text-decoration: underline; text-underline-offset: 0.18rem; }
  .route-actions .apply { min-height: 2.2rem; padding: 0.45rem 0.7rem; border-color: var(--amber); color: #180f02; background: var(--amber); }
  .workspace-actions { display: flex; align-items: center; gap: 0.55rem; }
  .application-menu { position: relative; }
  .application-menu summary { display: grid; width: 2.35rem; height: 2.35rem; place-items: center; border: 1px solid var(--line-strong); color: var(--text); background: rgba(255, 255, 255, 0.025); cursor: pointer; list-style: none; }
  .application-menu summary::-webkit-details-marker { display: none; }
  .application-menu summary:hover, .application-menu[open] summary { border-color: var(--mint); color: var(--text); background: rgba(73, 229, 180, 0.06); }
  .application-menu summary:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  .application-menu-popover { position: absolute; top: calc(100% + 0.55rem); right: 0; z-index: 20; display: grid; width: 15.5rem; padding: 0.35rem; border: 1px solid var(--line-strong); background: #0a131c; box-shadow: 0 1rem 3rem rgba(0, 0, 0, 0.48); }
  .application-menu-popover button { display: flex; min-height: 2.35rem; align-items: center; justify-content: space-between; gap: 0.8rem; padding: 0.5rem 0.65rem; border: 0; color: var(--text); background: transparent; font-size: 0.74rem; text-align: left; }
  .application-menu-popover button:not(:disabled):hover { background: rgba(255, 255, 255, 0.045); }
  .application-menu-popover button:disabled { color: #51616c; opacity: 1; }
  .menu-label { display: inline-flex; align-items: center; gap: 0.55rem; }
  .menu-meta { font-size: 0.62rem; }
  .menu-separator { height: 1px; margin: 0.3rem 0; background: var(--line); }
  @media (max-width: 760px) { .route-actions { align-items: start; } .route-actions p, .route-recommendation { text-align: left; } .inline-link { margin-left: 0; } }
</style>

{#if showWizard}
  <ConnectionWizard {client} {drivers} onclose={() => (showWizard = false)} oncreated={vpnCreated} />
{/if}

{#if challenge}
  <!-- Keyed, so a challenge replaced underneath gets a fresh dialog rather than one
       still showing what the operator did with the previous request. -->
  {#key challenge.id}
    <AuthChallengeDialog
      {challenge}
      {client}
      onclose={(cancelled) => {
        if (cancelled && vpnOperations[challenge?.client ?? '']) {
          interruptedVpnOperations = {
            ...interruptedVpnOperations,
            [challenge?.client ?? '']: true
          };
        }
        hiddenChallenge = challenge?.id ?? null;
        challenge = null;
      }}
    />
  {/key}
{/if}

{#if certificateChallenge}
  {#key certificateChallenge.id}
    <GatewayCertificateDialog
      challenge={certificateChallenge}
      {client}
      onclose={(cancelled) => {
        if (cancelled && vpnOperations[certificateChallenge?.client ?? '']) {
          interruptedVpnOperations = {
            ...interruptedVpnOperations,
            [certificateChallenge?.client ?? '']: true
          };
        }
        hiddenChallenge = certificateChallenge?.id ?? null;
        certificateChallenge = null;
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
    applicationVersion={systemInfo?.application_version ?? '1.0'}
    apiVersion={systemInfo?.api_version ?? 'v1'}
    onclose={() => (aboutOpen = false)}
  />
{/if}

{#if settingsOpen && preferences}
  <ApplicationSettingsDialog
    {preferences}
    busy={savingPreferences}
    onclose={() => (settingsOpen = false)}
    onsave={(nextPreferences) => void saveApplicationPreferences(nextPreferences)}
  />
{/if}

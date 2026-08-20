<script lang="ts">
  import { onMount } from 'svelte';
  import { VpnHubClient } from '$lib/api/client';
  import type {
    AuthChallenge,
    ContainerRuntimeStatus,
    DriverInfo,
    HostTunProvider,
    OperationRecord,
    PrerequisiteReport,
    RouteApplyStatus,
    VpnSummary
  } from '$lib/api/types';
  import AuthChallengeDialog from '$lib/components/AuthChallengeDialog.svelte';
  import PrerequisitePanel from '$lib/components/PrerequisitePanel.svelte';
  import ComposeLogsDialog from '$lib/components/ComposeLogsDialog.svelte';
  import ConfirmationDialog from '$lib/components/ConfirmationDialog.svelte';
  import ConnectionSettingsDialog from '$lib/components/ConnectionSettingsDialog.svelte';
  import GatewayCertificateDialog from '$lib/components/GatewayCertificateDialog.svelte';
  import DiagnosticsDialog from '$lib/components/DiagnosticsDialog.svelte';
  import ConnectionWizard from '$lib/components/ConnectionWizard.svelte';
  import RouteDialog from '$lib/components/RouteDialog.svelte';
  import RemoveVpnDialog from '$lib/components/RemoveVpnDialog.svelte';
  import ServiceLogsDialog from '$lib/components/ServiceLogsDialog.svelte';
  import VpnCard from '$lib/components/VpnCard.svelte';
  import { VPN_STATUS_POLL_INTERVAL_MS, shouldPollVpnStatus } from '$lib/statusPolling';
  import { openExternalUrl } from '$lib/api/pywebviewTransport';

  const client = new VpnHubClient();
  let prerequisites = $state<PrerequisiteReport | null>(null);
  let vpns = $state<VpnSummary[]>([]);
  let containerRuntime = $state<ContainerRuntimeStatus | null>(null);
  let routeApplyStatus = $state<RouteApplyStatus | null>(null);
  let selectedVpn = $state<VpnSummary | null>(null);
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
  let stoppingVpns = $state<Record<string, boolean>>({});
  let interruptedVpnOperations = $state<Record<string, boolean>>({});
  let failure = $state('');
  let failureTitle = $state('Something went wrong');
  let notice = $state('');
  let refreshingVpns = $state(false);
  let confirmation = $state<{
    eyebrow?: string;
    title: string;
    message: string;
    confirmLabel: string;
    danger?: boolean;
    action: () => void;
  } | null>(null);

  function openDesktopLink(event: MouseEvent) {
    const anchor = event.target instanceof Element
      ? event.target.closest<HTMLAnchorElement>('a[target="_blank"]')
      : null;
    if (!anchor?.href) return;
    const desktopRequested =
      new URLSearchParams(window.location.search).get('vpnhub_transport') === 'pywebview' ||
      window.location.hash.includes('vpnhub_transport=pywebview');
    if (!desktopRequested) {
      return;
    }
    event.preventDefault();
    void openExternalUrl(anchor.href);
  }
  const singBoxServiceReady = $derived(
    prerequisites?.checks.find((check) => check.id === 'sing_box_service')?.status === 'ready'
  );
  const containerRuntimeReady = $derived(containerRuntime?.ready === true);
  const singBoxBinaryReady = $derived(
    prerequisites?.checks.find((check) => check.id === 'sing_box_binary')?.status === 'ready'
  );
  const hasPendingRoutes = $derived(
    routeApplyStatus?.pending ?? vpns.some((vpn) => vpn.routes_pending_apply)
  );
  const localNetworks = $derived.by(() => {
    const reported = prerequisites?.checks.find(
      (check) => check.id === 'vpn_route_networks'
    )?.details.local_networks;
    return Array.isArray(reported) && reported.every((value) => typeof value === 'string')
      ? reported
      : [];
  });
  const hasVpnOperations = $derived(Object.keys(vpnOperations).length > 0);
  const displayedOperation = $derived(
    activeOperation ?? Object.values(vpnOperations)[0] ?? null
  );
  const visibleChallenge = $derived(certificateChallenge ?? challenge);

  const actionFailureTitles = {
    start: 'VPN start failed',
    stop: 'VPN stop failed',
    restart: 'VPN restart failed',
    'remove-container': 'Container removal failed'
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

  async function load() {
    loading = true;
    failure = '';
    try {
      await client.system();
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
      failureTitle = 'Local API unavailable';
      failure = reason instanceof Error ? reason.message : 'Could not reach the local VPN Hub API.';
    } finally {
      loading = false;
    }
  }

  async function refreshVpns() {
    if (refreshingVpns) return;
    refreshingVpns = true;
    try {
      const [vpnSnapshot, nextRouteStatus] = await Promise.all([
        client.vpnSnapshot(),
        client.routeApplyStatus()
      ]);
      vpns = vpnSnapshot.items;
      containerRuntime = vpnSnapshot.runtime;
      routeApplyStatus = nextRouteStatus;
    } catch (reason) {
      failureTitle = 'VPN status refresh failed';
      failure = reason instanceof Error ? reason.message : 'Could not refresh VPN status.';
    } finally {
      refreshingVpns = false;
    }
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
        failureTitle = 'Sign-in not completed';
        // The driver's own reason when it has one — it knows whether the window
        // expired, the credential was refused, or the client stopped.
        failure =
          connection.error ??
          `${connection.name} stopped waiting for the sign-in. Start it again to sign in.`;
      }
    } else if (current.id !== visibleChallenge.id) {
      hiddenChallenge = null;
      presentChallenge(current);
    }
  });

  async function check(deep: boolean) {
    checking = true;
    failure = '';
    try {
      prerequisites = await client.checkPrerequisites(deep);
      const vpnSnapshot = await client.vpnSnapshot();
      vpns = vpnSnapshot.items;
      containerRuntime = vpnSnapshot.runtime;
    } catch (reason) {
      failureTitle = 'Prerequisite check failed';
      failure = reason instanceof Error ? reason.message : 'Prerequisite check failed.';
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
      eyebrow: 'Local runtime',
      title: `Install sing-box ${version}?`,
      message: `Download sing-box ${version} from the official GitHub release and install it in local VPN Hub storage? No system service will be changed.`,
      confirmLabel: 'Download and install',
      action: () => void performSingBoxInstall(version)
    });
  }

  async function performSingBoxInstall(version: string) {
    checking = true;
    failure = '';
    try {
      await waitForOperation(
        await client.installSingBox(version),
        'sing-box installation failed'
      );
      prerequisites = await client.prerequisites();
    } catch (reason) {
      activeOperation = null;
      failureTitle = 'sing-box installation failed';
      failure = reason instanceof Error ? reason.message : 'Could not install sing-box.';
    } finally {
      checking = false;
    }
  }

  function applyRoutes(force = false) {
    confirmAction({
      eyebrow: 'Host routing',
      title: force ? 'Reapply all routes?' : 'Apply pending routes?',
      message: force
        ? 'Regenerate, validate, and activate every route from the saved configuration now? All active VPN containers will be stopped together and recreated after the routing reload.'
        : 'Activate pending routes now? All active VPN containers will be stopped together and recreated after the routing reload.',
      confirmLabel: force ? 'Reapply all routes' : 'Apply pending routes',
      action: () => void performRouteApply(force)
    });
  }

  async function performRouteApply(force: boolean) {
    failure = '';
    notice = '';
    try {
      const completed = await waitForOperation(
        await client.applyRoutes(force),
        'Route activation failed'
      );
      if (completed) {
        const restarted = Number(completed.result?.restarted_connections ?? 0);
        const activation = force
          ? 'All saved routes were regenerated, validated, and activated.'
          : 'Pending routes were validated and activated.';
        notice = restarted > 0
          ? `${activation} ${restarted} previously active connection(s) were restarted. Any required sign-in is available on its connection card.`
          : activation;
      }
    } catch (reason) {
      activeOperation = null;
      failureTitle = 'Route activation failed';
      failure = reason instanceof Error ? reason.message : 'Could not apply routes.';
    } finally {
      try {
        prerequisites = await client.prerequisites();
      } catch {
        // Preserve the activation result; the next explicit check can retry diagnostics.
      }
    }
  }

  function setupSingBoxService() {
    confirmAction({
      eyebrow: 'Host routing',
      title: 'Set up the Sing-box Service?',
      message: 'Set up the restricted VPN Hub routing helper and activate the current routes? macOS will request administrator approval because creating a TUN interface requires elevated permission. The web API remains unprivileged and does not receive or store your password.',
      confirmLabel: 'Set up service',
      action: () => void performRoutingServiceSetup()
    });
  }

  async function performRoutingServiceSetup() {
    checking = true;
    failure = '';
    try {
      await waitForOperation(
        await client.setupRoutingService(),
        'sing-box service setup failed'
      );
    } catch (reason) {
      activeOperation = null;
      failureTitle = 'sing-box service setup failed';
      failure = reason instanceof Error ? reason.message : 'Could not set up the sing-box service.';
    } finally {
      try {
        prerequisites = await client.prerequisites();
      } catch {
        // Preserve the operation error; the next explicit check can retry diagnostics.
      }
      checking = false;
    }
  }

  function stopSingBoxService() {
    confirmAction({
      eyebrow: 'Host routing',
      title: 'Stop the Sing-box Service?',
      message: 'Traffic will stop going through the tunnel and the /etc/resolver entries for local aliases will be removed. The helper stays installed, so routes can be activated again without another administrator prompt.',
      confirmLabel: 'Stop service',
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
        'sing-box service stop failed'
      );
    } catch (reason) {
      activeOperation = null;
      failureTitle = 'sing-box service stop failed';
      failure = reason instanceof Error ? reason.message : 'Could not stop the sing-box service.';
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
      eyebrow: 'Permanent local removal',
      title: 'Remove the routing helper?',
      message: 'This stops routing and deletes the helper, its private sing-box copy, its logs, and the /etc/resolver entries it created. macOS will request administrator approval. Setting the service up again reinstalls it.',
      confirmLabel: 'Remove helper',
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
        'routing helper removal failed'
      );
    } catch (reason) {
      activeOperation = null;
      failureTitle = 'routing helper removal failed';
      failure = reason instanceof Error ? reason.message : 'Could not remove the routing helper.';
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
    [vpns, routeApplyStatus] = await Promise.all([
      client.vpns(),
      client.routeApplyStatus()
    ]);
    selectedVpn = vpns.find((vpn) => vpn.id === selectedId) ?? null;
  }

  async function vpnCreated() {
    showWizard = false;
    await load();
  }

  async function waitForOperation(
    operation: OperationRecord,
    operationFailureTitle = 'Operation failed',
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
        const operationError = activeOperation.error ?? 'Container operation failed.';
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
            const operationError = current.error ?? 'Container operation failed.';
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

  async function stopDuringOperation(vpn: VpnSummary) {
    if (stoppingVpns[vpn.id]) return;
    interruptedVpnOperations = { ...interruptedVpnOperations, [vpn.id]: true };
    stoppingVpns = { ...stoppingVpns, [vpn.id]: true };
    try {
      let stopOperation = await client.lifecycle(vpn.id, 'stop');
      for (;;) {
        stopOperation = await client.operation(stopOperation.id);
        if (stopOperation.status === 'succeeded') {
          await refreshVpns();
          return;
        }
        if (stopOperation.status === 'failed') {
          failureTitle = actionFailureTitles.stop;
          failure = stopOperation.error ?? 'VPN stop failed.';
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 650));
      }
    } catch (reason) {
      failureTitle = actionFailureTitles.stop;
      failure = reason instanceof Error ? reason.message : 'VPN stop failed.';
    } finally {
      const { [vpn.id]: _finished, ...remaining } = stoppingVpns;
      stoppingVpns = remaining;
    }
  }

  async function runAction(
    vpn: VpnSummary,
    action: 'start' | 'stop' | 'restart' | 'remove-container'
  ) {
    if (vpnOperations[vpn.id]) {
      if (action === 'stop') await stopDuringOperation(vpn);
      return;
    }
    if (action === 'remove-container') {
      confirmAction({
        eyebrow: 'Disposable container',
        title: `Delete the ${vpn.name} container?`,
        message: 'The local profile, credentials and routes will be preserved. The next Start recreates the container from the current driver image and configuration.',
        confirmLabel: 'Delete container',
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
    failure = '';
    try {
      await waitForVpnOperation(
        vpn.id,
        await client.lifecycle(vpn.id, action),
        actionFailureTitles[action]
      );
    } catch (reason) {
      failureTitle = actionFailureTitles[action];
      failure = reason instanceof Error ? reason.message : 'Container operation failed.';
    }
  }

  async function removeVpn(vpn: VpnSummary, confirmation: string) {
    failure = '';
    try {
      const operation = await client.removeVpn(vpn.id, confirmation);
      vpnToRemove = null;
      await waitForVpnOperation(vpn.id, operation, 'VPN removal failed');
    } catch (reason) {
      failureTitle = 'VPN removal failed';
      failure = reason instanceof Error ? reason.message : 'Could not remove this VPN.';
    }
  }

  async function configurationSaved() {
    vpnToConfigure = null;
    await refreshVpns();
  }

  onMount(() => {
    void load();
    document.addEventListener('click', openDesktopLink);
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
    document.addEventListener('visibilitychange', refreshWhenVisible);
    return () => {
      window.clearInterval(polling);
      document.removeEventListener('visibilitychange', refreshWhenVisible);
      document.removeEventListener('click', openDesktopLink);
    };
  });
</script>

<svelte:head>
  <title>VPN Hub · Local control plane</title>
  <meta name="description" content="Local VPN routing and observability dashboard" />
</svelte:head>

<div class="shell">
  <aside>
    <a class="brand" href="#dashboard" aria-label="VPN Hub home">
      <span>VH</span>
      <strong>VPN HUB</strong>
    </a>
    <nav aria-label="Main navigation">
      <a class="active" href="#dashboard"><i>01</i> Dashboard</a>
      <a href="#prerequisites"><i>02</i> Host checks</a>
      <a href="#routes"><i>03</i> Routes</a>
    </nav>
    <div class="local-note">
      <span></span>
      <div><strong>Local only</strong><small>127.0.0.1 · No cloud</small></div>
    </div>
  </aside>

  <main id="dashboard">
    <header class="topbar">
      <div>
        <p class="eyebrow">Local control plane</p>
        <h1>Connections</h1>
      </div>
      <button
        class="button"
        disabled={!containerRuntimeReady}
        title={!containerRuntimeReady ? (containerRuntime?.message ?? 'Container runtime is unavailable.') : undefined}
        onclick={() => (showWizard = true)}
      >
        <span>+</span> Add connection
      </button>
    </header>

    <div class="content">
      {#if failure}
        <div class="banner" role="alert">
          <div><strong>{failureTitle}</strong><p>{failure}</p></div>
          <button class="button secondary" onclick={load}>Try again</button>
        </div>
      {/if}
      {#if notice}
        <div class="banner success" role="status">
          <div><strong>Routes activated</strong><p>{notice}</p></div>
          <button class="button secondary" onclick={() => (notice = '')}>Dismiss</button>
        </div>
      {/if}
      {#if containerRuntime && !containerRuntimeReady}
        <div class="banner runtime" role="status">
          <div>
            <strong>
              {containerRuntime.state === 'stopped'
                ? 'Container runtime is not running'
                : 'Container runtime is unavailable'}
            </strong>
            <p>{containerRuntime.message} {containerRuntime.remediation ?? ''}</p>
          </div>
          <button class="button secondary" disabled={refreshingVpns} onclick={refreshVpns}>
            Check again
          </button>
        </div>
      {/if}
      {#if hostTun && !hostTun.intercepts_host_applications}
        <div class="banner provider" role="alert">
          <div>
            <strong>Host traffic is not being intercepted</strong>
            <p>
              {hostTun.message} Connections can still be started, but applications on this
              machine will not use them.
            </p>
          </div>
        </div>
      {:else if hostTun && !hostTun.capabilities.manages_system_resolver}
        <div class="banner provider" role="status">
          <div>
            <strong>Names that only resolve inside a tunnel will not resolve here</strong>
            <p>
              {hostTun.label} does not manage this system's resolver, so routing works but
              tunnel-only host names must be reached by address or through a local alias.
            </p>
          </div>
        </div>
      {/if}
      {#if displayedOperation}
        <div class="operation-banner" aria-live="polite">
          <span></span>
          <div><strong>{displayedOperation.message}</strong><p>{displayedOperation.step.replaceAll('_', ' ')}</p></div>
        </div>
      {/if}

      {#if loading}
        <section class="loading-state">
          <span></span><p>Reading local configuration…</p>
        </section>
      {:else}
        <section class="summary" aria-label="Connection summary">
          <div><span>Configured VPNs</span><strong>{vpns.length}</strong></div>
          <div><span>Connected</span><strong>{vpns.filter((vpn) => vpn.status === 'connected').length}</strong></div>
          <div><span>Owned routes</span><strong>{vpns.reduce((count, vpn) => count + vpn.routes.length, 0)}</strong></div>
          <div><span>Host readiness</span><strong class:ok={prerequisites?.ready}>{prerequisites?.ready ? 'Ready' : 'Action needed'}</strong></div>
        </section>

        <section id="routes" class="vpn-section" aria-labelledby="vpn-title">
          <div class="section-heading">
            <div>
              <p class="eyebrow">Isolated tunnels</p>
              <h2 id="vpn-title">Your connections</h2>
            </div>
            <div class="route-actions">
              <p>Destination ownership is exclusive across VPNs.</p>
              {#if hasPendingRoutes}
                <button
                  class="button apply"
                  disabled={activeOperation !== null || !singBoxServiceReady}
                  title={!singBoxServiceReady ? 'The Sing-box Service must be running before routes can be applied.' : undefined}
                  onclick={() => applyRoutes(false)}
                >Apply pending routes</button>
                {#if !singBoxServiceReady}
                  <small class="route-recommendation">
                    {singBoxBinaryReady
                      ? 'Set up or start the Sing-box Service before applying routes.'
                      : 'Install sing-box, then set up the routing service before applying routes.'}
                    <a href="#prerequisites">Open service setup</a>
                  </small>
                {/if}
              {:else}
                <button
                  class="button secondary"
                  disabled={activeOperation !== null || !singBoxServiceReady}
                  title={!singBoxServiceReady ? 'The Sing-box Service must be running before routes can be reapplied.' : undefined}
                  onclick={() => applyRoutes(true)}
                >Reapply all routes</button>
              {/if}
            </div>
          </div>

          {#if vpns.length}
            <div class="vpn-grid">
              {#each vpns as vpn (vpn.id)}
                <VpnCard
                  {vpn}
                  runtimeAvailable={containerRuntimeReady}
                  busy={activeOperation !== null || Boolean(vpnOperations[vpn.id])}
                  stopping={Boolean(stoppingVpns[vpn.id])}
                  allowStopWhileBusy={Boolean(vpnOperations[vpn.id])}
                  onroutes={(item) => {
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
              <div class="empty-mark">↗</div>
              <h3>No connections yet</h3>
              <p>Importing a connection keeps profiles and credentials on this machine.</p>
              <button class="button" onclick={() => (showWizard = true)}>Add your first connection</button>
              <small>Profiles and credentials stay under the local project directory.</small>
            </div>
          {/if}
        </section>

        {#if prerequisites}
          <div id="prerequisites">
            <PrerequisitePanel
              report={prerequisites}
              busy={checking || activeOperation !== null || hasVpnOperations}
              oncheck={check}
              oninstall={installSingBox}
              onsetup={setupSingBoxService}
              onstop={stopSingBoxService}
              onuninstall={uninstallSingBoxService}
              onlogs={() => (showServiceLogs = true)}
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
    onclose={() => {
      selectedVpn = null;
    }}
    onsaved={routeSaved}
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
    busy={activeOperation !== null || Boolean(vpnOperations[vpnToRemove.id])}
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
  .route-recommendation a { display: block; margin-top: 0.2rem; color: var(--blue); }
  .route-actions .apply { min-height: 2.2rem; padding: 0.45rem 0.7rem; border-color: var(--amber); color: #180f02; background: var(--amber); }
  @media (max-width: 760px) { .route-actions { align-items: start; } .route-actions p, .route-recommendation { text-align: left; } }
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

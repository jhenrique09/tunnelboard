<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import type { TunnelBoardClient } from '#lib/api/client.ts';
  import type { ApplicationPreferences } from '#lib/api/types.ts';
  import type { ThemePreference } from '#lib/theme.ts';
  import type { DashboardState } from '#lib/dashboard/dashboardState.svelte.ts';
  import type { DialogHandlers, DialogState } from '#lib/dashboard/dialogState.svelte.ts';
  import { isVpnRoute } from '#lib/routeGroups.ts';
  import AboutDialog from './AboutDialog.svelte';
  import ApplicationSettingsDialog from './ApplicationSettingsDialog.svelte';
  import AuthChallengeDialog from './AuthChallengeDialog.svelte';
  import ComposeLogsDialog from './ComposeLogsDialog.svelte';
  import ConfirmationDialog from './ConfirmationDialog.svelte';
  import ConnectionGroupManager from './ConnectionGroupManager.svelte';
  import ConnectionOrganizationDialog from './ConnectionOrganizationDialog.svelte';
  import ConnectionSettingsDialog from './ConnectionSettingsDialog.svelte';
  import ConnectionTransferDialog from './ConnectionTransferDialog.svelte';
  import ConnectionWizard from './ConnectionWizard.svelte';
  import DiagnosticsDialog from './DiagnosticsDialog.svelte';
  import GatewayCertificateDialog from './GatewayCertificateDialog.svelte';
  import NameLookupDialog from './NameLookupDialog.svelte';
  import RemoveVpnDialog from './RemoveVpnDialog.svelte';
  import RouteChangeReviewDialog from './RouteChangeReviewDialog.svelte';
  import RouteDialog from './RouteDialog.svelte';
  import RouteOverlapDialog from './RouteOverlapDialog.svelte';
  import RoutingHistoryDialog from './RoutingHistoryDialog.svelte';
  import RouteSyncReview from './RouteSyncReview.svelte';
  import ServiceLogsDialog from './ServiceLogsDialog.svelte';
  import UpdateDialog from './UpdateDialog.svelte';

  let {
    client,
    dashboard,
    dialogs,
    preferences,
    themePreference,
    savingPreferences,
    settingsFailure,
    handlers
  }: {
    client: TunnelBoardClient;
    dashboard: DashboardState;
    dialogs: DialogState;
    preferences: ApplicationPreferences | null;
    themePreference: ThemePreference;
    savingPreferences: boolean;
    settingsFailure: string;
    handlers: DialogHandlers;
  } = $props();

  function routeSyncTarget() {
    return dashboard.vpns.find((vpn) => vpn.id === dialogs.routeSyncConnection) ?? null;
  }

  const configurationDriver = $derived(
    dialogs.vpnToConfigure
      ? dashboard.drivers.find((driver) => driver.kind === dialogs.vpnToConfigure?.driver)
      : undefined
  );
</script>

{#if dialogs.routeReview || dialogs.routeReviewLoading}
  <RouteChangeReviewDialog
    review={dialogs.routeReview}
    force={dialogs.routeReviewForce}
    busy={dashboard.connectionActionsBusy}
    onclose={() => dialogs.closeRouteReview()}
    onconfirm={() => handlers.applyReviewedRoutes(dialogs.routeReviewForce, dialogs.routeReview!)}
    onhistory={() => { dialogs.closeRouteReview(); dialogs.routingHistoryOpen = true; }}
  />
{/if}

{#if dialogs.routeSyncConnection}
  {#key dialogs.routeSyncConnection}
    <RouteSyncReview
      {client}
      connection={dialogs.routeSyncConnection}
      onclose={() => dialogs.closeRouteSyncReview()}
      onsaved={handlers.routeSaved}
      onbusy={(busy) => (dialogs.routeSyncBusy = busy)}
      onapply={(review) => {
        dialogs.closeRouteSyncReview();
        handlers.applyReviewedRoutes(false, review);
      }}
      onresourcesetup={() => {
        const vpn = routeSyncTarget();
        dialogs.closeRouteSyncReview();
        if (vpn) dialogs.resourceSetupVpn = vpn;
      }}
    />
  {/key}
{/if}

{#if dialogs.nameLookupOpen}
  <NameLookupDialog
    {client}
    vpns={dashboard.vpns}
    pendingRoutes={dashboard.hasPendingRoutes}
    canApply={dashboard.singBoxServiceReady && !dashboard.connectionActionsBusy}
    onclose={() => (dialogs.nameLookupOpen = false)}
    onsaved={handlers.routeSaved}
    onapply={() => {
      dialogs.nameLookupOpen = false;
      handlers.applyPendingRoutes();
    }}
  />
{/if}

{#if dialogs.routingHistoryOpen}
  <RoutingHistoryDialog
    {client}
    onclose={() => (dialogs.routingHistoryOpen = false)}
    onrestored={handlers.routingRevisionRestored}
    vpnRouteCount={dashboard.vpns.reduce((count, vpn) => count + vpn.routes.filter(isVpnRoute).length, 0)}
    onoriginscleared={handlers.routeSaved}
  />
{/if}

{#if dialogs.selectedVpn}
  <RouteDialog
    vpn={dialogs.selectedVpn}
    vpns={dashboard.vpns}
    localNetworks={dashboard.localNetworks}
    {client}
    initialRoute={dialogs.routeCandidate}
    onclose={() => dialogs.closeRouteDialog()}
    onsaved={handlers.routeSaved}
    onreview={() => {
      const connection = dialogs.selectedVpn?.id;
      dialogs.closeRouteDialog();
      if (connection) dialogs.requestRouteSyncReview(connection);
    }}
  />
{/if}

{#if dialogs.routeOverlapDialogOpen}
  <RouteOverlapDialog
    overlaps={dashboard.routeOverlaps}
    vpns={dashboard.vpns}
    busy={dashboard.connectionActionsBusy}
    canApply={dashboard.singBoxServiceReady}
    onclose={() => (dialogs.routeOverlapDialogOpen = false)}
    onedit={(vpn) => dialogs.editOverlappingRoutes(vpn)}
    onapply={handlers.applyRoutesFromOverlaps}
  />
{/if}

{#if dialogs.debugSessionVpn}
  {#key dialogs.debugSessionVpn.id}
    <DiagnosticsDialog
      vpn={dialogs.debugSessionVpn}
      {client}
      open={dialogs.diagnosticsOpen}
      initialDestination={dialogs.diagnosticPrefill?.destination ?? ''}
      initialPort={dialogs.diagnosticPrefill?.port ?? null}
      onclose={() => dialogs.closeDiagnostics()}
      onaction={handlers.diagnosticAction}
    />
  {/key}
{/if}

{#if dialogs.vpnToRemove}
  <RemoveVpnDialog
    vpn={dialogs.vpnToRemove}
    busy={dashboard.vpnActionBusy(dialogs.vpnToRemove.id)}
    onclose={() => (dialogs.vpnToRemove = null)}
    onconfirm={handlers.removeVpn}
  />
{/if}

{#if dialogs.vpnToOrganize}
  <ConnectionOrganizationDialog
    vpn={dialogs.vpnToOrganize}
    groups={dashboard.organizationGroups.map((group) => group.name)}
    busy={dashboard.organizationBusy}
    onclose={() => (dialogs.vpnToOrganize = null)}
    onsave={(favorite, group) => dialogs.vpnToOrganize && handlers.saveOrganization(dialogs.vpnToOrganize, favorite, group)}
  />
{/if}

{#if dialogs.groupManagerOpen}
  <ConnectionGroupManager
    groups={dashboard.organizationGroups}
    connections={dashboard.vpns}
    busy={dashboard.organizationBusy || dashboard.connectionActionsBusy || Boolean(dialogs.confirmation)}
    onclose={() => (dialogs.groupManagerOpen = false)}
    onrename={handlers.renameGroup}
    onremove={handlers.clearGroup}
    onmembership={handlers.updateGroupMembership}
  />
{/if}

{#if dialogs.vpnToConfigure && configurationDriver}
  <ConnectionSettingsDialog
    vpn={dialogs.vpnToConfigure}
    driver={configurationDriver}
    {client}
    onclose={() => (dialogs.vpnToConfigure = null)}
    onsaved={handlers.configurationSaved}
  />
{/if}

{#if dialogs.showServiceLogs}
  <ServiceLogsDialog {client} onclose={() => (dialogs.showServiceLogs = false)} />
{/if}

{#if dialogs.logVpnName}
  <ComposeLogsDialog
    vpnName={dialogs.logVpnName}
    {client}
    reason={dialogs.logReason}
    onclose={() => dialogs.closeLogs()}
  />
{/if}

{#if dialogs.showWizard || dialogs.resourceSetupVpn}
  <ConnectionWizard
    {client}
    drivers={dashboard.drivers}
    resumeVpn={dialogs.resourceSetupVpn}
    runtime={dashboard.containerRuntime}
    rootfulSwitching={dashboard.rootfulSwitching}
    rootfulFailure={dashboard.rootfulFailure}
    onenablerootful={handlers.enableRootful}
    onclose={() => dialogs.closeWizard()}
    oncreated={handlers.vpnCreated}
    onapplyroutes={(review) => {
      dialogs.closeWizard();
      handlers.applyReviewedRoutes(false, review);
    }}
  />
{/if}

{#if dialogs.transferMode}
  <ConnectionTransferDialog
    mode={dialogs.transferMode}
    vpns={dashboard.vpns}
    {client}
    onclose={() => (dialogs.transferMode = null)}
    onimported={handlers.connectionsImported}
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

{#if dialogs.confirmation}
  <ConfirmationDialog
    eyebrow={dialogs.confirmation.eyebrow}
    title={dialogs.confirmation.title}
    message={dialogs.confirmation.message}
    confirmLabel={dialogs.confirmation.confirmLabel}
    danger={dialogs.confirmation.danger}
    onclose={() => (dialogs.confirmation = null)}
    onconfirm={() => dialogs.acceptConfirmation()}
  />
{/if}

{#if dialogs.aboutOpen}
  <AboutDialog
    applicationVersion={dashboard.systemInfo?.application_version ?? 'dev'}
    apiVersion={dashboard.systemInfo?.api_version ?? 'v1'}
    buildChannel={dashboard.systemInfo?.build_channel ?? 'development'}
    sourceCommit={dashboard.systemInfo?.source_commit ?? null}
    buildTarget={dashboard.systemInfo?.build_target ?? null}
    packageFormat={dashboard.systemInfo?.package_format ?? 'checkout'}
    onclose={() => (dialogs.aboutOpen = false)}
  />
{/if}

{#if dialogs.updatesOpen}
  <UpdateDialog {client} onclose={() => (dialogs.updatesOpen = false)} />
{/if}

{#if dialogs.settingsOpen && preferences}
  <ApplicationSettingsDialog
    {preferences}
    {themePreference}
    busy={savingPreferences}
    blocked={Boolean(dialogs.confirmation)}
    error={settingsFailure}
    onclose={handlers.closeApplicationSettings}
    onsave={handlers.saveApplicationPreferences}
    onprepareuninstall={handlers.prepareApplicationUninstall}
  />
{/if}

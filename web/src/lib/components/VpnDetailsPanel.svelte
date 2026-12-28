<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { FolderPlus, Play, RotateCw, ScrollText, Settings, Square, Stethoscope, Trash, X } from '@lucide/svelte';
  import type { FavoriteService, VpnSummary } from '#lib/api/types.ts';
  import type { ConnectionActions } from '#lib/connectionActions.ts';
  import { authPrompt, healthLabel, identityWarning, isContainerRunning, isReconnecting, pendingOperatorSignIn } from '#lib/vpnTypes.ts';
  import { formatClockDuration, formatMessage, formatNumber, formatTime, t, type MessageId } from '#lib/i18n.ts';
  import FavoriteServiceDialog from './FavoriteServiceDialog.svelte';
  import { canCopyService, canOpenService, serviceAvailabilityMessage } from '#lib/favoriteServices.ts';
  import { needsResourceSetup } from '#lib/resourceSetup.ts';
  import { currentLifecycleAction, lifecycleActionEnabled, needsHostRouting } from '#lib/lifecycleAction.ts';
  import { isVpnRoute, routeFilterAvailable, routesAreGrouped, visibleRouteGroups, type RouteGroupFilter as GroupFilter } from '#lib/routeGroups.ts';
  import RouteGroupFilter from './RouteGroupFilter.svelte';
  import type { RouteSyncMode } from '#lib/api/types.ts';
  import { routeSyncCheckedLine, routeSyncCountRows, routeSyncInstrumentation, routeSyncStatusLine, routeUpdateMark } from '#lib/routeSyncStatus.ts';

  let {
    vpn,
    now,
    runtimeAvailable = true,
    routingAvailable = true,
    busy = false,
    cancelling = false,
    checking = false,
    actions
  }: {
    vpn: VpnSummary;
    now: number;
    runtimeAvailable?: boolean;
    routingAvailable?: boolean;
    busy?: boolean;
    cancelling?: boolean;
    checking?: boolean;
    actions: ConnectionActions;
  } = $props();
  let serviceEditor = $state<FavoriteService | null | undefined>(undefined);
  let groupFilter = $state<GroupFilter>('all');
  const routeGroups = $derived(visibleRouteGroups(vpn.routes, groupFilter));
  const routesGrouped = $derived(routesAreGrouped(vpn.routes));
  const sync = $derived(vpn.route_sync ?? null);
  const syncMark = $derived(routeUpdateMark(vpn));

  async function changeMode(select: HTMLSelectElement): Promise<void> {
    const previous = sync?.mode ?? 'notify';
    const saved = await actions.setRouteUpdateMode(vpn, select.value as RouteSyncMode);
    if (!saved) select.value = previous;
  }
  const syncModes: Array<{ value: RouteSyncMode; label: MessageId }> = [
    { value: 'off', label: 'route_sync_mode_off' },
    { value: 'notify', label: 'route_sync_mode_notify' },
    { value: 'sync_automatically', label: 'route_sync_mode_sync_automatically' }
  ];

  const statusMessages: Record<string, MessageId> = {
    connected: 'status_connected', connecting: 'status_connecting', auth_required: 'status_auth_required',
    untrusted: 'status_untrusted', degraded: 'status_degraded', failed: 'status_failed',
    stopped: 'status_stopped', unknown: 'status_unknown'
  };

  const challenge = $derived(pendingOperatorSignIn(vpn));
  const lifecycle = $derived(currentLifecycleAction(vpn));
  const lifecycleEnabled = $derived(lifecycleActionEnabled(lifecycle, { runtimeAvailable, routingAvailable, busy, cancelling }));
  const routingBlock = $derived(
    !routingAvailable && needsHostRouting(lifecycle) ? t('error_host_routing_inactive') : undefined
  );

  function uptime(timestamp: string | null): string {
    if (!timestamp) return '—';
    return formatClockDuration(Math.max(0, Math.floor((now - new Date(timestamp).getTime()) / 1000)));
  }

  function statusCopy(): string {
    if (!runtimeAvailable) return t('card_runtime_stopped');
    if (challenge) return authPrompt(challenge);
    if (identityWarning(vpn)) return identityWarning(vpn) ?? '';
    if (isReconnecting(vpn)) return formatMessage(vpn.driver_message_code, vpn.driver_message_arguments);
    if (vpn.operator_error_code) return formatMessage(vpn.operator_error_code, vpn.operator_error_arguments);
    return t(statusMessages[vpn.status] ?? 'status_unknown');
  }

  function routeType(kind: string): string {
    if (kind === 'domain') return t('route_domain');
    if (kind === 'ip') return t('route_ip');
    return t('route_network');
  }

  function availability(service: FavoriteService): string {
    return t(serviceAvailabilityMessage(service));
  }
</script>

<aside data-vpn-details aria-label={t('page_connection_details')}>
  <div class="identity">
    <div>
      <h2>{vpn.name}</h2>
      <p class:connected={vpn.status === 'connected'} class:warning={vpn.status === 'connecting' || vpn.status === 'auth_required' || vpn.status === 'degraded'} class:error={vpn.status === 'failed' || vpn.status === 'untrusted'}>{statusCopy()}</p>
    </div>
    <button class="icon-button close-details" aria-label={t('page_connection_details_close')} onclick={() => actions.closeDetails()}><X size={17} /></button>
  </div>

  {#if isReconnecting(vpn) && vpn.operator_error_code}
    <p class="reconnect-detail">{formatMessage(vpn.operator_error_code, vpn.operator_error_arguments)}</p>
  {/if}

  <!-- The same choice as the connection's row (lib/lifecycleAction.ts). -->
  {#if lifecycle.kind !== 'none'}
    <div class="lifecycle">
      {#if lifecycle.kind === 'sign-in'}
        <button class="button" disabled={!lifecycleEnabled} onclick={() => actions.signIn(vpn)}>{lifecycle.challenge.gateway_certificate_sha256 ? t('card_review_certificate') : t('sign_in_action')}</button>
        <button class="button secondary" disabled={!lifecycleEnabled} onclick={() => actions.cancel(vpn)}><X size={15} /> {t('sign_in_cancel')}</button>
      {:else if lifecycle.kind === 'recreate'}
        <button class="button" disabled={!lifecycleEnabled} title={routingBlock} onclick={() => actions.lifecycle(vpn, 'restart')}><RotateCw size={15} /> {t('card_recreate')}</button>
      {:else if lifecycle.kind === 'cancel'}
        <button class="button" disabled={!lifecycleEnabled} onclick={() => actions.cancel(vpn)}><Square size={14} /> {t('common_cancel')}</button>
      {:else if lifecycle.kind === 'stop'}
        <button class="button" disabled={!lifecycleEnabled} onclick={() => actions.lifecycle(vpn, 'stop')}><Square size={14} /> {t('card_stop')}</button>
      {:else if lifecycle.kind === 'start'}
        <button class="button" disabled={!lifecycleEnabled} title={routingBlock} onclick={() => actions.lifecycle(vpn, 'start')}><Play size={15} /> {t('card_start')}</button>
      {/if}
    </div>
  {/if}

  <dl class="facts">
    <div><dt>{t('organization_favorite')}</dt><dd>{vpn.favorite ? t('common_yes') : t('common_no')}</dd></div>
    <div><dt>{t('organization_group')}</dt><dd>{vpn.group ?? t('organization_ungrouped')}</dd></div>
    <div><dt>{t('card_local_endpoint')}</dt><dd>127.0.0.1:{vpn.socks_port}</dd></div>
    <div><dt>{t('card_health')}</dt><dd class:connected={vpn.health === 'healthy'}>{healthLabel(vpn.health)}</dd></div>
    <div><dt>{t('card_uptime')}</dt><dd>{uptime(vpn.connected_since)}</dd></div>
    <div><dt>{t('card_disconnects')}</dt><dd>{formatNumber(vpn.restart_count)}</dd></div>
  </dl>

  <div class="secondary-actions" role="group" aria-label={t('card_connection_actions')}>
    <div class="action-grid">
      <button disabled={busy} onclick={() => actions.organize(vpn)}><FolderPlus size={15} /><span>{t('organization_group_action')}</span></button>
      <button disabled={!runtimeAvailable || busy || vpn.status !== 'stopped'} title={vpn.status !== 'stopped' ? t('card_stop_before_edit') : undefined} onclick={() => actions.configure(vpn)}><Settings size={15} /><span>{t('card_open_settings')}</span></button>
      <button disabled={!runtimeAvailable || busy} onclick={() => actions.logs(vpn)}><ScrollText size={15} /><span>{t('card_view_logs')}</span></button>
      <button disabled={!runtimeAvailable || busy || !isContainerRunning(vpn)} title={!isContainerRunning(vpn) ? t('card_debug_running_only') : undefined} onclick={() => actions.debug(vpn)}><Stethoscope size={15} /><span>{t('card_debug_short')}</span></button>
    </div>
    <div class="danger-zone">
      <button class="danger" disabled={!runtimeAvailable || busy} title={t('card_remove_connection_deletes')} onclick={() => actions.remove(vpn)}><Trash size={14} /><span>{t('card_remove_connection')}</span></button>
    </div>
  </div>

  {#if needsResourceSetup(vpn.resource_setup.state)}
    <button class="setup-action" disabled={busy} onclick={() => actions.finishSetup(vpn)}>{t('resource_setup_finish')}</button>
  {/if}

  <div class="routes-heading">
    <h3>{t('card_routes')}</h3>
    <button disabled={!runtimeAvailable || busy} onclick={() => actions.routes(vpn)}>{t('common_edit')}</button>
  </div>

  {#if vpn.routes.length}
    {#if routeFilterAvailable(vpn.routes)}
      <div class="route-filter"><RouteGroupFilter routes={vpn.routes} bind:value={groupFilter} /></div>
    {/if}
    {#each routeGroups as group (group.key)}
      {#if routesGrouped}
        <h4 class="route-group-heading">{t(group.key === 'vpn' ? 'route_group_vpn' : 'route_group_manual')} <span>{group.routes.length}</span></h4>
      {/if}
      <div class="route-list">
        {#each group.routes as route (`${route.kind}:${route.value}`)}
          <div>
            <span class="route-value">
              <code>{route.value}</code>
              {#if isVpnRoute(route)}<span class="vpn-badge" role="img" aria-label={t('route_vpn_badge_label')} title={t('route_vpn_badge_label')}>{t('route_vpn_badge')}</span>{/if}
            </span>
            <span class:pending={vpn.routes_pending_apply}>{vpn.routes_pending_apply ? t('card_routes_pending') : route.alias || routeType(route.kind)}</span>
          </div>
        {/each}
      </div>
    {/each}
  {:else}
    <p class="empty-routes">{t('card_no_routes')}</p>
  {/if}

  {#if vpn.routes_pending_apply}
    <div class="pending-note">
      <strong>{t('card_routes_pending')}</strong>
      <p>{t('card_pending_description')}</p>
    </div>
  {/if}

  {#if vpn.route_sync !== undefined}
    <section class="vpn-networks" aria-labelledby={`vpn-networks-${vpn.id}`}>
      <div class="routes-heading services-heading">
        <h3 id={`vpn-networks-${vpn.id}`}>{t('route_sync_details_title')}</h3>
        <button disabled={busy} onclick={() => actions.reviewRouteUpdates(vpn)}>{t('route_sync_review_action')}</button>
      </div>
      <p class={['sync-status', syncMark?.tone]}>{routeSyncStatusLine(sync)}</p>
      {#if routeSyncCheckedLine(sync)}<p class="sync-meta">{routeSyncCheckedLine(sync)}</p>{/if}
      {#if sync?.changing}<p class="sync-meta warning">{t('route_sync_changing')}</p>{/if}
      {#if sync?.empty_offer && sync.status !== 'in_sync'}<p class="sync-meta">{t('route_sync_status_empty')}</p>{/if}
      {#if routeSyncCountRows(sync).length}
        <dl class="facts sync-counts">
          {#each routeSyncCountRows(sync) as row (row.key)}<div><dt>{row.label}</dt><dd>{formatNumber(row.count)}</dd></div>{/each}
        </dl>
      {/if}
      <div class="sync-actions">
        <button class="button secondary" disabled={busy || checking || !vpn.container_running} aria-busy={checking} title={!vpn.container_running ? t('error_route_sync_not_running') : undefined} onclick={() => actions.checkRouteUpdates(vpn)}>{checking ? t('route_sync_checking') : t('route_sync_check_now')}</button>
        <label>
          <span>{t('route_sync_mode')}</span>
          <select value={sync?.mode ?? 'notify'} disabled={busy} onchange={(event) => changeMode(event.currentTarget)}>
            {#each syncModes as mode (mode.value)}<option value={mode.value}>{t(mode.label)}</option>{/each}
          </select>
        </label>
      </div>
      {#if sync?.mode === 'sync_automatically'}<p class="sync-meta">{t('route_sync_mode_help')}</p>{/if}
      {#if routeSyncInstrumentation(sync).length}
        <dl class="facts sync-counts">
          {#each routeSyncInstrumentation(sync) as row (row.key)}<div><dt>{row.label}</dt><dd>{row.value}</dd></div>{/each}
        </dl>
      {/if}
    </section>
  {/if}

  <div class="routes-heading services-heading">
    <h3>{t('services_title')}</h3>
    <button disabled={busy} onclick={() => (serviceEditor = null)}>{t('services_add')}</button>
  </div>
  {#if vpn.services.length}
    <div class="service-list">
      {#each vpn.services as service (service.id)}
        <article>
          <div class="service-title"><strong>{service.name}</strong><code>{service.address}</code></div>
          <div class="service-state" class:connected={service.probe?.status === 'available' && !service.probe.stale} class:pending={!service.routing_complete}>{availability(service)}{#if service.probe} · {formatTime(service.probe.completed_at)} · {service.probe.elapsed_ms} ms{/if}</div>
          <div class="service-actions">
            <button disabled={busy || !service.routing_complete} onclick={() => actions.testService(vpn, service)}>{t('services_test')}</button>
            {#if service.protocol === 'http' || service.protocol === 'https'}<button disabled={busy || !canOpenService(service)} onclick={() => actions.runServiceAction(vpn, service, 'open')}>{t('services_open')}</button>{/if}
            <button disabled={busy || !canCopyService(service)} onclick={() => actions.runServiceAction(vpn, service, 'copy')}>{t('services_copy')}</button>
            <button disabled={busy} onclick={() => (serviceEditor = service)}>{t('common_edit')}</button>
            <button disabled={busy} onclick={() => actions.removeService(vpn, service)}>{t('common_remove')}</button>
            {#if service.probe?.status === 'unavailable'}<button disabled={busy} onclick={() => actions.diagnoseService(vpn, service)}>{t('services_diagnose')}</button>{/if}
          </div>
        </article>
      {/each}
    </div>
  {:else}
    <p class="empty-routes">{t('services_empty')}</p>
  {/if}
  {#if vpn.legacy_checks.test_hosts.length || vpn.legacy_checks.databases.length}
    <p class="legacy-checks">{t('services_legacy_checks', { count: vpn.legacy_checks.test_hosts.length + vpn.legacy_checks.databases.length })} <button disabled={busy} onclick={() => actions.convertLegacyServices(vpn)}>{t('services_convert_legacy')}</button></p>
  {/if}

</aside>

{#if serviceEditor !== undefined}
  <FavoriteServiceDialog service={serviceEditor} {busy} onclose={() => (serviceEditor = undefined)} onsave={(value) => actions.saveService(vpn, serviceEditor ?? null, value)} onsaved={() => (serviceEditor = undefined)} />
{/if}

<style>
  aside { display: flex; width: 24.5rem; flex: 0 0 auto; flex-direction: column; padding: 1.625rem 1.5rem 1.5rem; border-left: 1px solid var(--line); background: var(--card); }
  .identity { display: grid; min-width: 0; grid-template-columns: minmax(0, 1fr) auto; align-items: start; gap: 1rem; }
  .identity h2 { font-size: 1.375rem; line-height: 1.875rem; font-weight: 500; overflow-wrap: anywhere; }
  .identity p { margin: 0.375rem 0 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.35; }
  .identity .close-details { margin: -0.2rem -0.35rem 0 0; }
  .identity p.connected, dd.connected { color: var(--ok); }
  .identity p.warning { color: var(--warn); }
  .identity p.error { color: var(--danger); }
  .reconnect-detail { margin: 0.85rem 0 0; color: var(--ink3); font-size: 0.78rem; line-height: 1.45; }
  .facts { display: flex; flex-direction: column; gap: 0.85rem; margin: 1.4rem 0 0; }
  .facts div { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; }
  dt { color: var(--ink3); font-size: 0.8rem; }
  dd { margin: 0; color: var(--ink); font-family: "Google Sans Code", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; font-variant-numeric: tabular-nums; text-align: right; }
  .setup-action { margin-top: 1.25rem; padding: .65rem .8rem; border: 1px solid var(--line2); border-radius: 8px; color: var(--acc); background: var(--sunk); text-align: left; }
  .routes-heading { display: flex; align-items: baseline; justify-content: space-between; margin-top: 1.65rem; }
  .routes-heading h3 { font-size: 0.94rem; }
  .routes-heading button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: 0.8rem; }
  .routes-heading button:hover:not(:disabled) { color: var(--ink); }
  .route-list { display: flex; flex-direction: column; gap: 0.7rem; margin-top: 0.8rem; }
  .route-list div { display: flex; min-width: 0; align-items: baseline; justify-content: space-between; gap: 0.85rem; }
  code { overflow: hidden; color: var(--ink); font-family: "Google Sans Code", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; text-overflow: ellipsis; white-space: nowrap; }
  .route-list > div > span:last-child { flex: 0 0 auto; color: var(--ink3); font-size: 0.76rem; }
  .route-filter { margin-top: 0.75rem; }
  .route-group-heading { display: flex; align-items: baseline; gap: 0.4rem; margin: 0.95rem 0 0; color: var(--ink2); font-size: 0.78rem; font-weight: 500; }
  .route-group-heading span { color: var(--ink3); font-variant-numeric: tabular-nums; }
  .route-value { display: flex; min-width: 0; align-items: center; gap: 0.4rem; }
  .vpn-badge { flex: 0 0 auto; padding: 0.02rem 0.3rem; border: 1px solid color-mix(in srgb, var(--acc) 35%, var(--line)); border-radius: 5px; color: var(--acc); background: var(--acc-soft); font-size: 0.62rem; font-weight: 600; letter-spacing: 0.02em; }
  .route-list > div > span.pending { color: var(--warn); }
  .empty-routes { margin: 0.8rem 0 0; color: var(--ink3); font-size: 0.8rem; }
  .pending-note { margin-top: 1.15rem; padding-top: 1.1rem; border-top: 1px solid var(--line); }
  .pending-note strong { color: var(--warn); font-size: 0.84rem; font-weight: 500; }
  .pending-note p { margin: 0.4rem 0 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.5; }
  .sync-status { margin: 0.6rem 0 0; color: var(--ink2); font-size: 0.8rem; line-height: 1.45; }
  .sync-status.info { color: var(--acc); }
  .sync-status.warning, .sync-meta.warning { color: var(--warn); }
  .sync-meta { margin: 0.3rem 0 0; color: var(--ink3); font-size: 0.74rem; line-height: 1.45; }
  .sync-counts { gap: 0.5rem; margin-top: 0.75rem; }
  .sync-actions { display: flex; flex-wrap: wrap; align-items: end; gap: 0.6rem; margin-top: 0.8rem; }
  .sync-actions .button { min-height: 2.1rem; padding-block: 0.35rem; font-size: 0.78rem; }
  .sync-actions label { display: grid; gap: 0.25rem; color: var(--ink3); font-size: 0.72rem; }
  .sync-actions select { min-height: 2.1rem; font-size: 0.78rem; }
  .services-heading { margin-top: 1.35rem; padding-top: 1.15rem; border-top: 1px solid var(--line); }
  .service-list { display: grid; gap: .65rem; margin-top: .8rem; }
  .service-list article { padding: .7rem; border: 1px solid var(--line); border-radius: .55rem; }
  .service-title { display: flex; justify-content: space-between; gap: .6rem; }
  .service-title strong { overflow: hidden; font-size: .82rem; font-weight: 500; text-overflow: ellipsis; white-space: nowrap; }
  .service-state, .legacy-checks { margin-top: .35rem; color: var(--ink3); font-size: .72rem; }
  .service-state.connected { color: var(--ok); }
  .service-state.pending { color: var(--warn); }
  .service-actions { display: flex; flex-wrap: wrap; gap: .65rem; margin-top: .55rem; }
  .service-actions button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: .73rem; }
  .legacy-checks button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: inherit; }
  .lifecycle { display: flex; flex-wrap: wrap; gap: .5rem; margin-top: 1rem; }
  .lifecycle .button { min-height: 2.25rem; padding-block: .45rem; }
  .secondary-actions { display: grid; gap: .45rem; margin-top: 1.25rem; padding-top: 1rem; border-top: 1px solid var(--line); }
  .action-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .45rem; }
  .action-grid button, .danger-zone button { display: flex; min-width: 0; min-height: 2.35rem; align-items: center; gap: .5rem; padding: .5rem .65rem; border: 1px solid var(--line); border-radius: 8px; color: var(--ink2); background: var(--sunk); font-size: .76rem; text-align: left; }
  .action-grid button span, .danger-zone button span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .action-grid button:hover:not(:disabled) { color: var(--ink); border-color: var(--line2); background: color-mix(in srgb, var(--sunk) 70%, var(--card)); }
  .danger-zone { display: flex; justify-content: flex-end; padding-top: .15rem; }
  .danger-zone button { min-height: 2rem; padding: .35rem .55rem; border-color: transparent; color: var(--danger); background: transparent; }
  .danger-zone button:hover:not(:disabled) { border-color: color-mix(in srgb, var(--danger) 35%, transparent); background: color-mix(in srgb, var(--danger) 7%, transparent); }
  @media (max-width: 980px) { aside { width: 100%; border-top: 1px solid var(--line); border-left: 0; } }
  @media (max-width: 520px) { aside { padding-inline: 1rem; } .facts div { align-items: flex-start; flex-direction: column; gap: 0.2rem; } dd { text-align: left; } }
</style>

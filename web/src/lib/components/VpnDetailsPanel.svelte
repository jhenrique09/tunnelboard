<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import type { FavoriteService, FavoriteServiceInput, VpnSummary } from '$lib/api/types';
  import { authPrompt, healthLabel, isReconnecting, pendingOperatorSignIn } from '$lib/vpnTypes';
  import { formatClockDuration, formatMessage, formatNumber, formatTime, t, type MessageId } from '$lib/i18n';
  import FavoriteServiceDialog from './FavoriteServiceDialog.svelte';
  import { canCopyService, canOpenService, serviceAvailabilityMessage } from '$lib/favoriteServices';
  import { needsResourceSetup } from '$lib/resourceSetup';

  let {
    vpn,
    now,
    runtimeAvailable = true,
    busy = false,
    onroutes,
    onlogs,
    ondebug,
    onconfigure,
    onorganize,
    onsetup,
    onremove,
    onservicesave,
    onserviceremove,
    onservicetest,
    onserviceaction,
    onservicediagnose,
    onlegacyconvert,
    onclose
  }: {
    vpn: VpnSummary;
    now: number;
    runtimeAvailable?: boolean;
    busy?: boolean;
    onroutes: (vpn: VpnSummary) => void;
    onlogs: (vpn: VpnSummary) => void;
    ondebug: (vpn: VpnSummary) => void;
    onconfigure: (vpn: VpnSummary) => void;
    onorganize: (vpn: VpnSummary) => void;
    onsetup: (vpn: VpnSummary) => void;
    onremove: (vpn: VpnSummary) => void;
    onservicesave: (vpn: VpnSummary, service: FavoriteService | null, value: FavoriteServiceInput) => void;
    onserviceremove: (vpn: VpnSummary, service: FavoriteService) => void;
    onservicetest: (vpn: VpnSummary, service: FavoriteService) => void;
    onserviceaction: (vpn: VpnSummary, service: FavoriteService, action: 'open' | 'copy') => void;
    onservicediagnose: (vpn: VpnSummary, service: FavoriteService) => void;
    onlegacyconvert: (vpn: VpnSummary) => void;
    onclose: () => void;
  } = $props();
  let serviceEditor = $state<FavoriteService | null | undefined>(undefined);

  const statusMessages: Record<string, MessageId> = {
    connected: 'status_connected', connecting: 'status_connecting', auth_required: 'status_auth_required',
    untrusted: 'status_untrusted', degraded: 'status_degraded', failed: 'status_failed',
    stopped: 'status_stopped', unknown: 'status_unknown'
  };

  const challenge = $derived(pendingOperatorSignIn(vpn));

  function uptime(timestamp: string | null): string {
    if (!timestamp) return '—';
    return formatClockDuration(Math.max(0, Math.floor((now - new Date(timestamp).getTime()) / 1000)));
  }

  function statusCopy(): string {
    if (!runtimeAvailable) return t('card_runtime_stopped');
    if (challenge) return authPrompt(challenge);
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
    <button class="icon-button close-details" aria-label={t('page_connection_details_close')} onclick={onclose}><X size={17} /></button>
  </div>

  {#if isReconnecting(vpn) && vpn.operator_error_code}
    <p class="reconnect-detail">{formatMessage(vpn.operator_error_code, vpn.operator_error_arguments)}</p>
  {/if}

  <dl class="facts">
    <div><dt>{t('organization_favorite')}</dt><dd>{vpn.favorite ? t('common_yes') : t('common_no')}</dd></div>
    <div><dt>{t('organization_group')}</dt><dd>{vpn.group ?? t('organization_ungrouped')}</dd></div>
    <div><dt>{t('card_local_endpoint')}</dt><dd>127.0.0.1:{vpn.socks_port}</dd></div>
    <div><dt>{t('card_health')}</dt><dd class:connected={vpn.health === 'healthy'}>{healthLabel(vpn.health)}</dd></div>
    <div><dt>{t('card_uptime')}</dt><dd>{uptime(vpn.connected_since)}</dd></div>
    <div><dt>{t('card_disconnects')}</dt><dd>{formatNumber(vpn.restart_count)}</dd></div>
  </dl>

  {#if needsResourceSetup(vpn.resource_setup.state)}
    <button class="setup-action" disabled={busy} onclick={() => onsetup(vpn)}>{t('resource_setup_finish')}</button>
  {/if}

  <div class="routes-heading">
    <h3>{t('card_routes')}</h3>
    <button disabled={!runtimeAvailable || busy} onclick={() => onroutes(vpn)}>{t('common_edit')}</button>
  </div>

  {#if vpn.routes.length}
    <div class="route-list">
      {#each vpn.routes as route (`${route.kind}:${route.value}`)}
        <div>
          <code>{route.value}</code>
          <span class:pending={vpn.routes_pending_apply}>{vpn.routes_pending_apply ? t('card_routes_pending') : route.alias || routeType(route.kind)}</span>
        </div>
      {/each}
    </div>
  {:else}
    <p class="empty-routes">{t('card_no_routes')}</p>
  {/if}

  {#if vpn.routes_pending_apply}
    <div class="pending-note">
      <strong>{t('card_routes_pending')}</strong>
      <p>{t('card_pending_description')}</p>
    </div>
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
            <button disabled={busy || !service.routing_complete} onclick={() => onservicetest(vpn, service)}>{t('services_test')}</button>
            {#if service.protocol === 'http' || service.protocol === 'https'}<button disabled={busy || !canOpenService(service)} onclick={() => onserviceaction(vpn, service, 'open')}>{t('services_open')}</button>{/if}
            <button disabled={busy || !canCopyService(service)} onclick={() => onserviceaction(vpn, service, 'copy')}>{t('services_copy')}</button>
            <button disabled={busy} onclick={() => (serviceEditor = service)}>{t('common_edit')}</button>
            <button disabled={busy} onclick={() => onserviceremove(vpn, service)}>{t('common_remove')}</button>
            {#if service.probe?.status === 'unavailable'}<button disabled={busy} onclick={() => onservicediagnose(vpn, service)}>{t('services_diagnose')}</button>{/if}
          </div>
        </article>
      {/each}
    </div>
  {:else}
    <p class="empty-routes">{t('services_empty')}</p>
  {/if}
  {#if vpn.legacy_checks.test_hosts.length || vpn.legacy_checks.databases.length}
    <p class="legacy-checks">{t('services_legacy_checks', { count: vpn.legacy_checks.test_hosts.length + vpn.legacy_checks.databases.length })} <button disabled={busy} onclick={() => onlegacyconvert(vpn)}>{t('services_convert_legacy')}</button></p>
  {/if}

  <div class="spacer"></div>
  <div class="footer-actions">
    <button disabled={busy} onclick={() => onorganize(vpn)}>{t('organization_edit')}</button>
    <button disabled={!runtimeAvailable || busy} onclick={() => onlogs(vpn)}>{t('card_view_logs')}</button>
    <button disabled={!runtimeAvailable || busy || !vpn.container_running} onclick={() => ondebug(vpn)}>{t('card_debug')}</button>
    <button disabled={!runtimeAvailable || busy || vpn.status !== 'stopped'} onclick={() => onconfigure(vpn)}>{t('card_open_settings')}</button>
    <span></span>
    <button class="danger" disabled={!runtimeAvailable || busy} onclick={() => onremove(vpn)}>{t('card_remove_short')}</button>
  </div>
</aside>

{#if serviceEditor !== undefined}
  <FavoriteServiceDialog service={serviceEditor} {busy} onclose={() => (serviceEditor = undefined)} onsave={(value) => { onservicesave(vpn, serviceEditor ?? null, value); serviceEditor = undefined; }} />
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
  .routes-heading button, .footer-actions button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: 0.8rem; }
  .routes-heading button:hover:not(:disabled), .footer-actions button:hover:not(:disabled) { color: var(--ink); }
  .route-list { display: flex; flex-direction: column; gap: 0.7rem; margin-top: 0.8rem; }
  .route-list div { display: flex; min-width: 0; align-items: baseline; justify-content: space-between; gap: 0.85rem; }
  code { overflow: hidden; color: var(--ink); font-family: "Google Sans Code", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; text-overflow: ellipsis; white-space: nowrap; }
  .route-list span { flex: 0 0 auto; color: var(--ink3); font-size: 0.76rem; }
  .route-list span.pending { color: var(--warn); }
  .empty-routes { margin: 0.8rem 0 0; color: var(--ink3); font-size: 0.8rem; }
  .pending-note { margin-top: 1.15rem; padding-top: 1.1rem; border-top: 1px solid var(--line); }
  .pending-note strong { color: var(--warn); font-size: 0.84rem; font-weight: 500; }
  .pending-note p { margin: 0.4rem 0 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.5; }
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
  .spacer { min-height: 1.25rem; flex: 1; }
  .footer-actions { display: flex; align-items: center; gap: 1rem; padding-top: 1.1rem; border-top: 1px solid var(--line); }
  .footer-actions span { flex: 1; }
  .footer-actions button { color: var(--ink2); }
  .footer-actions button.danger { color: var(--danger); }
  @media (max-width: 980px) { aside { width: 100%; border-top: 1px solid var(--line); border-left: 0; } }
  @media (max-width: 520px) { aside { padding-inline: 1rem; } .facts div { align-items: flex-start; flex-direction: column; gap: 0.2rem; } dd { text-align: left; } .footer-actions { flex-wrap: wrap; } .footer-actions span { display: none; } }
</style>

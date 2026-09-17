<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import type { VpnSummary } from '$lib/api/types';
  import { authPrompt, healthLabel, isReconnecting, pendingOperatorSignIn } from '$lib/vpnTypes';
  import { formatClockDuration, formatMessage, formatNumber, t, type MessageId } from '$lib/i18n';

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
    onremove,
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
    onremove: (vpn: VpnSummary) => void;
    onclose: () => void;
  } = $props();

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
  .spacer { min-height: 1.25rem; flex: 1; }
  .footer-actions { display: flex; align-items: center; gap: 1rem; padding-top: 1.1rem; border-top: 1px solid var(--line); }
  .footer-actions span { flex: 1; }
  .footer-actions button { color: var(--ink2); }
  .footer-actions button.danger { color: var(--danger); }
  @media (max-width: 980px) { aside { width: 100%; border-top: 1px solid var(--line); border-left: 0; } }
  @media (max-width: 520px) { aside { padding-inline: 1rem; } .facts div { align-items: flex-start; flex-direction: column; gap: 0.2rem; } dd { text-align: left; } .footer-actions { flex-wrap: wrap; } .footer-actions span { display: none; } }
</style>

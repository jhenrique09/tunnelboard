<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { FileText, FolderPlus, EllipsisVertical, Pencil, Play, RotateCw, Route as RouteIcon, Square, Star, Stethoscope, Trash, Wrench, X } from '@lucide/svelte';
  import type { VpnSummary } from '#lib/api/types.ts';
  import {
    authPrompt,
    canCancelConnecting,
    canRecreate,
    canRemoveContainer,
    canRestart,
    canStart,
    canStop,
    credentialLookupWarning,
    identityWarning,
    isContainerRunning,
    isReconnecting,
    pendingOperatorSignIn
  } from '#lib/vpnTypes.ts';
  import { shouldOpenDropdownAbove } from '#lib/dropdownMenus.ts';
  import { needsResourceSetup } from '#lib/resourceSetup.ts';
  import { formatMessage, formatRelativeDuration, t, type MessageId } from '#lib/i18n.ts';
  import { tick } from 'svelte';

  let {
    vpn,
    now,
    selected = false,
    runtimeAvailable = true,
    busy = false,
    cancelling = false,
    onselect,
    onroutes,
    onlogs,
    ondebug,
    onaction,
    onconfigure,
    onorganize,
    onsetup,
    onfavorite,
    onremove,
    onsignin,
    oncancel
  }: {
    vpn: VpnSummary;
    now: number;
    selected?: boolean;
    runtimeAvailable?: boolean;
    busy?: boolean;
    cancelling?: boolean;
    onselect: (vpn: VpnSummary) => void;
    onroutes: (vpn: VpnSummary) => void;
    onlogs: (vpn: VpnSummary) => void;
    ondebug: (vpn: VpnSummary) => void;
    onaction: (vpn: VpnSummary, action: 'start' | 'stop' | 'restart' | 'remove-container') => void;
    onconfigure: (vpn: VpnSummary) => void;
    onorganize: (vpn: VpnSummary) => void;
    onsetup: (vpn: VpnSummary) => void;
    onfavorite: (vpn: VpnSummary) => void;
    onremove: (vpn: VpnSummary) => void;
    onsignin: (vpn: VpnSummary) => void;
    oncancel: (vpn: VpnSummary) => void;
  } = $props();

  let menuAbove = $state(false);

  const statusMessages: Record<string, MessageId> = {
    connected: 'status_connected', connecting: 'status_connecting', auth_required: 'status_auth_required',
    untrusted: 'status_untrusted', degraded: 'status_degraded', failed: 'status_failed',
    stopped: 'status_stopped', unknown: 'status_unknown'
  };
  const operatorChallenge = $derived(pendingOperatorSignIn(vpn));

  function elapsed(timestamp: string | null): string {
    if (!timestamp) return '—';
    return formatRelativeDuration(Math.max(0, Math.floor((now - new Date(timestamp).getTime()) / 1000)));
  }

  function statusCopy(): string {
    if (!runtimeAvailable) return t('card_runtime_stopped');
    if (operatorChallenge) return authPrompt(operatorChallenge);
    if (vpn.status === 'connected') return t('card_connected_for', { duration: elapsed(vpn.connected_since) });
    if (identityWarning(vpn)) return identityWarning(vpn) ?? '';
    if (isReconnecting(vpn)) return formatMessage(vpn.driver_message_code, vpn.driver_message_arguments);
    if (vpn.operator_error_code) return formatMessage(vpn.operator_error_code, vpn.operator_error_arguments);
    return t(statusMessages[vpn.status] ?? 'status_unknown');
  }

  function routeCopy(): string {
    if (!vpn.routes.length) return t('card_no_routes');
    return vpn.routes_pending_apply
      ? t(vpn.routes.length === 1 ? 'card_routes_pending_one' : 'card_routes_pending_other', { count: vpn.routes.length })
      : t(vpn.routes.length === 1 ? 'card_routes_active_one' : 'card_routes_active_other', { count: vpn.routes.length });
  }

  function closeMenu(event: MouseEvent) {
    (event.currentTarget as HTMLElement).closest('details')?.removeAttribute('open');
  }

  async function placeMenu(event: Event) {
    const details = event.currentTarget as HTMLDetailsElement;
    if (!details.open) {
      menuAbove = false;
      return;
    }

    await tick();
    const trigger = details.querySelector('summary');
    const menu = details.querySelector<HTMLElement>('.menu');
    if (!details.open || !trigger || !menu) return;

    const triggerBounds = trigger.getBoundingClientRect();
    menuAbove = shouldOpenDropdownAbove({
      triggerTop: triggerBounds.top,
      triggerBottom: triggerBounds.bottom,
      menuHeight: menu.getBoundingClientRect().height,
      viewportHeight: document.documentElement.clientHeight
    });
  }
</script>

<article
  data-vpn-card
  class:selected
  class:runtime-unavailable={!runtimeAvailable}
  oncontextmenu={(event) => {
    event.preventDefault();
    onselect(vpn);
  }}
>
  <button class="selection" aria-pressed={selected} onclick={() => onselect(vpn)}>
    <span class="identity">
      <span class:connected={vpn.status === 'connected'} class:connecting={vpn.status === 'connecting'} class:reconnecting={isReconnecting(vpn)} class="state-dot"></span>
      <span class="identity-copy">
        <strong>{vpn.name}{#if vpn.favorite}<span class="favorite-mark" title={t('organization_favorite')}><Star size={11} strokeWidth={2} /></span>{/if}</strong>
        <small>{vpn.group ? `${vpn.group} · ${vpn.driver_label}` : vpn.driver_label}</small>
      </span>
    </span>
    <span class="state-copy">
      <strong class:connected={vpn.status === 'connected'} class:warning={vpn.status === 'connecting' || vpn.status === 'auth_required' || vpn.status === 'degraded'} class:error={vpn.status === 'failed' || vpn.status === 'untrusted'}>{statusCopy()}</strong>
      <small>{routeCopy()}</small>
    </span>
  </button>

  <div class="row-actions">
    <!-- Signing in and abandoning the attempt stay available while this connection's
         own start operation runs: that operation is what is waiting on them. -->
    {#if operatorChallenge}
      <button class="primary-action" disabled={!runtimeAvailable || cancelling} onclick={() => onsignin(vpn)}>{operatorChallenge.gateway_certificate_sha256 ? t('card_review_certificate') : t('sign_in_action')}</button>
      <button
        class="cancel-action"
        disabled={!runtimeAvailable || cancelling}
        aria-label={t('sign_in_cancel')}
        title={t('sign_in_cancel')}
        onclick={() => oncancel(vpn)}
      ><X size={15} /></button>
    {:else if canRecreate(vpn)}
      <button class="primary-action" disabled={!runtimeAvailable || busy} onclick={() => onaction(vpn, 'restart')}><RotateCw size={14} /> {t('card_recreate')}</button>
    {:else if canCancelConnecting(vpn)}
      <button class="primary-action" disabled={!runtimeAvailable || cancelling} onclick={() => oncancel(vpn)}><Square size={13} /> {t('common_cancel')}</button>
    {:else if canStop(vpn)}
      <button class="primary-action" disabled={!runtimeAvailable || busy} onclick={() => onaction(vpn, 'stop')}><Square size={13} /> {t('card_stop')}</button>
    {:else if canStart(vpn)}
      <button class="primary-action" disabled={!runtimeAvailable || busy} onclick={() => onaction(vpn, 'start')}><Play size={14} /> {t('card_start')}</button>
    {:else}
      <button class="primary-action" disabled>{t(statusMessages[vpn.status] ?? 'status_unknown')}</button>
    {/if}

    <button
      class="route-action"
      disabled={!runtimeAvailable || busy}
      aria-label={t('card_manage_routes')}
      title={t('card_manage_routes')}
      onclick={() => onroutes(vpn)}
    ><RouteIcon size={15} /> <span>{t('card_routes')}</span></button>

    <details class="settings-menu" class:menu-above={menuAbove} ontoggle={placeMenu}>
      <summary aria-label={t('card_settings_for', { name: vpn.name })} title={t('card_settings')}><EllipsisVertical size={16} /></summary>
      <div class="menu" role="menu">
        {#if needsResourceSetup(vpn.resource_setup.state)}<button role="menuitem" disabled={busy} onclick={(event) => { closeMenu(event); onsetup(vpn); }}><Wrench size={15} /> {t('resource_setup_finish')}</button>{/if}
        <button role="menuitem" disabled={busy} onclick={(event) => { closeMenu(event); onfavorite(vpn); }}><Star size={15} fill={vpn.favorite ? 'currentColor' : 'none'} /> {vpn.favorite ? t('organization_unfavorite') : t('organization_add_favorite')}</button>
        <button role="menuitem" disabled={busy} onclick={(event) => { closeMenu(event); onorganize(vpn); }}><FolderPlus size={15} /> {t('organization_group_action')}</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy || vpn.status !== 'stopped'} title={vpn.status !== 'stopped' ? t('card_stop_before_edit') : undefined} onclick={(event) => { closeMenu(event); onconfigure(vpn); }}><Pencil size={15} /> {t('card_edit')}</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy} onclick={(event) => { closeMenu(event); onlogs(vpn); }}><FileText size={15} /> {t('card_view_logs')}</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy || !isContainerRunning(vpn)} title={!isContainerRunning(vpn) ? t('card_debug_running_only') : undefined} onclick={(event) => { closeMenu(event); ondebug(vpn); }}><Stethoscope size={15} /> {t('card_debug')}</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy || !canRestart(vpn)} title={!canRestart(vpn) ? t('card_restart_running_only') : undefined} onclick={(event) => { closeMenu(event); onaction(vpn, 'restart'); }}><RotateCw size={15} /> {t('card_restart')}</button>
        <button class="danger-item" role="menuitem" disabled={!runtimeAvailable || busy || !canRemoveContainer(vpn)} onclick={(event) => { closeMenu(event); onaction(vpn, 'remove-container'); }}><Trash size={15} /> {t('card_delete_container')}</button>
        <button class="danger-item" role="menuitem" disabled={!runtimeAvailable || busy} onclick={(event) => { closeMenu(event); onremove(vpn); }}><Trash size={15} /> {t('card_remove_connection')}</button>
      </div>
    </details>
  </div>

  {#if credentialLookupWarning(vpn)}<p class="credential-warning">{credentialLookupWarning(vpn)}</p>{/if}
</article>

<style>
  article { position: relative; display: grid; grid-template-columns: minmax(0, 1fr) 14rem; align-items: center; gap: 1rem; min-height: 4.25rem; padding: 0.72rem 0.85rem; border-radius: 10px; background: transparent; }
  article:hover { background: var(--sunk); }
  article.selected { background: var(--card); box-shadow: 0 0 0 1px var(--line); }
  article.runtime-unavailable { opacity: 0.58; }
  .selection { display: grid; min-width: 0; grid-template-columns: minmax(0, 1fr) minmax(16rem, 24rem); align-items: center; gap: 1rem; padding: 0; border: 0; color: var(--ink); background: transparent; text-align: left; }
  .identity { display: flex; min-width: 0; align-items: center; gap: 0.58rem; }
  .state-dot { width: 7px; height: 7px; flex: 0 0 auto; border-radius: 50%; background: transparent; }
  .state-dot.connected { background: var(--ok); }
  .state-dot.connecting { background: var(--acc); animation: pulse 1.6s ease-in-out infinite; }
  .state-dot.reconnecting { background: var(--warn); animation: pulse 1.2s ease-in-out infinite; }
  .identity-copy, .state-copy { display: flex; min-width: 0; flex-direction: column; gap: 0.2rem; }
  .identity-copy strong { display: flex; overflow: hidden; align-items: center; gap: .35rem; font-size: 0.94rem; font-weight: 500; letter-spacing: -0.005em; text-overflow: ellipsis; white-space: nowrap; }
  .favorite-mark { display: inline-grid; width: 1.2rem; height: 1.2rem; flex: 0 0 auto; place-items: center; border: 1px solid color-mix(in srgb, var(--acc) 36%, var(--line)); border-radius: 50%; color: var(--acc); background: var(--acc-soft); }
  .identity-copy small, .state-copy small { overflow: hidden; color: var(--ink3); font-size: 0.78rem; font-weight: 400; text-overflow: ellipsis; white-space: nowrap; }
  .state-copy strong { color: var(--ink2); font-size: 0.82rem; font-weight: 400; line-height: 1.4; overflow-wrap: anywhere; }
  .state-copy strong.connected { color: var(--ok); }
  .state-copy strong.warning { color: var(--warn); }
  .state-copy strong.error { color: var(--danger); }
  .row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 0.25rem; }
  .primary-action, .route-action { display: inline-flex; height: 1.9rem; align-items: center; justify-content: center; gap: 0.4rem; padding: 0 0.72rem; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink); background: var(--card); font-size: 0.8rem; font-weight: 500; white-space: nowrap; }
  .primary-action:hover:not(:disabled), .route-action:hover:not(:disabled) { border-color: var(--ink3); }
  .cancel-action { display: inline-grid; width: 1.9rem; height: 1.9rem; flex: 0 0 auto; place-items: center; padding: 0; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink2); background: var(--card); }
  .cancel-action:hover:not(:disabled) { border-color: var(--danger); color: var(--danger); }
  .settings-menu { position: relative; }
  .settings-menu summary { display: grid; width: 1.9rem; height: 1.9rem; place-items: center; border: 0; border-radius: 8px; color: var(--ink3); background: transparent; cursor: pointer; list-style: none; }
  .settings-menu summary::-webkit-details-marker { display: none; }
  .settings-menu summary:hover, .settings-menu[open] summary { color: var(--ink); background: var(--sunk); }
  .menu { position: absolute; z-index: 15; top: calc(100% + 0.4rem); right: 0; display: grid; width: 16.75rem; padding: 0.375rem; border-radius: 12px; background: var(--card); box-shadow: 0 0 0 1px var(--line), 0 16px 44px rgba(20, 22, 25, 0.2); }
  .settings-menu.menu-above .menu { top: auto; bottom: calc(100% + 0.4rem); }
  .menu button { display: flex; min-height: 2.2rem; align-items: center; gap: 0.7rem; padding: 0.55rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .menu button:hover:not(:disabled) { background: var(--sunk); }
  .menu button:disabled { color: var(--ink3); }
  .menu .danger-item { color: var(--danger); }
  .menu button:not(.danger-item) + .danger-item { margin-top: 0.3rem; border-top: 1px solid var(--line); border-radius: 0 0 8px 8px; }
  .credential-warning { grid-column: 1 / -1; margin: 0; padding: 0.55rem 0.7rem; border-radius: 8px; color: var(--warn); background: var(--sunk); font-size: 0.76rem; line-height: 1.4; }
  @media (max-width: 760px) { article { grid-template-columns: minmax(0, 1fr) auto; } .selection { grid-template-columns: 1fr; gap: 0.35rem; } .state-copy { padding-left: 1rem; } }
  @media (max-width: 520px) { article { grid-template-columns: minmax(0, 1fr) auto; padding-inline: 0.65rem; } .primary-action, .cancel-action { display: none; } .route-action { width: 1.9rem; padding: 0; } .route-action span { display: none; } .row-actions { align-self: start; } }
</style>

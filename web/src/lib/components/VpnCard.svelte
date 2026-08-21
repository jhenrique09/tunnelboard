<script lang="ts">
  import {
    Bug,
    FileText,
    Pencil,
    Play,
    RotateCw,
    Route as RouteIcon,
    Settings,
    Square,
    Trash2
  } from '@lucide/svelte';
  import type { VpnSummary } from '$lib/api/types';
  import { authPrompt, canRemoveContainer, canRestart, canStart, canStop, credentialLookupWarning, healthLabel, identityWarning, isContainerRunning, pendingOperatorSignIn } from '$lib/vpnTypes';
  import StatusBadge from './StatusBadge.svelte';
  import { formatMessage, formatNumber, formatRelativeDuration, t } from '$lib/i18n';

  let {
    vpn, now, runtimeAvailable = true, busy = false, onroutes, onlogs, ondebug, onaction,
    onconfigure, onremove, onsignin
  }: {
    vpn: VpnSummary;
    now: number;
    runtimeAvailable?: boolean;
    busy?: boolean;
    onroutes: (vpn: VpnSummary) => void;
    onlogs: (vpn: VpnSummary) => void;
    ondebug: (vpn: VpnSummary) => void;
    onaction: (vpn: VpnSummary, action: 'start' | 'stop' | 'restart' | 'remove-container') => void;
    onconfigure: (vpn: VpnSummary) => void;
    onremove: (vpn: VpnSummary) => void;
    onsignin: (vpn: VpnSummary) => void;
  } = $props();

  const operatorChallenge = $derived(pendingOperatorSignIn(vpn));

  function elapsed(timestamp: string | null): string {
    if (!timestamp) return '—';
    const seconds = Math.max(0, Math.floor((now - new Date(timestamp).getTime()) / 1000));
    return formatRelativeDuration(seconds);
  }

  function closeMenu(event: MouseEvent) {
    (event.currentTarget as HTMLElement).closest('details')?.removeAttribute('open');
  }
</script>

<article class:runtime-unavailable={!runtimeAvailable}>
  <div class="card-head">
    <div class="mark">{vpn.name.slice(0, 2).toUpperCase()}</div>
    <div class="identity">
      <h3>{vpn.name}</h3>
      <p>{vpn.driver_label}</p>
    </div>
    <div class="card-status">
      {#if vpn.routes_pending_apply}<span class="pending">{t('card_routes_pending')}</span>{/if}
      {#if runtimeAvailable}<StatusBadge status={vpn.status} />{:else}<StatusBadge status="stopped" label={t('card_runtime_stopped')} />{/if}
    </div>
    <details class="settings-menu">
      <summary aria-label={t('card_settings_for', { name: vpn.name })} title={t('card_settings')}>
        <Settings size={16} />
      </summary>
      <div class="menu" role="menu">
        <button role="menuitem" disabled={!runtimeAvailable || busy || vpn.status !== 'stopped'} title={vpn.status !== 'stopped' ? t('card_stop_before_edit') : undefined} onclick={(event) => { closeMenu(event); onconfigure(vpn); }}><Pencil size={14} /> {t('card_edit')}</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy} onclick={(event) => { closeMenu(event); onlogs(vpn); }}><FileText size={14} /> {t('card_view_logs')}</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy || !isContainerRunning(vpn)} title={!isContainerRunning(vpn) ? t('card_debug_running_only') : undefined} onclick={(event) => { closeMenu(event); ondebug(vpn); }}><Bug size={14} /> {t('card_debug')}</button>
        <button class="danger-item" role="menuitem" disabled={!runtimeAvailable || busy || !canRemoveContainer(vpn)} onclick={(event) => { closeMenu(event); onaction(vpn, 'remove-container'); }}><Trash2 size={14} /> {t('card_delete_container')}</button>
        <button class="danger-item" role="menuitem" disabled={!runtimeAvailable || busy} onclick={(event) => { closeMenu(event); onremove(vpn); }}><Trash2 size={14} /> {t('card_remove_connection')}</button>
      </div>
    </details>
  </div>

  <div class="metrics">
    <div><span>{t('card_uptime')}</span><strong>{elapsed(vpn.connected_since)}</strong></div>
    <div><span>{t('card_routes')}</span><strong>{formatNumber(vpn.routes.length)}</strong></div>
  </div>

  <div class="details">
    <div>
      <span>{t('card_health')}</span>
      <strong class:healthy={vpn.health === 'healthy'} class:unhealthy={vpn.health === 'unhealthy'}>{healthLabel(vpn.health)}</strong>
    </div>
    <div>
      <span>{t('card_restarts')}</span>
      <strong>{formatNumber(vpn.restart_count)}</strong>
    </div>
  </div>
  {#if runtimeAvailable && identityWarning(vpn)}
    <p class="last-error">{identityWarning(vpn)}</p>
  {:else if runtimeAvailable && vpn.operator_error_code}
    <p class="last-error">{formatMessage(vpn.operator_error_code, vpn.operator_error_arguments)}</p>
  {/if}

  {#if runtimeAvailable && operatorChallenge}
    <div class="sign-in">
      {#if credentialLookupWarning(vpn)}<p class="last-error">{credentialLookupWarning(vpn)}</p>{/if}
      <p>{operatorChallenge.gateway_certificate_sha256 ? t('card_confirm_certificate') : authPrompt(operatorChallenge)}</p>
      <button class="button" disabled={busy} onclick={() => onsignin(vpn)}>
        {operatorChallenge.gateway_certificate_sha256 ? t('card_review_certificate') : operatorChallenge.fields.length === 0 ? t('sign_in_open') : t('sign_in_action')}
      </button>
    </div>
  {/if}

  <div class="controls">
    <button class="action start" disabled={!runtimeAvailable || busy || !canStart(vpn)} onclick={() => onaction(vpn, 'start')}>
      <Play size={14} /><span>{t('card_start')}</span>
    </button>
    <button class="action stop" disabled={!runtimeAvailable || busy || !canStop(vpn)} onclick={() => onaction(vpn, 'stop')}>
      <Square size={13} /><span>{t('card_stop')}</span>
    </button>
    <button class="action" disabled={!runtimeAvailable || busy || !canRestart(vpn)} title={!canRestart(vpn) ? t('card_restart_running_only') : undefined} onclick={() => onaction(vpn, 'restart')}>
      <RotateCw size={14} /><span>{t('card_restart')}</span>
    </button>
    <span class="control-spacer"></span>
    <button class="action routes" disabled={!runtimeAvailable || busy} onclick={() => onroutes(vpn)}>
      <RouteIcon size={14} /><span>{t('card_manage_routes')}</span>
    </button>
  </div>

</article>

<style>
  article { position: relative; border: 1px solid var(--line); background: linear-gradient(145deg, rgba(15, 26, 37, .95), rgba(8, 15, 22, .95)); }
  article.runtime-unavailable { opacity: .55; filter: saturate(.45); }
  .card-head { display: grid; grid-template-columns: auto minmax(0, 1fr) auto auto; align-items: center; gap: .9rem; padding: 1.15rem; border-bottom: 1px solid var(--line); }
  .mark { display: grid; place-items: center; width: 2.55rem; height: 2.55rem; border: 1px solid rgba(73, 229, 180, .4); color: var(--mint); font-size: .8rem; font-weight: 800; background: rgba(73, 229, 180, .06); }
  .identity { min-width: 0; }
  h3 { margin: 0; overflow: hidden; font-size: 1.05rem; text-overflow: ellipsis; white-space: nowrap; }
  .identity p { margin: .22rem 0 0; overflow: hidden; color: var(--muted); font-size: .74rem; text-overflow: ellipsis; white-space: nowrap; }
  .card-status { display: flex; align-items: center; gap: .65rem; }
  .pending { flex: 0 0 auto; padding: .28rem .42rem; border: 1px solid rgba(255, 183, 77, .35); color: var(--amber); font-size: .6rem; font-weight: 800; text-transform: uppercase; }
  .settings-menu { position: relative; }
  .settings-menu summary { display: grid; place-items: center; width: 2.25rem; height: 2.25rem; border: 1px solid var(--line-strong); color: var(--muted); cursor: pointer; list-style: none; }
  .settings-menu summary::-webkit-details-marker { display: none; }
  .settings-menu summary:hover, .settings-menu[open] summary { border-color: var(--mint); color: var(--mint); background: rgba(73, 229, 180, .06); }
  .menu { position: absolute; z-index: 5; top: calc(100% + .45rem); right: 0; display: grid; width: 11.5rem; padding: .35rem; border: 1px solid var(--line-strong); background: #0b141d; box-shadow: 0 1rem 2rem rgba(0, 0, 0, .35); }
  .menu button { display: flex; align-items: center; gap: .55rem; padding: .65rem .7rem; border: 0; color: var(--text); background: transparent; font-size: .72rem; text-align: left; }
  .menu button:hover:not(:disabled) { background: rgba(73, 229, 180, .08); }
  .menu .danger-item { color: var(--coral); }
  .menu button:not(.danger-item) + .danger-item { margin-top: .3rem; border-top: 1px solid var(--line); }
  .metrics { display: grid; grid-template-columns: repeat(2, 1fr); }
  .metrics div { padding: .9rem 1.05rem; border-right: 1px solid var(--line); }
  .metrics div:last-child { border-right: 0; }
  .metrics span { display: block; color: var(--muted); font-size: .66rem; }
  .metrics strong { display: block; margin-top: .28rem; font-size: .95rem; }
  .details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); border-top: 1px solid var(--line); }
  .details > div { min-width: 0; padding: .72rem 1.05rem .82rem; border-right: 1px solid var(--line); }
  .details > div:last-child { border-right: 0; }
  .details span { display: block; color: var(--muted); font-size: .62rem; font-weight: 650; letter-spacing: .04em; text-transform: uppercase; }
  .details strong { display: block; margin-top: .34rem; overflow: hidden; color: var(--text); font-size: .82rem; font-weight: 700; text-overflow: ellipsis; white-space: nowrap; }
  .details strong.healthy { color: var(--mint); }
  .details strong.unhealthy { color: var(--coral); }
  .last-error { margin: 0; padding: .65rem 1.05rem; border-top: 1px solid rgba(255, 111, 114, .2); color: var(--coral); background: rgba(255, 111, 114, .04); font-size: .7rem; line-height: 1.4; }
  .sign-in { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .75rem; padding: .85rem 1.05rem; border-top: 1px solid rgba(255, 183, 77, .35); background: rgba(255, 183, 77, .06); }
  .sign-in p { margin: 0; color: var(--amber); font-size: .74rem; font-weight: 650; }
  .controls { display: flex; align-items: center; flex-wrap: wrap; gap: .45rem; padding: .8rem 1.05rem; border-top: 1px solid var(--line); }
  .action { display: inline-flex; align-items: center; gap: .38rem; min-height: 2.2rem; padding: .45rem .66rem; border: 1px solid var(--line-strong); color: var(--text); background: rgba(255, 255, 255, .015); font-size: .68rem; font-weight: 750; }
  .action.start { border-color: var(--mint); color: #04100c; background: var(--mint); }
  .action.stop { border-color: rgba(255, 111, 114, .42); color: var(--coral); }
  .action.routes { border-color: rgba(91, 176, 255, .42); color: var(--blue); }
  .action:hover:not(:disabled) { border-color: var(--mint); color: var(--mint); background: rgba(73, 229, 180, .06); }
  .action.start:hover:not(:disabled) { color: #04100c; background: #6ceac2; }
  .control-spacer { flex: 1; }
  @media (max-width: 600px) {
    .card-head { grid-template-columns: auto minmax(0, 1fr) auto; }
    .card-status { grid-column: 2; align-items: flex-start; flex-direction: column; }
    .settings-menu { grid-column: 3; grid-row: 1 / 3; }
    .control-spacer { display: none; }
  }
</style>

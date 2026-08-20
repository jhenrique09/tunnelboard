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
  import { authPrompt, canRemoveContainer, canRestart, canStart, canStop, credentialLookupWarning, identityWarning, isContainerRunning, pendingOperatorSignIn } from '$lib/vpnTypes';
  import StatusBadge from './StatusBadge.svelte';

  let {
    vpn, runtimeAvailable = true, busy = false, stopping = false,
    allowStopWhileBusy = false, onroutes, onlogs, ondebug, onaction,
    onconfigure, onremove, onsignin
  }: {
    vpn: VpnSummary;
    runtimeAvailable?: boolean;
    busy?: boolean;
    stopping?: boolean;
    allowStopWhileBusy?: boolean;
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
    const seconds = Math.max(0, Math.floor((Date.now() - new Date(timestamp).getTime()) / 1000));
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    if (days) return `${days}d ${hours}h`;
    if (hours) return `${hours}h ${minutes}m`;
    return `${minutes}m ${seconds % 60}s`;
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
      <p>{vpn.driver_label} · SOCKS 127.0.0.1:{vpn.socks_port}</p>
    </div>
    <div class="card-status">
      {#if vpn.routes_pending_apply}<span class="pending">Routes pending</span>{/if}
      {#if runtimeAvailable}<StatusBadge status={vpn.status} />{:else}<StatusBadge status="stopped" label="Runtime stopped" />{/if}
    </div>
    <details class="settings-menu">
      <summary aria-label={`Connection settings for “${vpn.name}”`} title="Connection settings">
        <Settings size={16} />
      </summary>
      <div class="menu" role="menu">
        <button role="menuitem" disabled={!runtimeAvailable || busy || vpn.status !== 'stopped'} title={vpn.status !== 'stopped' ? 'Stop the connection before editing it.' : undefined} onclick={(event) => { closeMenu(event); onconfigure(vpn); }}><Pencil size={14} /> Edit connection</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy} onclick={(event) => { closeMenu(event); onlogs(vpn); }}><FileText size={14} /> View logs</button>
        <button role="menuitem" disabled={!runtimeAvailable || busy || !isContainerRunning(vpn)} title={!isContainerRunning(vpn) ? 'Debug tools are available only while the container is running.' : undefined} onclick={(event) => { closeMenu(event); ondebug(vpn); }}><Bug size={14} /> Debug tools</button>
        <button class="danger-item" role="menuitem" disabled={!runtimeAvailable || busy || !canRemoveContainer(vpn)} onclick={(event) => { closeMenu(event); onaction(vpn, 'remove-container'); }}><Trash2 size={14} /> Delete container</button>
        <button class="danger-item" role="menuitem" disabled={!runtimeAvailable || busy} onclick={(event) => { closeMenu(event); onremove(vpn); }}><Trash2 size={14} /> Remove connection</button>
      </div>
    </details>
  </div>

  <div class="metrics">
    <div><span>Connection uptime</span><strong>{elapsed(vpn.connected_since)}</strong></div>
    <div><span>Container uptime</span><strong>{elapsed(vpn.container_started_at)}</strong></div>
    <div><span>Routes</span><strong>{vpn.routes.length}</strong></div>
  </div>

  <div class="details">
    <span>Health <b>{vpn.health ?? '—'}</b></span>
    <span>SOCKS <b>{vpn.socks_reachable ? 'Reachable' : 'Unreachable'}</b></span>
    <span>Restarts <b>{vpn.restart_count}</b></span>
  </div>
  {#if runtimeAvailable && identityWarning(vpn)}
    <p class="last-error">{identityWarning(vpn)}</p>
  {:else if runtimeAvailable && vpn.error && vpn.error !== vpn.container_identity_reason}
    <p class="last-error">{vpn.error}</p>
  {/if}

  {#if runtimeAvailable && operatorChallenge}
    <div class="sign-in">
      {#if credentialLookupWarning(vpn)}<p class="last-error">{credentialLookupWarning(vpn)}</p>{/if}
      <p>{operatorChallenge.gateway_certificate_sha256 ? 'Confirm the new gateway certificate to continue.' : authPrompt(operatorChallenge)}</p>
      <button class="button" onclick={() => onsignin(vpn)}>
        {operatorChallenge.gateway_certificate_sha256 ? 'Review certificate' : operatorChallenge.fields.length === 0 ? 'Open sign-in page' : 'Sign in'}
      </button>
    </div>
  {/if}

  <div class="controls">
    <button class="action start" disabled={!runtimeAvailable || busy || !canStart(vpn)} onclick={() => onaction(vpn, 'start')}>
      <Play size={14} /><span>Start</span>
    </button>
    <button class="action stop" disabled={!runtimeAvailable || stopping || (busy && !allowStopWhileBusy) || !canStop(vpn)} onclick={() => onaction(vpn, 'stop')}>
      <Square size={13} /><span>{stopping ? 'Stopping…' : 'Stop'}</span>
    </button>
    <button class="action" disabled={!runtimeAvailable || busy || !canRestart(vpn)} title={!canRestart(vpn) ? 'Restart is available only while the container is running.' : undefined} onclick={() => onaction(vpn, 'restart')}>
      <RotateCw size={14} /><span>Restart</span>
    </button>
    <span class="control-spacer"></span>
    <button class="action routes" disabled={!runtimeAvailable || busy} onclick={() => onroutes(vpn)}>
      <RouteIcon size={14} /><span>Manage routes</span>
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
  .metrics { display: grid; grid-template-columns: repeat(3, 1fr); }
  .metrics div { padding: .9rem 1.05rem; border-right: 1px solid var(--line); }
  .metrics div:last-child { border-right: 0; }
  .metrics span { display: block; color: var(--muted); font-size: .66rem; }
  .metrics strong { display: block; margin-top: .28rem; font-size: .95rem; }
  .details { display: flex; flex-wrap: wrap; gap: 1rem; padding: .68rem 1.05rem; border-top: 1px solid var(--line); color: var(--muted); font-size: .68rem; }
  .details b { color: var(--text); font-weight: 650; }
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

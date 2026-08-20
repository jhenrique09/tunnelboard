<script lang="ts">
  import type { VpnSummary } from '$lib/api/types';
  import {
    authPrompt,
    authLabel,
    canRemoveContainer,
    canStart,
    canStop,
    identityWarning,
    isContainerRunning,
    pendingOperatorSignIn
  } from '$lib/vpnTypes';
  import StatusBadge from './StatusBadge.svelte';

  let {
    vpn,
    runtimeAvailable = true,
    busy = false,
    stopping = false,
    allowStopWhileBusy = false,
    certificateReview = false,
    onroutes,
    onlogs,
    ondebug,
    onaction,
    onconfigure,
    onremove,
    onsignin
  }: {
    vpn: VpnSummary;
    runtimeAvailable?: boolean;
    busy?: boolean;
    stopping?: boolean;
    allowStopWhileBusy?: boolean;
    certificateReview?: boolean;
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
</script>

<article class:runtime-unavailable={!runtimeAvailable}>
  <div class="card-head">
    <div class="mark">{vpn.name.slice(0, 2).toUpperCase()}</div>
    <div>
      <h3>{vpn.name}</h3>
      <p>
        {vpn.driver_label} · SOCKS 127.0.0.1:{vpn.socks_port}
      </p>
    </div>
    <div class="card-status">
      {#if vpn.routes_pending_apply}<span class="pending">Pending apply</span>{/if}
      {#if runtimeAvailable}
        <StatusBadge status={vpn.status} />
      {:else}
        <StatusBadge status="stopped" label="Runtime stopped" />
      {/if}
    </div>
  </div>

  <div class="metrics">
    <div><span>Connection uptime</span><strong>{elapsed(vpn.connected_since)}</strong></div>
    <div><span>Container uptime</span><strong>{elapsed(vpn.container_started_at)}</strong></div>
    <div><span>Routes</span><strong>{vpn.routes.length}</strong></div>
  </div>

  <div class="details">
    <span>Health <b>{vpn.health ?? '—'}</b></span>
    <span>SOCKS <b>{vpn.socks_reachable ? 'reachable' : 'unreachable'}</b></span>
    <span>Restarts <b>{vpn.restart_count}</b></span>
    {#if vpn.tunnel_interface}<span>Tunnel <b>{vpn.tunnel_interface}</b></span>{/if}
    <span>Leak protection <b class:bad={vpn.killswitch_active === false}>
      {vpn.killswitch_active === null ? '—' : vpn.killswitch_active ? 'active' : 'INACTIVE'}
    </b></span>
  </div>
  <!-- Losing leak protection changes what the product guarantees, so it sits on the
       card rather than in a diagnostics panel. -->
  {#if runtimeAvailable && identityWarning(vpn)}
    <p class="last-error">{identityWarning(vpn)}</p>
  {:else if runtimeAvailable && vpn.killswitch_active === false}
    <p class="last-error">
      Leak protection is not active. The local endpoint is closed until it is restored.
    </p>
  {/if}
  <!-- The identity warning above already carries the reason; printing it again as a
       fault said the same thing twice, in more words. -->
  {#if runtimeAvailable && vpn.error && vpn.error !== vpn.container_identity_reason}
    <p class="last-error">{vpn.error}</p>
  {/if}

  {#if runtimeAvailable && operatorChallenge}
    <!-- Only when the operator is the one who can answer. The way to answer belongs on
         the connection, because the operation that first published this challenge may
         be long gone while the driver still holds it. -->
    <div class="sign-in">
      <p>{authPrompt(operatorChallenge)}</p>
      <button class="button" onclick={() => onsignin(vpn)}>
        {operatorChallenge.fields.length === 0 ? 'Open the sign-in page' : 'Sign in'}
      </button>
    </div>
  {/if}

  <div class="controls">
    <button disabled={!runtimeAvailable || busy || !canStart(vpn)} onclick={() => onaction(vpn, 'start')}>Start</button>
    <!-- Stop remains an escape hatch while start is waiting for authentication
         or health. Only a stop already in flight disables it. -->
    <button
      disabled={!runtimeAvailable || stopping || (busy && !allowStopWhileBusy) || !canStop(vpn)}
      onclick={() => onaction(vpn, 'stop')}
    >Stop</button>
    <button disabled={!runtimeAvailable || busy} onclick={() => onaction(vpn, 'restart')}>Restart</button>
    <button
      disabled={!runtimeAvailable || busy || !isContainerRunning(vpn)}
      title={!isContainerRunning(vpn) ? 'Debug tools are available only while the container is running.' : undefined}
      onclick={() => ondebug(vpn)}
    >Debug</button>
    <button disabled={!runtimeAvailable || busy} onclick={() => onlogs(vpn)}>Logs</button>
    <button
      disabled={!runtimeAvailable || busy || vpn.status !== 'stopped'}
      title={vpn.status !== 'stopped' ? 'Stop the connection before editing it.' : undefined}
      onclick={() => onconfigure(vpn)}
    >{certificateReview ? 'Review certificate' : 'Edit'}</button>
    <button
      class="remove"
      disabled={!runtimeAvailable || busy || !canRemoveContainer(vpn)}
      onclick={() => onaction(vpn, 'remove-container')}
    >Delete container</button>
    <button class="remove-vpn" disabled={!runtimeAvailable || busy} onclick={() => onremove(vpn)}>Remove VPN</button>
  </div>

  <footer>
    <span>
      {authLabel(vpn.authentication)} ·
      {vpn.credentials_configured ? 'credentials stored locally' : 'no stored credentials'}
    </span>
    <button class="text-button" disabled={!runtimeAvailable || busy} onclick={() => onroutes(vpn)}>Manage routes →</button>
  </footer>
</article>

<style>
  article { border: 1px solid var(--line); background: linear-gradient(145deg, rgba(15, 26, 37, 0.95), rgba(8, 15, 22, 0.95)); }
  article.runtime-unavailable { opacity: 0.52; filter: saturate(0.45); }
  .card-head { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 0.9rem; padding: 1.2rem; border-bottom: 1px solid var(--line); }
  .mark { display: grid; place-items: center; width: 2.6rem; height: 2.6rem; border: 1px solid rgba(73, 229, 180, 0.4); color: var(--mint); font-weight: 800; font-size: 0.82rem; background: rgba(73, 229, 180, 0.06); }
  h3 { margin: 0; font-size: 1.05rem; }
  .card-head p { margin: 0.2rem 0 0; color: var(--muted); font-size: 0.75rem; }
  .card-status { display: flex; align-items: center; gap: 0.65rem; }
  .metrics { display: grid; grid-template-columns: repeat(3, 1fr); }
  .metrics div { padding: 0.95rem 1.1rem; border-right: 1px solid var(--line); }
  .metrics div:last-child { border-right: 0; }
  .metrics span { display: block; color: var(--muted); font-size: 0.68rem; }
  .metrics strong { display: block; margin-top: 0.3rem; font-size: 1rem; }
  .pending { flex: 0 0 auto; padding: 0.3rem 0.45rem; border: 1px solid rgba(255, 183, 77, 0.35); color: var(--amber); font-size: 0.62rem; font-weight: 800; text-transform: uppercase; }
  footer { display: flex; align-items: center; justify-content: space-between; padding: 0.85rem 1.1rem; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.72rem; }
  .sign-in { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.85rem 1.1rem; border-top: 1px solid rgba(255, 183, 77, 0.35); background: rgba(255, 183, 77, 0.06); }
  .sign-in p { margin: 0; color: var(--amber); font-size: 0.74rem; font-weight: 650; }
  .details { display: flex; flex-wrap: wrap; gap: 1rem; padding: 0.7rem 1.1rem; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.68rem; }
  .details b { color: var(--text); font-weight: 650; }
  .details b.bad { color: var(--coral); }
  .last-error { margin: 0; padding: 0.65rem 1.1rem; border-top: 1px solid rgba(255, 111, 114, 0.2); color: var(--coral); background: rgba(255, 111, 114, 0.04); font-size: 0.7rem; line-height: 1.4; }
  .controls { display: flex; flex-wrap: wrap; padding: 0.7rem 1.1rem; border-top: 1px solid var(--line); gap: 0.4rem; }
  .controls button { padding: 0.38rem 0.55rem; border: 1px solid var(--line-strong); color: var(--muted); background: transparent; font-size: 0.66rem; font-weight: 700; }
  .controls button:hover:not(:disabled) { border-color: var(--mint); color: var(--mint); }
  .controls button.remove { margin-left: auto; color: var(--coral); }
  .controls button.remove-vpn { border-color: rgba(255, 111, 114, 0.45); color: var(--coral); }
  @media (max-width: 520px) {
    .card-head { grid-template-columns: auto 1fr; }
    .card-status { grid-column: 2; align-items: start; flex-direction: column; }
    footer { align-items: start; flex-direction: column; gap: 0.7rem; }
  }
</style>

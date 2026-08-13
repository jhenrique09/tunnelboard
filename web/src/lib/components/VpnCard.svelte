<script lang="ts">
  import type { RouteValue, VpnSummary } from '$lib/api/types';
  import StatusBadge from './StatusBadge.svelte';

  let {
    vpn,
    busy = false,
    onroutes,
    onlogs,
    onaction,
    onremoveroute,
    onremove
  }: {
    vpn: VpnSummary;
    busy?: boolean;
    onroutes: (vpn: VpnSummary) => void;
    onlogs: (vpn: VpnSummary) => void;
    onaction: (vpn: VpnSummary, action: 'start' | 'stop' | 'restart' | 'test' | 'remove-container') => void;
    onremoveroute: (vpn: VpnSummary, route: RouteValue) => void;
    onremove: (vpn: VpnSummary) => void;
  } = $props();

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

<article>
  <div class="card-head">
    <div class="mark">{vpn.name.slice(0, 2).toUpperCase()}</div>
    <div>
      <h3>{vpn.name}</h3>
      <p>OpenVPN · SOCKS 127.0.0.1:{vpn.socks_port}</p>
    </div>
    <StatusBadge status={vpn.status} />
  </div>

  <div class="metrics">
    <div><span>Connection uptime</span><strong>{elapsed(vpn.connected_since)}</strong></div>
    <div><span>Container uptime</span><strong>{elapsed(vpn.container_started_at)}</strong></div>
    <div><span>Routes</span><strong>{vpn.routes.length}</strong></div>
  </div>

  <div class="routes">
    {#if vpn.routes_pending_apply}<span class="pending">Pending apply</span>{/if}
    {#if vpn.routes.length}
      {#each vpn.routes.slice(0, 3) as route}
        <button class="route-chip" title={`Remove ${route.value}`} onclick={() => onremoveroute(vpn, route)}>
          <code>{route.alias ? `${route.alias} → ${route.value}` : route.value}</code><span>×</span>
        </button>
      {/each}
    {:else}
      <p>No traffic routes configured yet.</p>
    {/if}
  </div>

  <div class="details">
    <span>Health <b>{vpn.health ?? '—'}</b></span>
    <span>SOCKS <b>{vpn.socks_reachable ? 'reachable' : 'unreachable'}</b></span>
    <span>Restarts <b>{vpn.restart_count}</b></span>
  </div>
  {#if vpn.error}<p class="last-error">{vpn.error}</p>{/if}

  <div class="controls">
    <button disabled={busy || vpn.status === 'connected'} onclick={() => onaction(vpn, 'start')}>Start</button>
    <button disabled={busy || vpn.status === 'stopped'} onclick={() => onaction(vpn, 'stop')}>Stop</button>
    <button disabled={busy} onclick={() => onaction(vpn, 'restart')}>Restart</button>
    <button disabled={busy} onclick={() => onaction(vpn, 'test')}>Test</button>
    <button disabled={busy} onclick={() => onlogs(vpn)}>Logs</button>
    <button class="remove" disabled={busy} onclick={() => onaction(vpn, 'remove-container')}>Delete container</button>
    <button class="remove-vpn" disabled={busy} onclick={() => onremove(vpn)}>Remove VPN</button>
  </div>

  <footer>
    <span>Credentials {vpn.credentials_configured ? 'stored locally' : 'not configured'}</span>
    <button class="text-button" disabled={busy} onclick={() => onroutes(vpn)}>Add route →</button>
  </footer>
</article>

<style>
  article { border: 1px solid var(--line); background: linear-gradient(145deg, rgba(15, 26, 37, 0.95), rgba(8, 15, 22, 0.95)); }
  .card-head { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 0.9rem; padding: 1.2rem; border-bottom: 1px solid var(--line); }
  .mark { display: grid; place-items: center; width: 2.6rem; height: 2.6rem; border: 1px solid rgba(73, 229, 180, 0.4); color: var(--mint); font-weight: 800; font-size: 0.82rem; background: rgba(73, 229, 180, 0.06); }
  h3 { margin: 0; font-size: 1.05rem; }
  .card-head p { margin: 0.2rem 0 0; color: var(--muted); font-size: 0.75rem; }
  .metrics { display: grid; grid-template-columns: repeat(3, 1fr); }
  .metrics div { padding: 0.95rem 1.1rem; border-right: 1px solid var(--line); }
  .metrics div:last-child { border-right: 0; }
  .metrics span { display: block; color: var(--muted); font-size: 0.68rem; }
  .metrics strong { display: block; margin-top: 0.3rem; font-size: 1rem; }
  .routes { display: flex; min-height: 3.8rem; align-items: center; gap: 0.45rem; padding: 0.8rem 1.1rem; border-top: 1px solid var(--line); overflow: hidden; }
  .pending { flex: 0 0 auto; padding: 0.3rem 0.45rem; border: 1px solid rgba(255, 183, 77, 0.35); color: var(--amber); font-size: 0.62rem; font-weight: 800; text-transform: uppercase; }
  code { color: var(--blue); font-size: 0.68rem; white-space: nowrap; }
  .route-chip { display: inline-flex; align-items: center; gap: 0.4rem; padding: 0.35rem 0.5rem; border: 0; color: var(--muted); background: rgba(89, 169, 255, 0.08); }
  .route-chip:hover { color: var(--coral); }
  .routes p { margin: 0; color: var(--muted); font-size: 0.78rem; }
  footer { display: flex; align-items: center; justify-content: space-between; padding: 0.85rem 1.1rem; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.72rem; }
  .details { display: flex; flex-wrap: wrap; gap: 1rem; padding: 0.7rem 1.1rem; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.68rem; }
  .details b { color: var(--text); font-weight: 650; }
  .last-error { margin: 0; padding: 0.65rem 1.1rem; border-top: 1px solid rgba(255, 111, 114, 0.2); color: var(--coral); background: rgba(255, 111, 114, 0.04); font-size: 0.7rem; line-height: 1.4; }
  .controls { display: flex; flex-wrap: wrap; padding: 0.7rem 1.1rem; border-top: 1px solid var(--line); gap: 0.4rem; }
  .controls button { padding: 0.38rem 0.55rem; border: 1px solid var(--line-strong); color: var(--muted); background: transparent; font-size: 0.66rem; font-weight: 700; }
  .controls button:hover:not(:disabled) { border-color: var(--mint); color: var(--mint); }
  .controls button.remove { margin-left: auto; color: var(--coral); }
  .controls button.remove-vpn { border-color: rgba(255, 111, 114, 0.45); color: var(--coral); }
  @media (max-width: 520px) {
    .card-head { grid-template-columns: auto 1fr; }
    .card-head :global(span) { grid-column: 2; }
    footer { align-items: start; flex-direction: column; gap: 0.7rem; }
  }
</style>

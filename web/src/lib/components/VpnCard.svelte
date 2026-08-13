<script lang="ts">
  import type { VpnSummary } from '$lib/api/types';
  import StatusBadge from './StatusBadge.svelte';

  let {
    vpn,
    onroutes
  }: { vpn: VpnSummary; onroutes: (vpn: VpnSummary) => void } = $props();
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
    <div><span>Connection uptime</span><strong>—</strong></div>
    <div><span>Container uptime</span><strong>—</strong></div>
    <div><span>Routes</span><strong>{vpn.routes.length}</strong></div>
  </div>

  <div class="routes">
    {#if vpn.routes.length}
      {#each vpn.routes.slice(0, 3) as route}
        <code>{route.value}</code>
      {/each}
    {:else}
      <p>No traffic routes configured yet.</p>
    {/if}
  </div>

  <footer>
    <span>Credentials {vpn.credentials_configured ? 'stored locally' : 'not configured'}</span>
    <button class="text-button" onclick={() => onroutes(vpn)}>Manage routes →</button>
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
  code { padding: 0.35rem 0.5rem; color: var(--blue); background: rgba(89, 169, 255, 0.08); font-size: 0.68rem; white-space: nowrap; }
  .routes p { margin: 0; color: var(--muted); font-size: 0.78rem; }
  footer { display: flex; align-items: center; justify-content: space-between; padding: 0.85rem 1.1rem; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.72rem; }
  @media (max-width: 520px) {
    .card-head { grid-template-columns: auto 1fr; }
    .card-head :global(span) { grid-column: 2; }
    footer { align-items: start; flex-direction: column; gap: 0.7rem; }
  }
</style>

<script lang="ts">
  import { Pencil, Route, TriangleAlert, X } from '@lucide/svelte';
  import type { VpnRouteOverlap, VpnSummary } from '$lib/api/types';

  let {
    overlaps,
    vpns,
    busy,
    canApply,
    onclose,
    onedit,
    onapply
  }: {
    overlaps: VpnRouteOverlap[];
    vpns: VpnSummary[];
    busy: boolean;
    canApply: boolean;
    onclose: () => void;
    onedit: (vpn: VpnSummary) => void;
    onapply: () => void;
  } = $props();

  const groups = $derived.by(() => {
    const grouped = new Map<string, VpnRouteOverlap[]>();
    for (const overlap of overlaps) {
      grouped.set(overlap.client, [...(grouped.get(overlap.client) ?? []), overlap]);
    }
    return [...grouped.entries()].map(([client, items]) => ({
      client,
      items,
      vpn: vpns.find((vpn) => vpn.id === client || vpn.name === client) ?? null
    }));
  });
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="route-overlap-title">
    <header>
      <div class="title-block">
        <div class="title-icon" aria-hidden="true"><TriangleAlert size={18} /></div>
        <div>
          <p class="eyebrow">Route compatibility</p>
          <h2 id="route-overlap-title">Review overlapping VPN routes</h2>
        </div>
      </div>
      <button class="icon-button" aria-label="Close route overlap dialog" onclick={onclose}><X size={16} /></button>
    </header>

    <div class="body">
      <p class="introduction">
        These routes overlap networks attached directly to this computer. Local traffic may
        stay on the LAN instead of entering the intended VPN.
      </p>

      {#if groups.length}
        <div class="connection-list">
          {#each groups as group (group.client)}
            <article>
              <div class="connection-heading">
                <div>
                  <span class="connection-icon" aria-hidden="true"><Route size={16} /></span>
                  <div>
                    <h3>“{group.client}”</h3>
                    <p>{group.items.length} overlapping {group.items.length === 1 ? 'route' : 'routes'}</p>
                  </div>
                </div>
                <button
                  class="button secondary compact"
                  disabled={busy || !group.vpn}
                  title={!group.vpn ? `Connection “${group.client}” is not available.` : undefined}
                  onclick={() => group.vpn && onedit(group.vpn)}
                ><Pencil size={14} /> Edit routes</button>
              </div>

              <div class="overlap-list">
                {#each group.items as overlap (`${overlap.route}:${overlap.local_network}`)}
                  <div>
                    <span><small>VPN route</small><code>{overlap.route}</code></span>
                    <span><small>Overlaps local network</small><code>{overlap.local_network}</code></span>
                  </div>
                {/each}
              </div>
            </article>
          {/each}
        </div>
      {:else}
        <div class="resolved" role="status">
          <strong>No overlapping routes remain</strong>
          <p>The saved route changes are ready to be applied.</p>
        </div>
      {/if}

      <p class="guidance">
        Prefer a domain route when possible. For one exact IP address, a local DNS name can
        avoid the collision; direct IP ranges cannot be disambiguated safely.
      </p>
    </div>

    <footer>
      <button class="button secondary" disabled={busy} onclick={onclose}>Close</button>
      <button
        class="button"
        disabled={busy || !canApply}
        title={!canApply ? 'The host routing service must be running before routes can be applied.' : undefined}
        onclick={onapply}
      >Apply routes</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 20; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.82); backdrop-filter: blur(9px); }
  .dialog { width: min(48rem, 100%); max-height: calc(100vh - 2rem); overflow: auto; border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.5); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .title-block, .title-block > div, .connection-heading, .connection-heading > div { display: flex; align-items: center; gap: .8rem; }
  .title-block > div:last-child, .connection-heading > div > div { display: block; }
  .title-icon, .connection-icon { display: grid; flex: 0 0 auto; place-items: center; width: 2.4rem; height: 2.4rem; border: 1px solid rgba(255, 183, 77, .35); color: var(--amber); background: rgba(255, 183, 77, .07); }
  .connection-icon { width: 2rem; height: 2rem; border-color: var(--line-strong); color: var(--blue); background: rgba(89, 169, 255, .06); }
  .body { display: grid; gap: 1rem; padding: 1.3rem; }
  .introduction, .guidance { margin: 0; color: var(--muted); font-size: .8rem; line-height: 1.55; }
  .connection-list { display: grid; gap: .8rem; }
  article { border: 1px solid var(--line); background: rgba(8, 15, 22, .48); }
  .connection-heading { justify-content: space-between; padding: .9rem 1rem; border-bottom: 1px solid var(--line); }
  .connection-heading h3 { margin: 0; font-size: .9rem; }
  .connection-heading p { margin: .25rem 0 0; color: var(--muted); font-size: .68rem; }
  .compact { min-height: 2.25rem; padding: .48rem .7rem; }
  .overlap-list { display: grid; }
  .overlap-list > div { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; padding: .8rem 1rem; border-bottom: 1px solid var(--line); }
  .overlap-list > div:last-child { border-bottom: 0; }
  .overlap-list span { display: grid; gap: .28rem; min-width: 0; }
  .overlap-list small { color: var(--muted); font-size: .62rem; font-weight: 750; letter-spacing: .06em; text-transform: uppercase; }
  .overlap-list code { overflow-wrap: anywhere; color: var(--text); font-size: .72rem; }
  .resolved { padding: 1.2rem; border: 1px solid rgba(73, 229, 180, .3); background: rgba(73, 229, 180, .06); }
  .resolved strong { color: var(--mint); }
  .resolved p { margin: .35rem 0 0; color: var(--muted); font-size: .75rem; }
  .guidance { padding: .8rem 1rem; border-left: 2px solid var(--amber); background: rgba(255, 183, 77, .045); }
  @media (max-width: 600px) {
    .connection-heading { align-items: flex-start; flex-direction: column; }
    .overlap-list > div { grid-template-columns: 1fr; }
    footer { align-items: stretch; flex-direction: column-reverse; }
    footer .button { justify-content: center; }
  }
</style>

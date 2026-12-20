<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { Pencil, Route, TriangleAlert, X } from '@lucide/svelte';
  import type { VpnRouteOverlap, VpnSummary } from '#lib/api/types.ts';
  import { formatNumber, t } from '#lib/i18n.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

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
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => onclose())} aria-modal="true" aria-labelledby="route-overlap-title">
    <header>
      <div class="title-block">
        <div class="title-icon" aria-hidden="true"><TriangleAlert size={18} /></div>
        <div>
          <p class="eyebrow">{t('overlap_eyebrow')}</p>
          <h2 id="route-overlap-title">{t('overlap_title')}</h2>
        </div>
      </div>
      <button class="icon-button" aria-label={t('overlap_close')} onclick={onclose}><X size={16} /></button>
    </header>

    <div class="body">
      <p class="introduction">
        {t('overlap_introduction')}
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
                    <p>{t('overlap_count', { count: formatNumber(group.items.length) })}</p>
                  </div>
                </div>
                <button
                  class="button secondary compact"
                  disabled={busy || !group.vpn}
                  title={!group.vpn ? t('overlap_connection_unavailable', { name: group.client }) : undefined}
                  onclick={() => group.vpn && onedit(group.vpn)}
                ><Pencil size={14} /> {t('overlap_edit_routes')}</button>
              </div>

              <div class="overlap-list">
                {#each group.items as overlap (`${overlap.route}:${overlap.local_network}`)}
                  <div>
                    <span><small>{t('overlap_vpn_route')}</small><code>{overlap.route}</code></span>
                    <span><small>{t('overlap_local_network')}</small><code>{overlap.local_network}</code></span>
                  </div>
                {/each}
              </div>
            </article>
          {/each}
        </div>
      {:else}
        <div class="resolved" role="status">
          <strong>{t('overlap_resolved_title')}</strong>
          <p>{t('overlap_resolved_description')}</p>
        </div>
      {/if}

      <p class="guidance">
        {t('overlap_guidance')}
      </p>
    </div>

    <footer>
      <button class="button secondary" disabled={busy} onclick={onclose}>{t('common_close')}</button>
      <button
        class="button"
        disabled={busy || !canApply}
        title={!canApply ? t('routing_must_run_apply') : undefined}
        onclick={onapply}
      >{t('overlap_apply_routes')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 20; display: grid; place-items: center; }
  .dialog { width: min(41.25rem, 100%); max-height: calc(100vh - 3.5rem); overflow: auto; }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { justify-content: flex-end; }
  .title-block, .title-block > div, .connection-heading, .connection-heading > div { display: flex; align-items: center; gap: .8rem; }
  .title-block > div:last-child, .connection-heading > div > div { display: block; }
  .title-icon, .connection-icon { display: grid; flex: 0 0 auto; place-items: center; width: 2.4rem; height: 2.4rem; border-radius: 10px; color: var(--warn); background: color-mix(in srgb, var(--warn) 10%, transparent); }
  .connection-icon { width: 2rem; height: 2rem; color: var(--acc); background: var(--acc-soft); }
  .body { display: grid; gap: 1rem; padding: 1.3rem; }
  .introduction, .guidance { margin: 0; color: var(--ink2); font-size: .84rem; line-height: 1.55; }
  .connection-list { display: grid; gap: .8rem; }
  article { overflow: hidden; border-radius: 10px; background: var(--sunk); }
  .connection-heading { justify-content: space-between; padding: .9rem 1rem; border-bottom: 1px solid var(--line); }
  .connection-heading h3 { margin: 0; font-size: .9rem; }
  .connection-heading p { margin: .25rem 0 0; color: var(--ink3); font-size: .72rem; }
  .compact { min-height: 2.25rem; padding: .48rem .7rem; }
  .overlap-list { display: grid; }
  .overlap-list > div { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; padding: .8rem 1rem; border-bottom: 1px solid var(--line); }
  .overlap-list > div:last-child { border-bottom: 0; }
  .overlap-list span { display: grid; gap: .28rem; min-width: 0; }
  .overlap-list small { color: var(--ink3); font-size: .68rem; font-weight: 500; }
  .overlap-list code { overflow-wrap: anywhere; color: var(--ink); font-size: .75rem; }
  .resolved { padding: 1.2rem; border-radius: 10px; background: color-mix(in srgb, var(--ok) 9%, transparent); }
  .resolved strong { color: var(--ok); }
  .resolved p { margin: .35rem 0 0; color: var(--ink2); font-size: .78rem; }
  .guidance { padding: .8rem 1rem; border-radius: 9px; background: color-mix(in srgb, var(--warn) 8%, transparent); }
  @media (max-width: 600px) {
    .connection-heading { align-items: flex-start; flex-direction: column; }
    .overlap-list > div { grid-template-columns: 1fr; }
    footer { align-items: stretch; flex-direction: column-reverse; }
    footer .button { justify-content: center; }
  }
</style>

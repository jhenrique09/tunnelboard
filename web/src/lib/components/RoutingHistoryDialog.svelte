<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount } from 'svelte';
  import { X } from '@lucide/svelte';
  import type { TunnelBoardClient } from '$lib/api/client';
  import type { RoutingHistoryRevision, RoutingRevisionDiff } from '$lib/api/types';
  import { t } from '$lib/i18n';
  import { userFacingError } from '$lib/userError';

  let { client, onclose, onrestored }: {
    client: TunnelBoardClient;
    onclose: () => void;
    onrestored: () => void;
  } = $props();
  let items = $state<RoutingHistoryRevision[]>([]);
  let selected = $state<RoutingRevisionDiff | null>(null);
  let loading = $state(true);
  let busy = $state(false);
  let confirmed = $state(false);
  let failure = $state('');

  onMount(async () => {
    try { items = (await client.routingHistory()).items; }
    catch (reason) { failure = userFacingError(reason, t('route_history_load_failed')); }
    finally { loading = false; }
  });

  async function preview(id: string) {
    failure = ''; confirmed = false; busy = true;
    try { selected = await client.restoreRoutingRevisionPreview(id); }
    catch (reason) { failure = userFacingError(reason, t('route_history_preview_failed')); }
    finally { busy = false; }
  }

  async function restore() {
    if (!selected || !confirmed) return;
    failure = ''; busy = true;
    try {
      await client.restoreRoutingRevision(selected.revision.id, selected.current_revision_id);
      onrestored();
    } catch (reason) { failure = userFacingError(reason, t('route_history_restore_failed')); }
    finally { busy = false; }
  }
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && !busy && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog history-dialog" role="dialog" aria-modal="true" aria-labelledby="route-history-title">
    <header><div><p class="eyebrow">{t('route_history_eyebrow')}</p><h2 id="route-history-title">{t('route_history_title')}</h2></div><button class="icon-button" aria-label={t('confirmation_close')} disabled={busy} onclick={onclose}><X size={16} /></button></header>
    <div class="body">
      {#if failure}<p class="failure" role="alert">{failure}</p>{/if}
      {#if loading}<p role="status">{t('route_history_loading')}</p>{/if}
      <div class="revisions" aria-label={t('route_history_revisions_label')}>
        {#each items as item}
          <button class:selected={selected?.revision.id === item.id} onclick={() => preview(item.id)} disabled={busy}>
            <span><strong>{t(`route_history_action_${item.action}` as never)}</strong><small>{new Date(item.created_at).toLocaleString()}</small></span>
            <span>{item.route_count} · {t(`route_history_state_${item.activation_state}` as never)}</span>
          </button>
        {/each}
      </div>
      {#if selected}
        <section class="preview" aria-labelledby="restore-preview-title">
          <h3 id="restore-preview-title">{t('route_history_restore_preview')}</h3>
          <p>{t('route_history_restore_counts', { added: selected.changes.added.length, removed: selected.changes.removed.length, transfers: selected.changes.transfers.length })}</p>
          <label><input type="checkbox" bind:checked={confirmed} /> <span>{t('route_history_restore_acknowledge')}</span></label>
        </section>
      {/if}
    </div>
    <footer><button class="button secondary" disabled={busy} onclick={onclose}>{t('common_cancel')}</button><button class="button" disabled={!selected || !confirmed || busy} onclick={restore}>{t('route_history_restore_action')}</button></footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 90; display: grid; place-items: center; padding: 1rem; background: rgba(24, 26, 29, 0.42); backdrop-filter: blur(4px); }
  .history-dialog { width: min(48rem, 100%); max-height: min(50rem, calc(100vh - 2rem)); display: flex; flex-direction: column; }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; }
  footer { justify-content: flex-end; margin-top: 1rem; }
  .body { overflow: auto; display: grid; gap: 0.85rem; }
  .revisions { display: grid; gap: 0.45rem; }
  .revisions button { display: flex; justify-content: space-between; gap: 1rem; padding: 0.75rem; border: 1px solid var(--line); border-radius: 9px; color: var(--ink2); background: var(--paper); text-align: left; }
  .revisions button.selected { border-color: var(--acc); background: var(--acc-soft); }
  .revisions span:first-child { display: grid; gap: 0.25rem; }
  small { color: var(--ink3); }
  .preview { padding: 0.85rem; border: 1px solid var(--line); border-radius: 10px; }
  .preview p, .failure { color: var(--ink2); font-size: 0.84rem; }
  label { display: flex; gap: 0.55rem; color: var(--ink2); font-size: 0.84rem; }
  label input { width: 1rem; min-height: 1rem; }
</style>

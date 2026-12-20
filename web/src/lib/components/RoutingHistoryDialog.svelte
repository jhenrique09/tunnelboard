<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount } from 'svelte';
  import { Check, Info, X } from '@lucide/svelte';
  import type { TunnelBoardClient } from '#lib/api/client.ts';
  import type { RoutingHistoryRevision, RoutingRevisionDiff } from '#lib/api/types.ts';
  import { formatDate, formatPlural, t } from '#lib/i18n.ts';
  import { routeHistoryActionLabel, routeHistoryStateLabel } from '#lib/routeHistory.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { restoreClearsNotice } from '#lib/backendNotices.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';
  import ConfirmationDialog from './ConfirmationDialog.svelte';

  let { client, onclose, onrestored, vpnRouteCount = 0, onoriginscleared }: {
    client: TunnelBoardClient;
    onclose: () => void;
    onrestored: () => void;
    /** Routes from the VPN across every connection; "Make all routes manual" needs one. */
    vpnRouteCount?: number;
    onoriginscleared?: () => void | Promise<void>;
  } = $props();
  let confirmingClear = $state(false);
  let notice = $state('');
  let items = $state<RoutingHistoryRevision[]>([]);
  let selected = $state<RoutingRevisionDiff | null>(null);
  let selectedId = $state('');
  let loading = $state(true);
  let busy = $state(false);
  let failure = $state('');
  const changeCount = $derived(selected
    ? selected.changes.added.length
      + selected.changes.removed.length
      + selected.changes.transfers.length
      + selected.changes.internal_dns_changes.length
      + selected.changes.service_changes.length
      + (selected.changes.origin_changes ?? []).length
    : 0);

  const restoreClears = $derived(restoreClearsNotice(selected?.cleared_connections));

  onMount(async () => {
    try {
      items = (await client.routingHistory()).items;
      if (items[0]) await preview(items[0].id);
    }
    catch (reason) { failure = userFacingError(reason, t('route_history_load_failed')); }
    finally { loading = false; }
  });

  async function preview(id: string) {
    failure = ''; selected = null; selectedId = id; busy = true;
    try { selected = await client.restoreRoutingRevisionPreview(id); }
    catch (reason) { failure = userFacingError(reason, t('route_history_preview_failed')); }
    finally { busy = false; }
  }

  // Origin-only: nothing reaches sing-box, so nothing needs to be applied.
  async function clearOrigins() {
    confirmingClear = false;
    failure = ''; notice = ''; busy = true;
    try {
      const { cleared } = await client.clearRouteOrigins(selected?.current_revision_id ?? null);
      notice = formatPlural(cleared, { one: 'route_origins_cleared_one', other: 'route_origins_cleared_other' });
      await onoriginscleared?.();
      items = (await client.routingHistory()).items;
      if (items[0]) {
        selectedId = items[0].id;
        selected = await client.restoreRoutingRevisionPreview(items[0].id);
      }
    } catch (reason) { failure = userFacingError(reason, t('route_origins_clear_failed')); }
    finally { busy = false; }
  }

  async function restore() {
    if (!selected || changeCount === 0) return;
    failure = ''; busy = true;
    try {
      await client.restoreRoutingRevision(selected.revision.id, selected.current_revision_id);
      onrestored();
    } catch (reason) { failure = userFacingError(reason, t('route_history_restore_failed')); }
    finally { busy = false; }
  }
</script>

<div class="scrim" role="presentation">
  <div class="dialog history-dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && !confirmingClear && onclose())} aria-modal="true" aria-labelledby="route-history-title">
    <header><div><h2 id="route-history-title">{t('route_history_title')}</h2><p>{t('route_history_description')}</p></div><button class="icon-button" aria-label={t('confirmation_close')} disabled={busy} onclick={onclose}><X size={16} /></button></header>
    <div class="body">
      {#if failure && (!selectedId || selected)}<p class="failure" role="alert">{failure}</p>{/if}
      {#if notice}<p class="notice" role="status">{notice}</p>{/if}
      {#if loading}<p role="status">{t('route_history_loading')}</p>{/if}
      {#if !loading && items.length === 0}<div class="empty"><p>{t('route_history_empty')}</p></div>{/if}
      {#if items.length}
        <div class="history-content">
          <div class="revisions" aria-label={t('route_history_revisions_label')}>
            {#each items as item}
              <button class:selected={selectedId === item.id} aria-pressed={selectedId === item.id} onclick={() => preview(item.id)} disabled={busy}>
                <span class="selection" aria-hidden="true">{#if selectedId === item.id}<Check size={12} strokeWidth={2.5} />{/if}</span>
                <span class="revision-copy"><strong>{routeHistoryActionLabel(item.action)}</strong><small>{formatDate(item.created_at)}</small></span>
                <span class="revision-meta"><span>{t('route_history_route_count', { count: item.route_count })}</span><small>{routeHistoryStateLabel(item.activation_state)}</small></span>
              </button>
            {/each}
          </div>
          <section class="preview" aria-labelledby="restore-preview-title" aria-live="polite">
            <h3 id="restore-preview-title">{t('route_history_restore_preview')}</h3>
            {#if selected}
              {#if changeCount > 0}
                <div class="change-summary">
                  <div><strong>{selected.changes.added.length}</strong><span>{t('route_review_added')}</span></div>
                  <div><strong>{selected.changes.removed.length}</strong><span>{t('route_review_removed')}</span></div>
                  <div><strong>{selected.changes.transfers.length}</strong><span>{t('route_review_transfers')}</span></div>
                  <div><strong>{selected.changes.internal_dns_changes.length}</strong><span>{t('route_review_dns')}</span></div>
                  <div><strong>{selected.changes.service_changes.length}</strong><span>{t('route_review_services')}</span></div>
                  {#if (selected.changes.origin_changes ?? []).length > 0}
                    <div><strong>{(selected.changes.origin_changes ?? []).length}</strong><span>{t('route_review_origin_changes')}</span></div>
                  {/if}
                </div>
                {#if (selected.changes.origin_changes ?? []).length > 0}
                  <ul class="origin-changes">
                    {#each selected.changes.origin_changes ?? [] as item}
                      <li><strong>{item.connection}</strong>: {item.route.value} — {item.after === 'vpn' ? t('route_review_now_vpn') : t('route_review_now_manual')}</li>
                    {/each}
                  </ul>
                {/if}
              {:else}
                <p class="no-changes">{t('route_history_no_changes')}</p>
              {/if}
              {#if restoreClears}<p class="clears-note" role="alert">{restoreClears}</p>{/if}
              <div class="pending-note"><Info size={16} /><p>{t('route_history_restore_acknowledge')}</p></div>
            {:else if failure}<p class="selection-help" role="alert">{failure}</p>
            {:else if busy}<p class="selection-help" role="status">{t('route_history_loading')}</p>
            {:else}<p class="selection-help">{t('route_history_select_revision')}</p>{/if}
          </section>
        </div>
      {/if}
    </div>
    <footer>{#if vpnRouteCount > 0}<button class="button secondary clear-origins" disabled={busy} onclick={() => (confirmingClear = true)}>{t('route_origins_clear_action')}</button><span class="spacer"></span>{/if}<button class="button secondary" disabled={busy} onclick={onclose}>{t('common_cancel')}</button><button class="button" disabled={!selected || changeCount === 0 || busy} onclick={restore}>{t('route_history_restore_action')}</button></footer>
  </div>
</div>

{#if confirmingClear}
  <ConfirmationDialog
    eyebrow={t('route_eyebrow')}
    title={t('route_origins_clear_title')}
    message={t('route_origins_clear_description')}
    confirmLabel={t('route_origins_clear_confirm')}
    onclose={() => (confirmingClear = false)}
    onconfirm={() => void clearOrigins()}
  />
{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 90; display: grid; place-items: center; padding: 1rem; background: rgba(24, 26, 29, 0.42); backdrop-filter: blur(4px); }
  .history-dialog { display: flex; width: min(50rem, 100%); max-height: min(50rem, calc(100vh - 2rem)); flex-direction: column; }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; }
  header { align-items: flex-start; }
  header p { margin: .35rem 0 0; color: var(--ink2); font-size: .82rem; line-height: 1.45; }
  footer { justify-content: flex-end; }
  .body { display: grid; min-height: 16rem; gap: 0.85rem; overflow: auto; }
  .history-content { display: grid; grid-template-columns: minmax(17rem, 1.1fr) minmax(16rem, .9fr); align-items: start; gap: 1rem; }
  .revisions { display: grid; gap: 0.45rem; }
  .revisions button { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: center; gap: .7rem; padding: 0.75rem; border: 1px solid var(--line); border-radius: 9px; color: var(--ink2); background: var(--paper); text-align: left; }
  .revisions button:hover:not(:disabled) { border-color: var(--line2); background: var(--sunk); }
  .revisions button.selected { border-color: var(--acc); background: var(--acc-soft); }
  .selection { display: grid; width: 1.15rem; height: 1.15rem; place-items: center; border: 1px solid var(--line2); border-radius: 50%; color: var(--on-acc); }
  .selected .selection { border-color: var(--acc); background: var(--acc); }
  .revision-copy, .revision-meta { display: grid; min-width: 0; gap: 0.25rem; }
  .revision-copy strong { overflow: hidden; color: var(--ink); font-size: .82rem; font-weight: 500; text-overflow: ellipsis; white-space: nowrap; }
  .revision-meta { justify-items: end; font-size: .74rem; white-space: nowrap; }
  small { color: var(--ink3); font-size: .72rem; }
  .preview { min-height: 12rem; padding: 1rem; border: 1px solid var(--line); border-radius: 10px; background: color-mix(in srgb, var(--sunk) 50%, transparent); }
  .preview h3 { font-size: .92rem; }
  .change-summary { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem; margin-top: .85rem; }
  .change-summary div { display: grid; gap: .2rem; padding: .65rem; border: 1px solid var(--line); border-radius: 8px; background: var(--paper); }
  .change-summary strong { color: var(--ink); font-size: 1rem; font-weight: 500; }
  .change-summary span { color: var(--ink3); font-size: .7rem; line-height: 1.3; }
  .pending-note { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: .55rem; margin-top: .85rem; padding: .7rem; border-radius: 8px; color: var(--acc); background: var(--acc-soft); }
  .pending-note p, .no-changes, .selection-help, .failure, .empty p { margin: 0; color: var(--ink2); font-size: 0.8rem; line-height: 1.45; }
  .no-changes { margin-top: .85rem; }
  .origin-changes { margin: .75rem 0 0; padding-left: 1.1rem; color: var(--ink2); font-size: .76rem; line-height: 1.5; }
  .notice { margin: 0; padding: .65rem .8rem; border-radius: 8px; color: var(--ink2); background: var(--sunk); font-size: .8rem; }
  .spacer { flex: 1; }
  .clears-note { margin: .85rem 0 0; padding: .7rem; border: 1px solid color-mix(in srgb, var(--warn) 35%, transparent); border-radius: 8px; background: color-mix(in srgb, var(--warn) 7%, var(--card)); font-size: 0.8rem; line-height: 1.45; }
  .selection-help { margin-top: .7rem; }
  .empty { display: grid; min-height: 12rem; place-items: center; text-align: center; }
  @media (max-width: 700px) { .history-content { grid-template-columns: 1fr; } .revision-meta { white-space: normal; } }
</style>

<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // "Update networks from VPN". One component for the details panel, notifications,
  // the workspace bar, and the wizard (embedded). What may be saved is decided in
  // lib/routeSyncReview.ts; the host enforces again that a save never touches a
  // route added by the operator.
  import { onDestroy, onMount } from 'svelte';
  import { X } from '@lucide/svelte';
  import type { TunnelBoardClient } from '#lib/api/client.ts';
  import type { RouteChangeReview, RouteSyncReview, RouteSyncRow } from '#lib/api/types.ts';
  import { formatDate, formatNumber, formatPlural, t } from '#lib/i18n.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';
  import {
    OFFER_POLL_INTERVAL_MS,
    canMarkReviewed,
    canSaveReview,
    clearSelection,
    defaultChoices,
    isActionableRow,
    isStaleReview,
    mergeChoices,
    offerStage,
    reviewSections,
    reviewSummaryLine,
    savePayload,
    selectAll,
    toggleIgnored,
    toggleSelected,
    type ReviewChoices
  } from '#lib/routeSyncReview.ts';

  let {
    client,
    connection,
    embedded = false,
    waitForOffer = false,
    onclose,
    onsaved,
    onapply,
    ontransfer,
    onresourcesetup
  }: {
    client: TunnelBoardClient;
    connection: string;
    /** Rendered inside another dialog (the wizard) rather than as its own. */
    embedded?: boolean;
    /** Wait for a first offer that is still being set up, then offer "Check later". */
    waitForOffer?: boolean;
    onclose: () => void;
    /** Something was saved; the dashboard refreshes its routes. */
    onsaved?: () => void | Promise<void>;
    /** "Apply now" after a save that needs activation. */
    onapply?: (review: RouteChangeReview) => void;
    /** A conflicting network goes through the route transfer flow instead of a save. */
    ontransfer?: (row: RouteSyncRow) => void;
    onresourcesetup?: () => void;
  } = $props();

  let review = $state<RouteSyncReview | null>(null);
  let choices = $state<ReviewChoices>({ selected: new Set(), ignore: new Set() });
  let loading = $state(true);
  let busy = $state(false);
  let failure = $state('');
  let notice = $state('');
  let elapsed = $state(0);
  let saved = $state(false);
  let applyReview = $state<RouteChangeReview | null>(null);
  let active = true;

  const stage = $derived(offerStage(review?.summary, elapsed, waitForOffer));
  const sections = $derived(review ? reviewSections(review) : null);
  const actionableRows = $derived((review?.rows ?? []).filter(isActionableRow));
  const summaryLine = $derived(review ? reviewSummaryLine(review, choices) : '');
  const markReviewedAllowed = $derived(canMarkReviewed(review));
  const offerTime = $derived(review?.offer?.observed_at ?? review?.summary.checked_at ?? null);

  function accept(next: RouteSyncReview, keepChoices: boolean) {
    choices = keepChoices && review ? mergeChoices(review.rows, choices, next.rows) : defaultChoices(next.rows);
    review = next;
  }

  async function load(keepChoices = false) {
    try {
      accept(await client.routeSyncReview(connection), keepChoices);
    } catch (reason) {
      failure = userFacingError(reason, t('route_sync_load_failed'));
    }
  }

  const sleep = (milliseconds: number) => new Promise((resolve) => setTimeout(resolve, milliseconds));

  // Only the wizard waits: a new connection has its first offer seconds after it is
  // ready. The explicit check is what reads it; a refused check falls back to the
  // stored review.
  async function waitForNetworks() {
    const started = Date.now();
    while (active && offerStage(review?.summary, Date.now() - started, true) === 'waiting') {
      await sleep(OFFER_POLL_INTERVAL_MS);
      if (!active) return;
      try {
        accept(await client.routeSyncCheck(connection), true);
      } catch {
        await load(true);
      }
      elapsed = Date.now() - started;
    }
    elapsed = Date.now() - started;
  }

  onMount(async () => {
    await load();
    loading = false;
    if (waitForOffer) await waitForNetworks();
  });

  onDestroy(() => {
    active = false;
  });

  async function recover(reason: unknown, fallback: string) {
    if (isStaleReview(reason)) {
      notice = t('error_route_sync_stale');
      await load(true);
    } else {
      failure = userFacingError(reason, fallback);
    }
  }

  async function run(action: () => Promise<void>, fallback: string) {
    busy = true;
    failure = '';
    notice = '';
    try {
      await action();
    } catch (reason) {
      await recover(reason, fallback);
    } finally {
      busy = false;
    }
  }

  function save() {
    if (!review) return;
    const payload = savePayload(review, choices);
    if (!payload) return;
    return run(async () => {
      const result = await client.routeSyncSave(connection, payload);
      accept(result.review, false);
      await onsaved?.();
      // An origin-only or decline-only save changes nothing sing-box sees.
      if (!result.activation_needed) {
        onclose();
        return;
      }
      saved = true;
      try {
        applyReview = await client.routeChangeReview();
      } catch (reason) {
        failure = userFacingError(reason, t('route_review_load_failed'));
      }
    }, t('route_sync_save_failed'));
  }

  function markReviewed() {
    if (!review?.expected_fingerprint) return;
    const fingerprint = review.expected_fingerprint;
    return run(async () => {
      accept(await client.routeSyncMarkReviewed(connection, fingerprint), false);
      await onsaved?.();
      onclose();
    }, t('route_sync_save_failed'));
  }

  function changeOrigin(network: string, origin: 'manual' | 'vpn') {
    if (!review?.expected_revision) return;
    const revision = review.expected_revision;
    return run(async () => {
      accept(await client.setRouteOrigin(connection, network, origin, revision), true);
      await onsaved?.();
    }, t('route_origin_failed'));
  }

  function restoreIgnored(networks: string[] | null) {
    return run(async () => {
      accept(await client.routeSyncRestoreIgnored(connection, networks), true);
      await onsaved?.();
    }, t('route_sync_save_failed'));
  }

  function applyLabel(next: RouteChangeReview): string {
    const count = next.interruptions.length;
    return count === 0
      ? t('route_sync_apply_now')
      : formatPlural(count, { one: 'route_sync_apply_now_one', other: 'route_sync_apply_now_other' }, { count: formatNumber(count) });
  }

  function offerLine(): string {
    if (!offerTime) return t('route_sync_offer_unknown');
    const time = formatDate(offerTime);
    return review?.summary.live ? t('route_sync_offer_live', { time }) : t('route_sync_offer_last_known', { time });
  }

  function dismissLabel(): string {
    if (stage === 'timed_out') return t('route_sync_check_later');
    return embedded ? t('route_sync_later') : t('common_close');
  }
</script>

<svelte:window onkeydown={(event) => !embedded && event.key === 'Escape' && !busy && onclose()} />

{#snippet row(item: RouteSyncRow, kind: 'withdrawn' | 'new')}
  <li class={['sync-row', { ignored: choices.ignore.has(item.network) }]}>
    <label class="check">
      <input
        type="checkbox"
        checked={choices.selected.has(item.network)}
        disabled={busy || item.type === 'new_conflict' || choices.ignore.has(item.network)}
        onchange={(event) => (choices = toggleSelected(choices, item.network, event.currentTarget.checked))}
      />
      <code>{item.network}</code>
    </label>
    <span class="chips">
      {#if item.conflict}<span class="chip warning">{t('route_sync_conflict', { owner: item.conflict.owner, existing: item.conflict.existing })}</span>{/if}
      {#if item.host_overlap}<span class="chip warning">{t('route_sync_host_overlap', { network: item.host_overlap })}</span>{/if}
      {#if item.declined}<span class="chip">{t('route_sync_declined')}</span>{/if}
      {#if choices.ignore.has(item.network)}<span class="chip">{t('route_sync_will_not_suggest')}</span>{/if}
    </span>
    <span class="row-actions">
      {#if kind === 'withdrawn'}
        <button disabled={busy} title={t('route_keep_help')} onclick={() => changeOrigin(item.network, 'manual')}>{t('route_keep_action')}</button>
      {:else}
        {#if item.type === 'new_conflict' && ontransfer}
          <button disabled={busy} onclick={() => ontransfer?.(item)}>{t('route_sync_transfer')}</button>
        {/if}
        <button disabled={busy} onclick={() => (choices = toggleIgnored(choices, item.network, !choices.ignore.has(item.network)))}>{choices.ignore.has(item.network) ? t('route_sync_undo') : t('route_sync_dont_suggest')}</button>
      {/if}
    </span>
  </li>
{/snippet}

{#snippet content()}
  {#if loading}
    <p class="state" role="status">{t('route_history_loading')}</p>
  {:else if saved}
    <div class="saved" role="status">
      <strong>{t('route_sync_saved_title')}</strong>
      <p>{t('route_sync_apply_prompt')}</p>
      {#if applyReview && applyReview.interruptions.length > 0}
        <h3>{t('route_review_interruptions')}</h3>
        <ul>{#each applyReview.interruptions as item}<li><strong>{item.connection}</strong> — {item.risk === 'automatic' ? t('route_review_auth_automatic') : t('route_review_auth_may_need_sign_in')}</li>{/each}</ul>
      {/if}
      {#if applyReview && !applyReview.provider_ready}<p class="warning-text" role="alert">{t('route_review_provider_not_ready')}</p>{/if}
    </div>
  {:else if review && sections}
    <div class="offer-meta">
      <span>{offerLine()}</span>
      {#if review.summary.truncated}<span class="warning-text">{t('route_sync_truncated')}</span>{/if}
    </div>
    <p class="summary-line" aria-live="polite"><strong>{summaryLine}</strong></p>

    {#if stage === 'waiting'}
      <p class="state waiting" role="status"><span class="spinner" aria-hidden="true"></span>{t('route_sync_waiting')}</p>
    {:else if stage === 'timed_out'}
      <p class="state" role="status">{t('route_sync_timed_out')}</p>
    {:else if stage === 'unsupported'}
      <p class="state">{t('route_sync_unsupported')}</p>
    {:else if stage === 'unavailable'}
      <p class="state">{t('route_sync_unavailable')}</p>
    {:else if stage === 'full_tunnel' || stage === 'empty'}
      <p class="state">{stage === 'full_tunnel' ? t('route_sync_full_tunnel') : t('route_sync_empty')}</p>
    {:else if sections.withdrawn.length === 0 && sections.added.length === 0}
      <p class="state">{t('route_sync_nothing_to_update')}</p>
    {/if}

    {#if stage === 'review'}
      {#if sections.withdrawn.length}
        <section class="impact warning" aria-labelledby="sync-withdrawn">
          <h3 id="sync-withdrawn">{t('route_sync_section_withdrawn')} <span>{sections.withdrawn.length}</span></h3>
          <p class="help">{t('route_sync_withdrawn_help')}</p>
          <ul>{#each sections.withdrawn as item (item.network)}{@render row(item, 'withdrawn')}{/each}</ul>
        </section>
      {/if}
      {#if sections.added.length}
        <section class="impact" aria-labelledby="sync-new">
          <h3 id="sync-new">{t('route_sync_section_new')} <span>{sections.added.length}</span></h3>
          <ul>{#each sections.added as item (item.network)}{@render row(item, 'new')}{/each}</ul>
        </section>
      {/if}
      {#if sections.unchanged.length}
        <details>
          <summary>{t('route_sync_section_unchanged')} <span>{sections.unchanged.length}</span></summary>
          <ul class="plain">{#each sections.unchanged as item (item.network)}<li><code>{item.network}</code>{#if item.covered_by}<small>{t('route_sync_inside', { network: item.covered_by })}</small>{/if}</li>{/each}</ul>
        </details>
      {/if}
    {/if}

    {#if sections.manual.length}
      <details>
        <summary>{t('route_group_manual')} <span>{sections.manual.length}</span></summary>
        <p class="help">{t('route_sync_manual_help')}</p>
        <ul class="plain">
          {#each sections.manual as entry (`${entry.route.kind}:${entry.route.value}`)}
            <li>
              <code>{entry.route.value}</code>
              {#if entry.offered}<small>{t('route_sync_also_offered')}</small>{:else if entry.unoffered}<small>{t('route_sync_not_offered')}</small>{/if}
              {#if entry.manageable}
                <button disabled={busy || !review.expected_revision} title={t('route_manage_help')} onclick={() => entry.manageable && changeOrigin(entry.manageable, 'vpn')}>{t('route_sync_manage')}</button>
              {/if}
            </li>
          {/each}
        </ul>
      </details>
    {/if}

    {#if sections.ignored.length}
      <details>
        <summary>{t('route_sync_section_ignored')} <span>{sections.ignored.length}</span></summary>
        <p class="help">{t('route_sync_ignored_help')}</p>
        <ul class="plain">
          {#each sections.ignored as network (network)}
            <li><code>{network}</code><button disabled={busy} onclick={() => restoreIgnored([network])}>{t('route_sync_suggest_again')}</button></li>
          {/each}
        </ul>
        {#if sections.ignored.length > 1}<button class="restore-all" disabled={busy} onclick={() => restoreIgnored(null)}>{t('route_sync_suggest_all_again')}</button>{/if}
      </details>
    {/if}
  {/if}
  {#if notice}<p class="notice" role="status">{notice}</p>{/if}
  {#if failure}<p class="failure" role="alert">{failure}</p>{/if}
{/snippet}

{#snippet actions()}
  {#if saved}
    <span class="spacer"></span>
    <button class="button secondary" disabled={busy} onclick={onclose}>{t('route_sync_later')}</button>
    {#if applyReview && onapply}
      <button class="button" disabled={busy || !applyReview.provider_ready} onclick={() => applyReview && onapply?.(applyReview)}>{applyLabel(applyReview)}</button>
    {/if}
  {:else}
    {#if stage === 'review' && actionableRows.length}
      <button class="button secondary bulk" disabled={busy} onclick={() => (choices = selectAll(review?.rows ?? [], choices))}>{t('route_sync_select_all')}</button>
      <button class="button secondary bulk" disabled={busy} onclick={() => (choices = clearSelection(choices))}>{t('route_sync_clear')}</button>
    {/if}
    <span class="spacer"></span>
    {#if stage !== 'waiting' || !embedded}
      <button class="button secondary" disabled={busy} onclick={onclose}>{dismissLabel()}</button>
    {/if}
    {#if (stage === 'full_tunnel' || stage === 'empty') && onresourcesetup}
      <button class="button" disabled={busy} onclick={onresourcesetup}>{t('route_sync_resource_setup')}</button>
    {/if}
    {#if stage === 'review'}
      <button
        class="button secondary"
        disabled={busy || !markReviewedAllowed}
        title={review?.rows.some((item) => item.type === 'withdrawn') ? t('route_sync_mark_reviewed_blocked') : undefined}
        onclick={markReviewed}
      >{t('route_sync_mark_reviewed')}</button>
      <button class="button" disabled={busy || !canSaveReview(review)} onclick={save}>{t('route_sync_save')}</button>
    {/if}
  {/if}
{/snippet}

{#if embedded}
  <div class="embedded">
    {@render content()}
    <div class="embedded-actions">{@render actions()}</div>
  </div>
{:else}
  <div class="scrim" role="presentation">
    <div class="dialog route-sync" role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="route-sync-title">
      <header>
        <div>
          <h2 id="route-sync-title">{t('route_sync_title')}</h2>
          <p class="connection">{connection}</p>
        </div>
        <button class="icon-button" aria-label={t('confirmation_close')} disabled={busy} onclick={onclose}><X size={16} /></button>
      </header>
      <div class="body">{@render content()}</div>
      <footer>{@render actions()}</footer>
    </div>
  </div>
{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 80; display: grid; place-items: center; padding: 1rem; }
  .route-sync { width: min(46rem, 100%); }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.75rem; }
  .connection { margin: 0.3rem 0 0; color: var(--ink2); font-size: 0.84rem; overflow-wrap: anywhere; }
  .body, .embedded { display: grid; align-content: start; gap: 0.8rem; }
  footer, .embedded-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
  .embedded-actions { padding-top: 0.75rem; border-top: 1px solid var(--line); }
  .spacer { flex: 1; }
  .bulk { min-height: 2rem; padding-block: 0.3rem; font-size: 0.78rem; }
  .offer-meta { display: flex; flex-wrap: wrap; gap: 0.35rem 1rem; color: var(--ink3); font-size: 0.78rem; }
  .summary-line { margin: 0; padding: 0.7rem 0.85rem; border-radius: 9px; color: var(--ink); background: var(--sunk); font-size: 0.86rem; }
  .summary-line strong { font-weight: 500; }
  .state { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; }
  .waiting { display: flex; align-items: center; gap: 0.6rem; }
  .spinner { width: 0.9rem; height: 0.9rem; flex: 0 0 auto; border: 2px solid var(--line2); border-top-color: var(--acc); border-radius: 50%; animation: spin 0.85s linear infinite; }
  .impact { padding: 0.8rem; border: 1px solid var(--line); border-radius: 10px; }
  .impact.warning { border-color: color-mix(in srgb, var(--warn) 40%, var(--line)); }
  .impact.warning h3 { color: var(--warn); }
  h3 { display: flex; align-items: baseline; gap: 0.45rem; margin: 0; font-size: 0.9rem; font-weight: 500; }
  h3 span, summary span { color: var(--ink3); font-variant-numeric: tabular-nums; font-weight: 400; }
  .help { margin: 0.4rem 0 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.5; }
  ul { display: grid; gap: 0.3rem; margin: 0.55rem 0 0; padding: 0; list-style: none; }
  .sync-row { display: grid; grid-template-columns: minmax(0, auto) minmax(0, 1fr) auto; align-items: center; gap: 0.6rem; padding: 0.35rem 0.25rem; border-radius: 8px; }
  .sync-row:hover { background: var(--sunk); }
  .sync-row.ignored code { color: var(--ink3); text-decoration: line-through; }
  .check { display: flex; align-items: center; gap: 0.55rem; margin: 0; }
  .check input { width: 1rem; min-height: 1rem; }
  code { color: var(--ink); font-size: 0.82rem; overflow-wrap: anywhere; }
  .chips { display: flex; flex-wrap: wrap; gap: 0.3rem; }
  .chip { padding: 0.08rem 0.45rem; border: 1px solid var(--line); border-radius: 999px; color: var(--ink2); background: var(--paper); font-size: 0.7rem; }
  .chip.warning { border-color: color-mix(in srgb, var(--warn) 45%, var(--line)); color: var(--warn); }
  .row-actions { display: flex; justify-content: flex-end; gap: 0.7rem; white-space: nowrap; }
  .row-actions button, .plain button, .restore-all { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: 0.76rem; }
  .row-actions button:hover:not(:disabled), .plain button:hover:not(:disabled), .restore-all:hover:not(:disabled) { color: var(--ink); }
  details { padding: 0.65rem 0.8rem; border: 1px solid var(--line); border-radius: 10px; }
  summary { display: flex; align-items: baseline; gap: 0.45rem; color: var(--ink); font-size: 0.86rem; font-weight: 500; cursor: pointer; }
  .plain li { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.35rem 0.75rem; }
  .plain small { color: var(--ink3); font-size: 0.72rem; }
  .restore-all { margin-top: 0.55rem; }
  .saved { display: grid; gap: 0.45rem; }
  .saved strong { color: var(--ok); font-size: 0.92rem; font-weight: 500; }
  .saved p, .saved li { margin: 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.5; }
  .saved h3 { margin-top: 0.35rem; }
  .warning-text { color: var(--warn); }
  .notice { margin: 0; padding: 0.65rem 0.8rem; border-radius: 8px; color: var(--ink2); background: var(--sunk); font-size: 0.8rem; }
  .failure { margin: 0; color: var(--danger); font-size: 0.8rem; }
  @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
  @media (max-width: 640px) { .sync-row { grid-template-columns: 1fr auto; } .chips { grid-column: 1 / -1; grid-row: 2; } }
</style>

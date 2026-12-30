<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // "Update networks from VPN". One component for the details panel, notifications,
  // the workspace bar, and the wizard (embedded). What may be saved is decided in
  // lib/routeSyncReview.ts; the host enforces again that a save never touches a
  // route added by the operator.
  import { onDestroy, onMount } from 'svelte';
  import { ArrowRightLeft, EllipsisVertical, EyeOff, Pin, Undo2, X } from '@lucide/svelte';
  import Menu from './Menu.svelte';
  import type { TunnelBoardClient } from '#lib/api/client.ts';
  import type { RouteChangeReview, RouteSyncReview, RouteSyncRow } from '#lib/api/types.ts';
  import { formatDate, formatNumber, formatPlural, t } from '#lib/i18n.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';
  import {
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
    rowActionLabel,
    rowCheckboxLabel,
    savePayload,
    saveThenRefresh,
    selectAll,
    startOfferWait,
    toggleIgnored,
    toggleSelected,
    transferConflictToVpn,
    type OfferWait,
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
    onbusy,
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
    /** A save or a route change is in flight, so the review must not be replaced. */
    onbusy?: (busy: boolean) => void;
    onresourcesetup?: () => void;
  } = $props();

  let review = $state<RouteSyncReview | null>(null);
  let choices = $state<ReviewChoices>({ selected: new Set(), ignore: new Set() });
  let loading = $state(true);
  let busy = $state(false);
  let failure = $state('');
  let notice = $state('');
  let timedOut = $state(false);
  let saved = $state(false);
  let savedWithoutActivation = $state(false);
  let applyReview = $state<RouteChangeReview | null>(null);
  let transferRow = $state<RouteSyncRow | null>(null);
  // False once the dialog is gone: a late answer must not close or refresh a
  // dialog that replaced this one.
  let active = true;
  let wait: OfferWait | null = null;
  const blockedHelpId = `route-sync-blocked-${Math.random().toString(36).slice(2)}`;

  const stage = $derived(offerStage(review?.summary, timedOut ? Number.POSITIVE_INFINITY : 0, waitForOffer));
  const sections = $derived(review ? reviewSections(review) : null);
  const actionableRows = $derived((review?.rows ?? []).filter(isActionableRow));
  const summaryLine = $derived(review ? reviewSummaryLine(review, choices) : '');
  const markReviewedAllowed = $derived(canMarkReviewed(review));
  const markReviewedBlocked = $derived(Boolean(review?.rows.some((item) => item.type === 'withdrawn')));
  const offerTime = $derived(review?.offer?.observed_at ?? review?.summary.checked_at ?? null);

  $effect(() => {
    onbusy?.(busy);
  });

  function accept(next: RouteSyncReview, keepChoices: boolean) {
    choices = keepChoices && review ? mergeChoices(review.rows, choices, next.rows) : defaultChoices(next.rows);
    review = next;
    failure = '';
  }

  async function load(keepChoices = false) {
    try {
      const next = await client.routeSyncReview(connection);
      if (active) accept(next, keepChoices);
    } catch (reason) {
      if (active) failure = userFacingError(reason, t('route_sync_load_failed'));
    }
  }

  function close() {
    if (active) onclose();
  }

  onMount(async () => {
    await load();
    if (!active) return;
    loading = false;
    if (waitForOffer && offerStage(review?.summary, 0, true) === 'waiting') {
      // Read-only polling: the background observation fetches the offer.
      wait = startOfferWait({
        poll: async () => {
          await load(true);
          return !active || offerStage(review?.summary, 0, true) !== 'waiting';
        },
        ontimeout: () => {
          if (active) timedOut = true;
        }
      });
    }
  });

  onDestroy(() => {
    active = false;
    wait?.stop();
    onbusy?.(false);
  });

  async function recover(reason: unknown, fallback: string) {
    if (isStaleReview(reason)) {
      notice = t('error_route_sync_stale');
      await load(true);
    } else if (active) {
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
      const { result, refreshed } = await saveThenRefresh(
        () => client.routeSyncSave(connection, payload),
        onsaved
      );
      if (!active) return;
      // Saved: the choices stay as the operator left them, so an unchecked
      // withdrawn route is not selected for removal again by a second Save.
      accept(result.review, true);
      if (!refreshed) notice = t('route_sync_saved_refresh_failed');
      // An origin-only or decline-only save changes nothing sing-box sees.
      if (!result.activation_needed) {
        if (refreshed) close();
        else savedWithoutActivation = true;
        return;
      }
      saved = true;
      try {
        const next = await client.routeChangeReview();
        if (active) applyReview = next;
      } catch (reason) {
        if (active) failure = userFacingError(reason, t('route_review_load_failed'));
      }
    }, t('route_sync_save_failed'));
  }

  function markReviewed() {
    if (!review?.expected_fingerprint) return;
    const fingerprint = review.expected_fingerprint;
    return run(async () => {
      const next = await client.routeSyncMarkReviewed(connection, fingerprint);
      if (!active) return;
      accept(next, false);
      try {
        await onsaved?.();
      } catch {
        // The review is marked; the dashboard catches up with the next revision.
      }
      close();
    }, t('route_sync_save_failed'));
  }

  function changeOrigin(network: string, origin: 'manual' | 'vpn') {
    if (!review?.expected_revision) return;
    const revision = review.expected_revision;
    return run(async () => {
      const next = await client.setRouteOrigin(connection, network, origin, revision);
      if (!active) return;
      accept(next, true);
      await onsaved?.();
    }, t('route_origin_failed'));
  }

  function transfer(row: RouteSyncRow) {
    transferRow = null;
    return run(async () => {
      const next = await transferConflictToVpn(client, connection, row);
      if (!active) return;
      accept(next, true);
      await onsaved?.();
    }, t('route_sync_transfer_failed'));
  }

  function restoreIgnored(networks: string[] | null) {
    return run(async () => {
      const next = await client.routeSyncRestoreIgnored(connection, networks);
      if (!active) return;
      accept(next, true);
      await onsaved?.();
    }, t('route_sync_save_failed'));
  }

  function reload() {
    return run(() => load(true), t('route_sync_load_failed'));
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
    if (embedded && (stage === 'timed_out' || stage === 'waiting')) return t('route_sync_check_later');
    return embedded ? t('route_sync_later') : t('common_close');
  }
</script>

{#snippet row(item: RouteSyncRow, kind: 'withdrawn' | 'new')}
  <li class={['sync-row', { ignored: choices.ignore.has(item.network) }]}>
    <label class="check">
      <input
        type="checkbox"
        aria-label={rowCheckboxLabel(item)}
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
      <Menu label={t('route_sync_row_actions', { network: item.network })} title={t('route_sync_row_actions', { network: item.network })}>
        {#snippet trigger()}<EllipsisVertical size={16} />{/snippet}
        {#if kind === 'withdrawn'}
          <button class="menu-item" role="menuitem" tabindex="-1" disabled={busy} aria-label={rowActionLabel('keep', item.network)} onclick={() => changeOrigin(item.network, 'manual')}>
            <Pin size={15} /> <span class="item-text">{t('route_keep_action')}<small>{t('route_keep_help')}</small></span>
          </button>
        {:else}
          {#if item.type === 'new_conflict' && item.conflict}
            <button class="menu-item" role="menuitem" tabindex="-1" disabled={busy} aria-label={rowActionLabel('transfer', item.network)} onclick={() => (transferRow = item)}>
              <ArrowRightLeft size={15} /> <span class="item-text">{t('route_sync_transfer')}<small>{t('route_sync_conflict', { owner: item.conflict.owner, existing: item.conflict.existing })}</small></span>
            </button>
          {/if}
          <button
            class="menu-item"
            role="menuitem"
            tabindex="-1"
            disabled={busy}
            aria-label={rowActionLabel(choices.ignore.has(item.network) ? 'undo' : 'dont_suggest', item.network)}
            onclick={() => (choices = toggleIgnored(choices, item.network, !choices.ignore.has(item.network)))}
          >
            {#if choices.ignore.has(item.network)}<Undo2 size={15} />{:else}<EyeOff size={15} />{/if}
            <span class="item-text">{choices.ignore.has(item.network) ? t('route_sync_undo') : t('route_sync_dont_suggest')}</span>
          </button>
        {/if}
      </Menu>
    </span>
    {#if transferRow?.network === item.network && item.conflict}
      <div class="transfer-confirm" role="group" aria-label={rowActionLabel('transfer', item.network)}>
        <p>{t('route_sync_transfer_confirm', { network: item.network, owner: item.conflict.owner })}</p>
        <button class="button secondary" disabled={busy} onclick={() => (transferRow = null)}>{t('common_cancel')}</button>
        <button class="button" disabled={busy} onclick={() => transfer(item)}>{t('route_sync_transfer_confirm_action')}</button>
      </div>
    {/if}
  </li>
{/snippet}

{#snippet content()}
  {#if loading}
    <p class="state" role="status">{t('route_history_loading')}</p>
  {:else if savedWithoutActivation}
    <div class="saved" role="status"><strong>{t('route_sync_saved_done')}</strong></div>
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
    {:else if stage === 'settling'}
      <p class="state settling" role="status">{t('route_sync_settling')} <button class="link-button" disabled={busy} onclick={reload}>{t('route_sync_reload')}</button></p>
    {:else if stage === 'unsupported'}
      <p class="state">{t('route_sync_unsupported')}</p>
    {:else if stage === 'unavailable'}
      <p class="state">{t('route_sync_unavailable')}</p>
    {:else if stage === 'full_tunnel' || stage === 'empty'}
      <p class="state">{stage === 'full_tunnel' ? t('route_sync_full_tunnel') : t('route_sync_empty')}</p>
    {:else if sections.withdrawn.length === 0 && sections.added.length === 0 && sections.domains.length === 0}
      <p class="state">{t('route_sync_nothing_to_update')}</p>
    {/if}

    {#if stage === 'review'}
      {#if review.summary.full_tunnel}<p class="state">{t('route_sync_full_tunnel_domains')}</p>{/if}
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
      {#if sections.domains.length}
        <section class="impact" aria-labelledby="sync-domains">
          <h3 id="sync-domains">{t('route_sync_section_domains')} <span>{sections.domains.length}</span></h3>
          <p class="help">{t('route_sync_domains_help')}</p>
          <ul>{#each sections.domains as item (item.network)}{@render row(item, 'new')}{/each}</ul>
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
                <button disabled={busy || !review.expected_revision} title={t('route_manage_help')} aria-label={rowActionLabel('manage', entry.manageable)} onclick={() => entry.manageable && changeOrigin(entry.manageable, 'vpn')}>{t('route_sync_manage')}</button>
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
            <li><code>{network}</code><button disabled={busy} aria-label={rowActionLabel('suggest_again', network)} onclick={() => restoreIgnored([network])}>{t('route_sync_suggest_again')}</button></li>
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
  {#if savedWithoutActivation}
    <span class="spacer"></span>
    <button class="button" disabled={busy} onclick={close}>{t('common_close')}</button>
  {:else if saved}
    <span class="spacer"></span>
    <button class="button secondary" disabled={busy} onclick={close}>{t('route_sync_later')}</button>
    {#if applyReview && onapply}
      <button class="button" disabled={busy || !applyReview.provider_ready} onclick={() => applyReview && onapply?.(applyReview)}>{applyLabel(applyReview)}</button>
    {/if}
  {:else}
    {#if stage === 'review' && actionableRows.length}
      <button class="button secondary bulk" disabled={busy} onclick={() => (choices = selectAll(review?.rows ?? [], choices))}>{t('route_sync_select_all')}</button>
      <button class="button secondary bulk" disabled={busy} onclick={() => (choices = clearSelection(choices))}>{t('route_sync_clear')}</button>
    {/if}
    <span class="spacer"></span>
    <!-- Always present: the wizard's wait must never leave the operator without a way out. -->
    <button class="button secondary" disabled={busy} onclick={close}>{dismissLabel()}</button>
    {#if (stage === 'full_tunnel' || stage === 'empty') && onresourcesetup}
      <button class="button" disabled={busy} onclick={onresourcesetup}>{t('route_sync_resource_setup')}</button>
    {/if}
    {#if stage === 'review'}
      {#if markReviewedBlocked}<p class="blocked-help" id={blockedHelpId}>{t('route_sync_mark_reviewed_blocked')}</p>{/if}
      <button
        class="button secondary"
        disabled={busy || !markReviewedAllowed}
        aria-describedby={markReviewedBlocked ? blockedHelpId : undefined}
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
    <div class="dialog route-sync" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && close())} aria-modal="true" aria-labelledby="route-sync-title">
      <header>
        <div>
          <h2 id="route-sync-title">{t('route_sync_title')}</h2>
          <p class="connection">{connection}</p>
        </div>
        <button class="icon-button" aria-label={t('confirmation_close')} disabled={busy} onclick={close}><X size={16} /></button>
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
  .row-actions { display: flex; justify-content: flex-end; }
  .menu-item { display: flex; min-height: 2rem; align-items: center; gap: 0.7rem; padding: 0.45rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .menu-item:hover:not(:disabled), .menu-item:focus-visible { background: var(--sunk); }
  .menu-item:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
  .menu-item:disabled { color: var(--ink3); }
  .menu-item :global(svg) { flex: 0 0 auto; align-self: flex-start; margin-top: 0.1rem; }
  .item-text { display: grid; min-width: 0; gap: 0.15rem; }
  .item-text small { color: var(--ink3); font-size: 0.72rem; line-height: 1.35; white-space: normal; }
  .plain button, .restore-all { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: 0.76rem; }
  .plain button:hover:not(:disabled), .restore-all:hover:not(:disabled) { color: var(--ink); }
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
  .blocked-help { flex-basis: 100%; order: -1; margin: 0; color: var(--ink2); font-size: 0.76rem; line-height: 1.45; }
  .transfer-confirm { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; padding: 0.55rem 0.65rem; border-radius: 8px; background: var(--sunk); }
  .transfer-confirm p { flex-basis: 100%; margin: 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.45; }
  .link-button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: inherit; }
  @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
  @media (max-width: 640px) { .sync-row { grid-template-columns: 1fr auto; } .chips { grid-column: 1 / -1; grid-row: 2; } }
</style>

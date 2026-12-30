<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // "Update networks from VPN". One component for the details panel, notifications,
  // the workspace bar, and the wizard (embedded). What may be saved is decided in
  // lib/routeSyncReview.ts; the host enforces again that a save never touches a
  // route added by the operator.
  import { onDestroy, onMount } from 'svelte';
  import { ChevronRight, CircleCheck, EyeOff, TriangleAlert, X } from '@lucide/svelte';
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
    manageRoutes,
    mergeChoices,
    offerStage,
    reviewSections,
    reviewSummary,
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
  const selectedCount = $derived(actionableRows.filter((item) => choices.selected.has(item.network)).length);
  const hasProposals = $derived(Boolean(sections && (sections.withdrawn.length || sections.added.length || sections.domains.length)));
  const summary = $derived(review ? reviewSummary(review, choices) : null);
  const manageable = $derived((sections?.manual ?? []).flatMap((entry) => (entry.manageable ? [entry.manageable] : [])));
  const manualOffered = $derived((sections?.manual ?? []).filter((entry) => entry.offered).length);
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

  function manageAll() {
    if (!review?.expected_revision) return;
    const revision = review.expected_revision;
    const networks = manageable;
    return run(async () => {
      try {
        await manageRoutes(client, connection, networks, revision, (next) => {
          if (active) accept(next, true);
        });
      } finally {
        // Also after a failure part way: the routes handed over so far are saved.
        if (active) await onsaved?.();
      }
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

{#snippet row(item: RouteSyncRow)}
  {const ignored = $derived(choices.ignore.has(item.network))}
  <li class={['sync-row', { ignored }]}>
    <label class="check">
      <input
        type="checkbox"
        aria-label={rowCheckboxLabel(item)}
        checked={choices.selected.has(item.network)}
        disabled={busy || item.type === 'new_conflict' || ignored}
        onchange={(event) => (choices = toggleSelected(choices, item.network, event.currentTarget.checked))}
      />
      <span class="row-text">
        <code>{item.network}</code>
        {#if item.conflict}<span class="chip warning">{t('route_sync_conflict', { owner: item.conflict.owner, existing: item.conflict.existing })}</span>{/if}
        {#if item.host_overlap}<span class="chip warning">{t('route_sync_host_overlap', { network: item.host_overlap })}</span>{/if}
        {#if item.declined}<span class="chip">{t('route_sync_declined')}</span>{/if}
        {#if ignored}<span class="chip">{t('route_sync_will_not_suggest')}</span>{/if}
      </span>
    </label>
    <span class="row-actions">
      {#if item.type === 'withdrawn'}
        <button class="quiet" disabled={busy} title={t('route_keep_help')} aria-label={rowActionLabel('keep', item.network)} onclick={() => changeOrigin(item.network, 'manual')}>{t('route_keep_action')}</button>
      {:else}
        {#if item.type === 'new_conflict' && item.conflict && !ignored}
          <button class="quiet" disabled={busy} aria-label={rowActionLabel('transfer', item.network)} onclick={() => (transferRow = item)}>{t('route_sync_transfer')}</button>
        {/if}
        <!-- One button for both states, so toggling it never drops keyboard focus. -->
        <button
          class={ignored ? 'quiet' : 'icon-button'}
          disabled={busy}
          title={ignored ? undefined : t('route_sync_dont_suggest')}
          aria-label={rowActionLabel(ignored ? 'undo' : 'dont_suggest', item.network)}
          onclick={() => (choices = toggleIgnored(choices, item.network, !ignored))}
        >{#if ignored}{t('route_sync_undo')}{:else}<EyeOff size={15} aria-hidden="true" />{/if}</button>
      {/if}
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
    {#if embedded}<p class="offer">{offerLine()}</p>{/if}
    {#if review.summary.truncated}<p class="state warning-text">{t('route_sync_truncated')}</p>{/if}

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
    {:else if !hasProposals}
      <p class="state up-to-date"><CircleCheck size={16} aria-hidden="true" />{t('route_sync_nothing_to_update')}</p>
    {/if}

    {#if stage === 'review'}
      {#if review.summary.full_tunnel}<p class="state">{t('route_sync_full_tunnel_domains')}</p>{/if}
      {#if actionableRows.length > 1}
        <div class="selection-bar">
          <span>{t('route_sync_selected_count', { selected: formatNumber(selectedCount), total: formatNumber(actionableRows.length) })}</span>
          <button class="quiet" disabled={busy} onclick={() => (choices = selectAll(review?.rows ?? [], choices))}>{t('route_sync_select_all')}</button>
          <button class="quiet" disabled={busy || selectedCount === 0} onclick={() => (choices = clearSelection(choices))}>{t('route_sync_clear')}</button>
        </div>
      {/if}
      {#if sections.withdrawn.length}
        <section class="impact warning" aria-labelledby="sync-withdrawn">
          <h3 id="sync-withdrawn"><TriangleAlert size={15} aria-hidden="true" />{t('route_sync_section_withdrawn')} <span>{sections.withdrawn.length}</span></h3>
          <p class="help">{t('route_sync_withdrawn_help')}</p>
          <ul>{#each sections.withdrawn as item (item.network)}{@render row(item)}{/each}</ul>
        </section>
      {/if}
      {#if sections.added.length}
        <section class="impact" aria-labelledby="sync-new">
          <h3 id="sync-new">{t('route_sync_section_new')} <span>{sections.added.length}</span></h3>
          <ul>{#each sections.added as item (item.network)}{@render row(item)}{/each}</ul>
        </section>
      {/if}
      {#if sections.domains.length}
        <section class="impact" aria-labelledby="sync-domains">
          <h3 id="sync-domains">{t('route_sync_section_domains')} <span>{sections.domains.length}</span></h3>
          <p class="help">{t('route_sync_domains_help')}</p>
          <ul>{#each sections.domains as item (item.network)}{@render row(item)}{/each}</ul>
        </section>
      {/if}
    {/if}

    {#if (stage === 'review' && sections.unchanged.length) || sections.manual.length || sections.ignored.length}
      <!-- Nothing to decide here: one quiet, collapsed group below the proposals. -->
      <div class="reference">
        {#if stage === 'review' && sections.unchanged.length}
          <details>
            <summary><ChevronRight size={15} aria-hidden="true" />{t('route_sync_section_unchanged')} <span>{sections.unchanged.length}</span></summary>
            <ul class="networks">{#each sections.unchanged as item (item.network)}<li><code>{item.network}</code>{#if item.covered_by}<small>{t('route_sync_inside', { network: item.covered_by })}</small>{/if}</li>{/each}</ul>
          </details>
        {/if}
        {#if sections.manual.length}
          <details>
            <summary>
              <ChevronRight size={15} aria-hidden="true" />{t('route_group_manual')} <span>{sections.manual.length}</span>
              {#if manualOffered}<small>{formatPlural(manualOffered, { one: 'route_sync_manual_offered_one', other: 'route_sync_manual_offered_other' })}</small>{/if}
            </summary>
            <p class="help">{t('route_sync_manual_help')}</p>
            {#if manageable.length > 1}
              <div class="manage-all">
                <p>{t('route_sync_manage_all_help', { count: formatNumber(manageable.length) })}</p>
                <button class="button secondary" disabled={busy || !review.expected_revision} onclick={manageAll}>{t('route_sync_manage_all', { count: formatNumber(manageable.length) })}</button>
              </div>
            {/if}
            <ul class="plain">
              {#each sections.manual as entry (`${entry.route.kind}:${entry.route.value}`)}
                <li>
                  <code>{entry.route.value}</code>
                  {#if entry.offered}<small>{t('route_sync_also_offered')}</small>{:else if entry.unoffered}<small>{t('route_sync_not_offered')}</small>{/if}
                  {#if entry.manageable}
                    <button class="quiet" disabled={busy || !review.expected_revision} title={t('route_manage_help')} aria-label={rowActionLabel('manage', entry.manageable)} onclick={() => entry.manageable && changeOrigin(entry.manageable, 'vpn')}>{t('route_sync_manage')}</button>
                  {/if}
                </li>
              {/each}
            </ul>
          </details>
        {/if}
        {#if sections.ignored.length}
          <details>
            <summary><ChevronRight size={15} aria-hidden="true" />{t('route_sync_section_ignored')} <span>{sections.ignored.length}</span></summary>
            <p class="help">{t('route_sync_ignored_help')}</p>
            <ul class="plain">
              {#each sections.ignored as network (network)}
                <li><code>{network}</code><button class="quiet" disabled={busy} aria-label={rowActionLabel('suggest_again', network)} onclick={() => restoreIgnored([network])}>{t('route_sync_suggest_again')}</button></li>
              {/each}
            </ul>
            {#if sections.ignored.length > 1}<button class="quiet restore-all" disabled={busy} onclick={() => restoreIgnored(null)}>{t('route_sync_suggest_all_again')}</button>{/if}
          </details>
        {/if}
      </div>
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
    {#if stage === 'review' && markReviewedBlocked}<p class="blocked-help" id={blockedHelpId}>{t('route_sync_mark_reviewed_blocked')}</p>{/if}
    <div class="outcome" aria-live="polite">
      {#if stage === 'review' && hasProposals && summary}<strong>{summary.changes}</strong><span>{summary.manual}</span>{/if}
    </div>
    <div class="buttons">
      <!-- Always present: the wizard's wait must never leave the operator without a way out. -->
      <button class="button secondary" disabled={busy} onclick={close}>{dismissLabel()}</button>
      {#if (stage === 'full_tunnel' || stage === 'empty') && onresourcesetup}
        <button class="button" disabled={busy} onclick={onresourcesetup}>{t('route_sync_resource_setup')}</button>
      {/if}
      {#if stage === 'review'}
        <button
          class="button secondary"
          disabled={busy || !markReviewedAllowed}
          aria-describedby={markReviewedBlocked ? blockedHelpId : undefined}
          onclick={markReviewed}
        >{t('route_sync_mark_reviewed')}</button>
        {#if hasProposals}<button class="button" disabled={busy || !canSaveReview(review)} onclick={save}>{t('route_sync_save')}</button>{/if}
      {/if}
    </div>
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
          <p class="connection">{connection}{#if !loading && review && !saved && !savedWithoutActivation}<span class="offer">{offerLine()}</span>{/if}</p>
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
  .connection { display: flex; flex-wrap: wrap; gap: 0.15rem 0.75rem; align-items: baseline; margin: 0.3rem 0 0; color: var(--ink2); font-size: 0.84rem; overflow-wrap: anywhere; }
  .offer { margin: 0; color: var(--ink3); font-size: 0.78rem; }
  .body, .embedded { display: grid; align-content: start; gap: 0.8rem; }
  /* Outranks the shared dialog body padding in styles.css. */
  .dialog.route-sync > .body.body { padding-top: 0.25rem; }
  footer, .embedded-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem 1rem; }
  .embedded-actions { padding-top: 0.75rem; border-top: 1px solid var(--line); }
  .spacer { flex: 1; }
  .outcome { display: grid; flex: 1 1 14rem; gap: 0.1rem; font-size: 0.84rem; line-height: 1.4; }
  .outcome strong { color: var(--ink); font-weight: 500; }
  .outcome span { color: var(--ink3); font-size: 0.76rem; }
  .buttons { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 0.5rem; margin-left: auto; }
  .state { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; }
  .waiting { display: flex; align-items: center; gap: 0.6rem; }
  .up-to-date { display: flex; align-items: center; gap: 0.5rem; }
  .up-to-date :global(svg) { flex: 0 0 auto; color: var(--ok); }
  .spinner { width: 0.9rem; height: 0.9rem; flex: 0 0 auto; border: 2px solid var(--line2); border-top-color: var(--acc); border-radius: 50%; animation: spin 0.85s linear infinite; }
  .quiet { flex: 0 0 auto; min-height: 1.75rem; padding: 0.2rem 0.5rem; border: 0; border-radius: 7px; color: var(--acc); background: transparent; font-size: 0.78rem; }
  .quiet:hover:not(:disabled) { color: var(--ink); background: var(--sunk); }
  .selection-bar { display: flex; align-items: center; gap: 0.25rem; color: var(--ink2); font-size: 0.8rem; font-variant-numeric: tabular-nums; }
  .selection-bar span { flex: 1; }
  .impact, .reference { border: 1px solid var(--line); border-radius: 10px; }
  .impact { padding-top: 0.8rem; border-color: var(--line2); }
  .impact.warning { border-color: color-mix(in srgb, var(--warn) 40%, var(--line)); }
  .impact.warning h3 { color: var(--warn); }
  .impact.warning h3 :global(svg) { align-self: center; }
  .impact > h3, .impact > .help { padding-inline: 0.9rem; }
  h3 { display: flex; align-items: baseline; gap: 0.45rem; margin: 0; font-size: 0.9rem; font-weight: 500; }
  h3 span, summary span { color: var(--ink3); font-variant-numeric: tabular-nums; font-weight: 400; }
  .help { margin: 0.3rem 0 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.5; }
  ul { display: grid; margin: 0.6rem 0 0; padding: 0; list-style: none; }
  .sync-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0 0.5rem; padding-right: 0.5rem; border-top: 1px solid var(--line); }
  .sync-row:last-child { border-radius: 0 0 9px 9px; }
  .sync-row:hover { background: var(--sunk); }
  .sync-row.ignored code { color: var(--ink3); text-decoration: line-through; }
  /* The label fills the row, so the whole row toggles its checkbox. */
  .check { display: flex; flex: 1 1 12rem; min-width: 0; min-height: 2.75rem; align-items: center; gap: 0.7rem; margin: 0; padding: 0.45rem 0 0.45rem 0.9rem; cursor: pointer; }
  .check:has(input:disabled) { cursor: default; }
  .row-text { display: flex; flex-wrap: wrap; min-width: 0; align-items: center; gap: 0.3rem 0.6rem; }
  code { color: var(--ink); font-size: 0.82rem; overflow-wrap: anywhere; }
  .chip { padding: 0.08rem 0.45rem; border: 1px solid var(--line); border-radius: 999px; color: var(--ink2); background: var(--paper); font-size: 0.7rem; }
  .chip.warning { border-color: color-mix(in srgb, var(--warn) 45%, var(--line)); color: var(--warn); }
  .row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 0.25rem; margin-left: auto; }
  details + details { border-top: 1px solid var(--line); }
  details[open] { padding-bottom: 0.8rem; }
  details > :not(summary) { margin-inline: 2.2rem 0.9rem; }
  summary { display: flex; flex-wrap: wrap; align-items: center; gap: 0.2rem 0.45rem; padding: 0.7rem 0.9rem 0.7rem 0.75rem; border-radius: 9px; color: var(--ink2); font-size: 0.84rem; list-style: none; cursor: pointer; }
  summary::-webkit-details-marker { display: none; }
  summary:hover, details[open] > summary { color: var(--ink); }
  summary:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
  summary :global(svg) { flex: 0 0 auto; color: var(--ink3); transition: transform 0.15s ease; }
  details[open] > summary :global(svg) { transform: rotate(90deg); }
  summary small { margin-left: auto; font-size: 0.74rem; }
  details > .help { margin: 0 0.9rem 0 2.2rem; }
  details > ul { margin-top: 0.4rem; }
  .networks { grid-template-columns: repeat(auto-fill, minmax(10rem, 1fr)); gap: 0.35rem 1rem; }
  .networks li { display: grid; align-content: start; }
  .plain li { display: flex; flex-wrap: wrap; min-height: 2rem; align-items: center; gap: 0.1rem 0.75rem; }
  .plain li + li { border-top: 1px solid var(--line); }
  .plain code { min-width: 9.5rem; }
  .plain small, .networks small { color: var(--ink3); font-size: 0.74rem; }
  .plain .quiet { margin: 0 -0.5rem 0 auto; }
  .manage-all { display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem 1rem; margin-top: 0.6rem; padding: 0.65rem 0.8rem; border-radius: 8px; background: var(--sunk); }
  .manage-all p { flex: 1 1 16rem; margin: 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.45; }
  .manage-all .button { min-height: 2rem; padding-block: 0.3rem; font-size: 0.78rem; }
  details > .restore-all { margin: 0.4rem 0 0 1.7rem; }
  .saved { display: grid; gap: 0.45rem; }
  .saved strong { color: var(--ok); font-size: 0.92rem; font-weight: 500; }
  .saved p, .saved li { margin: 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.5; }
  .saved h3 { margin-top: 0.35rem; }
  .warning-text { color: var(--warn); }
  .notice { margin: 0; padding: 0.65rem 0.8rem; border-radius: 8px; color: var(--ink2); background: var(--sunk); font-size: 0.8rem; }
  .failure { margin: 0; color: var(--danger); font-size: 0.8rem; }
  .blocked-help { flex-basis: 100%; margin: 0; color: var(--ink2); font-size: 0.76rem; line-height: 1.45; }
  .transfer-confirm { flex-basis: 100%; margin: 0 0.4rem 0.6rem 0.9rem; display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; padding: 0.55rem 0.65rem; border-radius: 8px; background: var(--sunk); }
  .transfer-confirm p { flex-basis: 100%; margin: 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.45; }
  .link-button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: inherit; }
  @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
</style>

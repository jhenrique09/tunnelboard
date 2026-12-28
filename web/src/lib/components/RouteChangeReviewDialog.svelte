<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { RotateCcwClock, X } from '@lucide/svelte';
  import type { RouteChangeReview, RouteValue } from '#lib/api/types.ts';
  import { t } from '#lib/i18n.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let { review, force, busy = false, onclose, onconfirm, onhistory }: {
    /** Null while the review is still being read. */
    review: RouteChangeReview | null;
    force: boolean;
    busy?: boolean;
    onclose: () => void;
    onconfirm: () => void;
    onhistory: () => void;
  } = $props();
  let interruptionsAcknowledged = $state(false);
  const needsAcknowledgement = $derived((review?.interruptions.length ?? 0) > 0);
  const canConfirm = $derived(!busy && review?.provider_ready === true && (!needsAcknowledgement || interruptionsAcknowledged));

  function routeLabel(route: RouteValue): string {
    return route.alias ? `${route.value} (${route.alias})` : route.value;
  }
</script>

<div class="scrim" role="presentation">
  <div class="dialog route-review" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && onclose())} aria-modal="true" aria-labelledby="route-review-title">
    <header>
      <div><p class="eyebrow">{t('route_review_eyebrow')}</p><h2 id="route-review-title">{force ? t('route_review_reapply_title') : t('route_review_title')}</h2></div>
      <button class="icon-button" aria-label={t('confirmation_close')} disabled={busy} onclick={onclose}><X size={16} /></button>
    </header>
    <div class="body" aria-busy={!review}>
      {#if !review}
        <p class="loading" role="status"><span class="button-spinner" aria-hidden="true"></span>{t('route_review_loading')}</p>
      {:else}
      {#if review.activated_revision_unknown}
        <p class="unknown" role="status">{t('route_review_previous_unknown')}</p>
      {:else if review.changes.added.length === 0 && review.changes.removed.length === 0 && review.changes.transfers.length === 0 && review.changes.internal_dns_changes.length === 0 && review.changes.service_changes.length === 0 && (review.changes.origin_changes ?? []).length === 0}
        <p>{t('route_review_no_semantic_changes')}</p>
      {/if}

      {#if review.changes.added.length > 0}
        <section aria-labelledby="route-review-added"><h3 id="route-review-added">{t('route_review_added')}</h3><ul>{#each review.changes.added as item}<li><strong>{item.connection}</strong>: {routeLabel(item.route)}</li>{/each}</ul></section>
      {/if}
      {#if review.changes.removed.length > 0}
        <section aria-labelledby="route-review-removed"><h3 id="route-review-removed">{t('route_review_removed')}</h3><ul>{#each review.changes.removed as item}<li><strong>{item.connection}</strong>: {routeLabel(item.route)}</li>{/each}</ul></section>
      {/if}
      {#if review.changes.transfers.length > 0}
        <section aria-labelledby="route-review-transfers"><h3 id="route-review-transfers">{t('route_review_transfers')}</h3><ul>{#each review.changes.transfers as item}<li>{routeLabel(item.route)}: <strong>{item.from_connection}</strong> → <strong>{item.to_connection}</strong></li>{/each}</ul></section>
      {/if}
      {#if (review.changes.origin_changes ?? []).length > 0}
        <section aria-labelledby="route-review-origins"><h3 id="route-review-origins">{t('route_review_origin_changes')}</h3><ul>{#each review.changes.origin_changes ?? [] as item}<li><strong>{item.connection}</strong>: {routeLabel(item.route)} — {item.after === 'vpn' ? t('route_review_now_vpn') : t('route_review_now_manual')}</li>{/each}</ul></section>
      {/if}
      {#if review.changes.internal_dns_changes.length > 0}
        <section aria-labelledby="route-review-dns"><h3 id="route-review-dns">{t('route_review_dns')}</h3><ul>{#each review.changes.internal_dns_changes as item}<li><strong>{item.connection}</strong>: {item.before ?? '—'} → {item.after ?? '—'}</li>{/each}</ul></section>
      {/if}
      {#if review.changes.service_changes.length > 0}
        <section aria-labelledby="route-review-services"><h3 id="route-review-services">{t('route_review_services')}</h3><ul>{#each review.changes.service_changes as item}<li>{item.connection}</li>{/each}</ul></section>
      {/if}

      {#if review.interruptions.length > 0}
        <section class="interruptions" aria-labelledby="route-review-interruptions">
          <h3 id="route-review-interruptions">{t('route_review_interruptions')}</h3>
          <ul>{#each review.interruptions as item}<li><strong>{item.connection}</strong> — {item.risk === 'automatic' ? t('route_review_auth_automatic') : t('route_review_auth_may_need_sign_in')}</li>{/each}</ul>
          <label><input type="checkbox" bind:checked={interruptionsAcknowledged} /> <span>{t('route_review_acknowledge_interruptions')}</span></label>
        </section>
      {/if}
      {#if !review.provider_ready}<p class="unknown" role="alert">{t('route_review_provider_not_ready')}</p>{/if}
      {/if}
    </div>
    <footer>
      <button class="button secondary history" disabled={busy} onclick={onhistory}><RotateCcwClock size={15} /> {t('route_history_title')}</button>
      <span class="spacer"></span>
      <button class="button secondary" disabled={busy} onclick={onclose}>{t('common_cancel')}</button>
      <button class="button" disabled={!canConfirm} onclick={onconfirm}>{force ? t('page_reapply_action') : t('page_apply_action')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 85; display: grid; place-items: center; padding: 1rem; background: rgba(24, 26, 29, 0.42); backdrop-filter: blur(4px); }
  .route-review { width: min(46rem, 100%); max-height: min(50rem, calc(100vh - 2rem)); display: flex; flex-direction: column; }
  header, footer { display: flex; align-items: center; gap: 0.75rem; }
  header { justify-content: space-between; }
  footer { margin-top: 1rem; }
  .body { overflow: auto; display: grid; gap: 0.8rem; }
  .body section { padding: 0.8rem; border: 1px solid var(--line); border-radius: 10px; }
  h3 { font-size: 0.9rem; }
  ul { margin: 0.55rem 0 0; padding-left: 1.25rem; color: var(--ink2); font-size: 0.84rem; line-height: 1.55; }
  .unknown { padding: 0.75rem; border-radius: 9px; color: var(--ink2); background: var(--sunk); }
  .loading { display: flex; align-items: center; gap: 0.6rem; padding: 0.75rem 0; color: var(--ink2); font-size: 0.88rem; }
  .interruptions { border-color: color-mix(in srgb, var(--warn) 40%, var(--line)) !important; }
  label { display: flex; align-items: flex-start; gap: 0.55rem; margin-top: 0.75rem; color: var(--ink2); font-size: 0.84rem; }
  label input { width: 1rem; min-height: 1rem; margin-top: 0.1rem; }
  .spacer { flex: 1; }
</style>

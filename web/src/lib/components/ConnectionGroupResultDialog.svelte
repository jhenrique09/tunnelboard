<script lang="ts">
  import { X } from '@lucide/svelte';
  import { t, type MessageId } from '$lib/i18n';
  import type { ConnectionGroupOperationResult, ConnectionGroupOutcomeStatus } from '$lib/api/types';

  let { result, onclose }: {
    result: ConnectionGroupOperationResult;
    onclose: () => void;
  } = $props();
  const statusMessages: Record<ConnectionGroupOutcomeStatus, MessageId> = {
    succeeded: 'organization_group_status_succeeded',
    failed: 'organization_group_status_failed',
    skipped: 'organization_group_status_skipped',
    authentication_cancelled: 'organization_group_status_authentication_cancelled'
  };
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="backdrop" role="presentation" onclick={(event) => event.target === event.currentTarget && onclose()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="group-result-title" tabindex="-1">
    <header>
      <div><p>{t('organization_eyebrow')}</p><h2 id="group-result-title">{t('organization_group_result_title')}</h2></div>
      <button aria-label={t('common_close')} onclick={onclose}><X size={16} /></button>
    </header>
    <p class="summary">{t('organization_group_result_summary', {
      succeeded: result.counts.succeeded,
      failed: result.counts.failed,
      cancelled: result.counts.authentication_cancelled,
      skipped: result.counts.skipped
    })}</p>
    <ul>
      {#each result.outcomes as outcome (outcome.connection)}
        <li><strong>{outcome.connection}</strong><span class:failure={outcome.status === 'failed' || outcome.status === 'authentication_cancelled'}>{t(statusMessages[outcome.status])}</span></li>
      {/each}
    </ul>
    {#if result.truncated > 0}<p class="truncated">{t('organization_group_result_truncated', { count: result.truncated })}</p>{/if}
    <footer><button onclick={onclose}>{t('common_close')}</button></footer>
  </div>
</div>

<style>
  .backdrop { position: fixed; z-index: 101; inset: 0; display: grid; place-items: center; padding: 1rem; background: rgba(0,0,0,.48); }
  .dialog { width: min(34rem, 100%); max-height: min(80vh, 44rem); overflow: auto; padding: 1.5rem; border: 1px solid var(--line); border-radius: 14px; background: var(--card); }
  header, li, footer { display: flex; align-items: center; justify-content: space-between; gap: .75rem; }
  header p { margin: 0; color: var(--ink3); font-size: .74rem; text-transform: uppercase; }
  h2 { margin: .2rem 0 .8rem; font-size: 1.25rem; }
  .summary, .truncated { color: var(--ink2); font-size: .82rem; }
  ul { display: grid; gap: .35rem; padding: 0; list-style: none; }
  li { padding: .6rem .7rem; border: 1px solid var(--line); border-radius: 8px; }
  li span { color: var(--ok); font-size: .78rem; }
  li span.failure { color: var(--danger); }
  footer { justify-content: flex-end; margin-top: 1rem; }
  button { padding: .45rem .65rem; border: 1px solid var(--line2); border-radius: 7px; color: var(--ink2); background: transparent; }
</style>

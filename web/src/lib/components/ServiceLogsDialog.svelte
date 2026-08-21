<script lang="ts">
  import { onMount } from 'svelte';
  import { X } from '@lucide/svelte';
  import type { TunnelBoardClient } from '$lib/api/client';
  import type { NativeServiceLogs } from '$lib/api/types';
  import { userFacingError } from '$lib/userError';
  import { formatNumber, t } from '$lib/i18n';

  let {
    client,
    onclose
  }: {
    client: TunnelBoardClient;
    onclose: () => void;
  } = $props();

  let logs = $state<NativeServiceLogs | null>(null);
  let loading = $state(false);
  let error = $state('');

  async function refresh() {
    loading = true;
    error = '';
    try {
      logs = await client.serviceLogs();
    } catch (reason) {
      error = userFacingError(reason, t('logs_service_read_failed'));
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void refresh();
  });
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="service-logs-title">
    <header>
      <div>
        <p class="eyebrow">{t('logs_service_eyebrow')}</p>
        <h2 id="service-logs-title">{t('logs_service_title')}</h2>
      </div>
      <button class="icon-button" aria-label={t('logs_service_close')} onclick={onclose}><X size={16} /></button>
    </header>

    {#if logs?.last_error}
      <div class="failure-context" role="alert">
        <strong>{t('logs_service_latest_error')}</strong>
        <p>{logs.last_error}</p>
      </div>
    {/if}

    <div class="toolbar">
      <span>{t('logs_service_tail', { count: formatNumber(logs?.tail ?? 500) })}</span>
      <button class="button secondary" disabled={loading} onclick={refresh}>
        {loading ? t('logs_reading') : t('logs_refresh')}
      </button>
    </div>

    <div class="output" aria-live="polite" aria-busy={loading}>
      {#if error}
        <p class="error" role="alert">{error}</p>
      {:else if loading && !logs}
        <p class="placeholder">{t('logs_service_reading')}</p>
      {:else}
        <section>
          <pre>{logs?.output || t('logs_service_empty')}</pre>
        </section>
      {/if}
    </div>

    <footer>
      <small>{t('logs_local_notice')}</small>
      <button class="button" onclick={onclose}>{t('common_close')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 45; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.9); backdrop-filter: blur(9px); }
  .dialog { display: grid; grid-template-rows: auto auto auto minmax(12rem, 1fr) auto; width: min(72rem, 100%); max-height: calc(100vh - 2rem); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.58); }
  header, footer, .toolbar { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1rem 1.2rem; }
  header, .toolbar { border-bottom: 1px solid var(--line); }
  footer { border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .failure-context { padding: 0.85rem 1.2rem; border-bottom: 1px solid rgba(255, 111, 114, 0.3); background: rgba(255, 111, 114, 0.06); }
  .failure-context strong { color: var(--coral); font-size: 0.78rem; }
  .failure-context p { margin: 0.3rem 0 0; color: var(--text); font: 0.72rem/1.45 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .toolbar span, footer small { color: var(--muted); font-size: 0.7rem; }
  .toolbar .button { min-height: 2rem; padding: 0.35rem 0.65rem; }
  .output { min-height: 12rem; overflow: auto; background: #050a0f; }
  pre { min-width: max-content; margin: 0; padding: 1rem 1.2rem; color: #b8c8d1; font: 0.72rem/1.55 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; white-space: pre; tab-size: 2; }
  .placeholder, .error { margin: 0; padding: 1.2rem; font-size: 0.78rem; }
  .placeholder { color: var(--muted); }
  .error { color: var(--coral); }
  @media (max-width: 640px) {
    .scrim { align-items: stretch; padding: 0; }
    .dialog { max-height: 100vh; }
    footer { align-items: flex-start; flex-direction: column; }
  }
</style>

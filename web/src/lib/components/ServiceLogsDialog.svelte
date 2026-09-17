<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount, tick } from 'svelte';
  import { ArrowDownToLine, RefreshCw, X } from '@lucide/svelte';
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
  let outputElement: HTMLDivElement | undefined;
  let visibleOutput = $derived.by(() => {
    if (!logs) return '';
    if (!logs.last_error || logs.output.includes(logs.last_error)) return logs.output;
    return [logs.output, logs.last_error].filter(Boolean).join('\n');
  });
  const MINIMUM_REFRESH_DURATION_MS = 1_000;

  async function scrollToBottom() {
    await tick();
    await new Promise<void>((resolve) => {
      window.requestAnimationFrame(() => {
        window.requestAnimationFrame(() => {
          if (outputElement) outputElement.scrollTop = outputElement.scrollHeight;
          resolve();
        });
      });
    });
  }

  async function refresh() {
    const startedAt = Date.now();
    loading = true;
    error = '';
    try {
      logs = await client.serviceLogs();
      void scrollToBottom();
    } catch (reason) {
      error = userFacingError(reason, t('logs_service_read_failed'));
    } finally {
      const remaining = MINIMUM_REFRESH_DURATION_MS - (Date.now() - startedAt);
      if (remaining > 0) {
        await new Promise((resolve) => window.setTimeout(resolve, remaining));
      }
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

    <div class="toolbar">
      <span>{t('logs_service_tail', { count: formatNumber(logs?.tail ?? 500) })}</span>
      <div class="toolbar-actions">
        <button class="button secondary" disabled={!logs} onclick={() => void scrollToBottom()}>
          <ArrowDownToLine size={14} />
          {t('logs_scroll_bottom')}
        </button>
        <button class="button secondary" disabled={loading} aria-busy={loading} onclick={refresh}>
          <span class="refresh-icon" class:spinning={loading}><RefreshCw size={14} /></span>
          {loading ? t('logs_reading') : t('logs_refresh')}
        </button>
      </div>
    </div>

    <div class="output" aria-live="polite" aria-busy={loading} bind:this={outputElement}>
      {#if error}
        <p class="error" role="alert">{error}</p>
      {:else if loading && !logs}
        <p class="placeholder">{t('logs_service_reading')}</p>
      {:else}
        <section>
          <pre>{visibleOutput || t('logs_service_empty')}</pre>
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
  .scrim { position: fixed; inset: 0; z-index: 45; display: grid; place-items: center; }
  .dialog { display: grid; grid-template-rows: auto auto minmax(12rem, 1fr) auto; width: min(72rem, 100%); max-height: calc(100vh - 3.5rem); overflow: hidden; }
  header, footer, .toolbar { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  .toolbar { padding: 0.75rem 1.75rem; border-block: 1px solid var(--line); background: var(--sunk); }
  .toolbar-actions { display: flex; align-items: center; gap: 0.5rem; }
  .toolbar span, footer small { color: var(--ink3); font-size: 0.76rem; }
  .toolbar .button { min-height: 2rem; padding: 0.35rem 0.65rem; }
  .refresh-icon { display: inline-flex; }
  .refresh-icon.spinning { animation: spin 0.8s linear infinite; }
  .output { min-height: 12rem; overflow: auto; background: var(--terminal); }
  pre { min-width: max-content; margin: 0; padding: 1rem 1.2rem; color: #c7d0d8; font: 0.76rem/1.55 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; white-space: pre; tab-size: 2; cursor: text; user-select: text; -webkit-user-select: text; }
  .placeholder, .error { margin: 0; padding: 1.2rem; font-size: 0.78rem; }
  .placeholder { color: var(--muted); }
  .error { color: var(--coral); }
  @media (prefers-reduced-motion: reduce) { .refresh-icon.spinning { animation: none; } }
  @media (max-width: 640px) {
    .dialog { max-height: calc(100vh - 1.5rem); }
    .toolbar { align-items: flex-start; flex-direction: column; }
    .toolbar-actions { width: 100%; flex-wrap: wrap; }
    footer { align-items: flex-start; flex-direction: column; }
  }
</style>

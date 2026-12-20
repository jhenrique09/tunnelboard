<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount, tick } from 'svelte';
  import { ArrowDownToLine, X } from '@lucide/svelte';
  import type { TunnelBoardClient } from '#lib/api/client.ts';
  import type { ComposeLogs } from '#lib/api/types.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { formatNumber, t } from '#lib/i18n.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';

  let {
    vpnName,
    client,
    reason = '',
    onclose
  }: {
    vpnName: string;
    client: TunnelBoardClient;
    reason?: string;
    onclose: () => void;
  } = $props();

  let logs = $state<ComposeLogs | null>(null);
  let loading = $state(false);
  let error = $state('');
  let outputElement: HTMLDivElement | undefined;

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
    loading = true;
    error = '';
    try {
      logs = await client.logs(vpnName);
      void scrollToBottom();
    } catch (reason) {
      error = userFacingError(reason, t('logs_connection_read_failed'));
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
  <div class="dialog" class:with-failure={Boolean(reason)} role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="compose-logs-title">
    <header>
      <div>
        <p class="eyebrow">{t('logs_compose_eyebrow')}</p>
        <h2 id="compose-logs-title">{t('logs_connection_title', { name: vpnName })}</h2>
      </div>
      <button class="icon-button" aria-label={t('logs_connection_close')} onclick={onclose}><X size={16} /></button>
    </header>

    {#if reason}
      <div class="failure-context" role="alert">
        <strong>{t('logs_connection_test_failed')}</strong>
        <p>{reason}</p>
      </div>
    {/if}

    <div class="toolbar">
      <span>{t('logs_connection_tail', { count: formatNumber(logs?.tail ?? 500) })}</span>
      <div class="toolbar-actions">
        <button class="button secondary" disabled={!logs} onclick={() => void scrollToBottom()}>
          <ArrowDownToLine size={14} />
          {t('logs_scroll_bottom')}
        </button>
        <button class="button secondary" disabled={loading} onclick={refresh}>
          {loading ? t('logs_reading') : t('logs_refresh')}
        </button>
      </div>
    </div>

    <div class="output" aria-live="polite" aria-busy={loading} bind:this={outputElement}>
      {#if error}
        <p class="error" role="alert">{error}</p>
      {:else if loading && !logs}
        <p class="placeholder">{t('logs_connection_reading')}</p>
      {:else}
        <pre>{logs?.output || t('logs_connection_empty')}</pre>
      {/if}
    </div>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 45; display: grid; place-items: center; }
  .dialog { display: grid; grid-template-rows: auto auto minmax(0, 1fr); width: min(72rem, 100%); height: calc(100vh - 3.5rem); overflow: hidden; }
  .dialog.with-failure { grid-template-rows: auto auto auto minmax(0, 1fr); }
  header, .toolbar { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  .toolbar { padding: 0.75rem 1.75rem; border-block: 1px solid var(--line); background: var(--sunk); }
  .toolbar-actions { display: flex; align-items: center; gap: 0.5rem; }
  .failure-context { margin: 0 1.75rem 1rem; padding: 0.85rem 1rem; border-radius: 10px; background: color-mix(in srgb, var(--danger) 7%, transparent); }
  .failure-context strong { color: var(--danger); font-size: 0.8rem; }
  .failure-context p { margin: 0.3rem 0 0; color: var(--ink2); font-size: 0.78rem; line-height: 1.45; cursor: text; user-select: text; -webkit-user-select: text; }
  .toolbar span { color: var(--ink3); font-size: 0.76rem; }
  .toolbar .button { min-height: 2rem; padding: 0.35rem 0.65rem; }
  .output { min-height: 0; overflow: auto; background: var(--terminal); }
  pre { min-width: max-content; margin: 0; padding: 1rem 1.2rem; color: #c7d0d8; font: 0.76rem/1.55 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; white-space: pre; tab-size: 2; cursor: text; user-select: text; -webkit-user-select: text; }
  .placeholder, .error { margin: 0; padding: 1.2rem; font-size: 0.78rem; }
  .placeholder { color: var(--muted); }
  .error { color: var(--coral); }
  @media (max-width: 640px) {
    .dialog { height: calc(100vh - 1.5rem); }
    .toolbar { align-items: flex-start; flex-direction: column; }
    .toolbar-actions { width: 100%; flex-wrap: wrap; }
  }
</style>

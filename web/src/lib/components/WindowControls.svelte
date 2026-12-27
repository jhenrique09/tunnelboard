<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { Copy, Minus, Square, X } from '@lucide/svelte';
  import type {
    DesktopWindowAction,
    DesktopWindowActionResult,
    DesktopWindowPlatform
  } from '#lib/api/types.ts';
  import { t } from '#lib/i18n.ts';

  let {
    platform,
    onaction
  }: {
    platform: DesktopWindowPlatform;
    onaction: (action: DesktopWindowAction) => Promise<DesktopWindowActionResult | null>;
  } = $props();

  // The Linux host reports the real state, which a tiling shortcut or a drag to the
  // screen edge also changes; elsewhere only these buttons change it.
  let maximized = $state(typeof document !== 'undefined' && document.documentElement.dataset.windowMaximized === 'true');
  let busy = $state(false);

  function windowStateChanged(event: Event) {
    maximized = (event as CustomEvent<{ maximized: boolean }>).detail.maximized;
  }

  $effect(() => {
    window.addEventListener('tunnelboard:window-state', windowStateChanged);
    return () => window.removeEventListener('tunnelboard:window-state', windowStateChanged);
  });

  async function perform(action: DesktopWindowAction) {
    if (busy) return;
    if (action === 'close') {
      void onaction(action);
      return;
    }
    busy = true;
    try {
      const result = await onaction(action);
      if (result) maximized = result.maximized;
    } finally {
      busy = false;
    }
  }
</script>

<div class="window-controls" class:macos={platform === 'macos'} aria-label={t('window_controls')}>
  {#if platform === 'macos'}
    <button class="close" disabled={busy} aria-label={t('window_close')} title={t('window_close')} onclick={() => perform('close')}><X size={8} strokeWidth={2.5} /></button>
    <button class="minimize" disabled={busy} aria-label={t('window_minimize')} title={t('window_minimize')} onclick={() => perform('minimize')}><Minus size={8} strokeWidth={2.5} /></button>
    <button class="maximize" disabled={busy} aria-label={t(maximized ? 'window_restore' : 'window_maximize')} title={t(maximized ? 'window_restore' : 'window_maximize')} onclick={() => perform('toggle_maximize')}>
      {#if maximized}<Copy size={7} strokeWidth={2.5} />{:else}<Square size={7} strokeWidth={2.5} />{/if}
    </button>
  {:else}
    <button disabled={busy} aria-label={t('window_minimize')} title={t('window_minimize')} onclick={() => perform('minimize')}><Minus size={15} /></button>
    <button disabled={busy} aria-label={t(maximized ? 'window_restore' : 'window_maximize')} title={t(maximized ? 'window_restore' : 'window_maximize')} onclick={() => perform('toggle_maximize')}>
      {#if maximized}<Copy size={13} />{:else}<Square size={12} />{/if}
    </button>
    <button class="close" disabled={busy} aria-label={t('window_close')} title={t('window_close')} onclick={() => perform('close')}><X size={16} /></button>
  {/if}
</div>

<style>
  .window-controls { display: flex; height: 100%; flex: 0 0 auto; align-items: stretch; }
  button { display: grid; width: 2.85rem; height: 100%; min-height: 0; place-items: center; padding: 0; border: 0; border-radius: 0; color: var(--ink2); background: transparent; }
  button:hover:not(:disabled) { color: var(--ink); background: var(--sunk); }
  button.close:hover:not(:disabled) { color: #fff; background: #c42b1c; }
  button:focus-visible { position: relative; z-index: 1; outline: 2px solid var(--acc); outline-offset: -3px; }
  .macos { height: auto; align-items: center; gap: 0.5rem; }
  .macos button { width: 0.75rem; height: 0.75rem; border-radius: 50%; color: rgba(48, 38, 26, 0.75); }
  .macos button.close { background: #ff5f57; box-shadow: inset 0 0 0 0.5px rgba(130, 25, 20, 0.24); }
  .macos button.minimize { background: #febc2e; box-shadow: inset 0 0 0 0.5px rgba(130, 85, 10, 0.22); }
  .macos button.maximize { background: #28c840; box-shadow: inset 0 0 0 0.5px rgba(15, 100, 30, 0.24); }
  .macos button:hover:not(:disabled) { color: rgba(48, 38, 26, 0.75); }
  .macos button :global(svg) { opacity: 0; transition: opacity 80ms ease; }
  .macos:hover button :global(svg), .macos button:focus-visible :global(svg) { opacity: 1; }
  .macos button:focus-visible { outline-offset: 2px; }
  @media (prefers-reduced-motion: reduce) { .macos button :global(svg) { transition: none; } }
</style>

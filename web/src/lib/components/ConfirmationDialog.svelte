<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import { t } from '#lib/i18n.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';

  let {
    eyebrow = t('confirmation_eyebrow'),
    title,
    message,
    confirmLabel = t('confirmation_confirm'),
    danger = false,
    onclose,
    onconfirm
  }: {
    eyebrow?: string;
    title: string;
    message: string;
    confirmLabel?: string;
    danger?: boolean;
    onclose: () => void;
    onconfirm: () => void;
  } = $props();
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="scrim" role="presentation">
  <div
    class="dialog"
    role="alertdialog" {@attach dialogFocus}
    aria-modal="true"
    aria-labelledby="confirmation-title"
    aria-describedby="confirmation-message"
  >
    <header>
      <div>
        <p class="eyebrow">{eyebrow}</p>
        <h2 id="confirmation-title">{title}</h2>
      </div>
      <button class="icon-button" aria-label={t('confirmation_close')} onclick={onclose}><X size={16} /></button>
    </header>
    <div class="body">
      <p id="confirmation-message">{message}</p>
    </div>
    <footer>
      <button class="button secondary" onclick={onclose}>{t('common_cancel')}</button>
      <button class:danger class="button" onclick={onconfirm}>{confirmLabel}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 120; display: grid; place-items: center; background: rgba(24, 26, 29, 0.36); backdrop-filter: blur(4px); }
  .dialog { width: min(34rem, 100%); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { justify-content: flex-end; }
  .body p { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.55; }
</style>

<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import type { VpnSummary } from '#lib/api/types.ts';
  import { t } from '#lib/i18n.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let {
    vpn,
    busy = false,
    onclose,
    onconfirm
  }: {
    vpn: VpnSummary;
    busy?: boolean;
    onclose: () => void;
    onconfirm: (vpn: VpnSummary, confirmation: string) => void;
  } = $props();

  let confirmation = $state('');
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="alertdialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && onclose())} aria-modal="true" aria-labelledby="remove-vpn-title" aria-describedby="remove-vpn-description">
    <header>
      <div>
        <p class="eyebrow">{t('removal_eyebrow')}</p>
        <h2 id="remove-vpn-title">{t('removal_title', { name: vpn.name })}</h2>
      </div>
      <button class="icon-button" disabled={busy} aria-label={t('removal_close')} onclick={onclose}><X size={16} /></button>
    </header>

    <div class="body">
      <div class="warning" id="remove-vpn-description">
        <strong>{t('removal_irreversible')}</strong>
        <p>{t('removal_description')}</p>
      </div>
      <label>
        {t('removal_confirmation', { name: vpn.name })}
        <input bind:value={confirmation} autocomplete="off" spellcheck="false" />
      </label>
    </div>

    <footer>
      <button class="button secondary" disabled={busy} onclick={onclose}>{t('common_cancel')}</button>
      <button
        class="button danger"
        disabled={busy || confirmation !== vpn.name}
        onclick={() => onconfirm(vpn, confirmation)}
      >
        {busy ? t('removal_progress') : t('removal_action')}
      </button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 25; display: grid; place-items: center; }
  .dialog { width: min(34rem, 100%); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { justify-content: flex-end; }
  .body { display: grid; gap: 1rem; }
  .warning { padding: 1rem; border-radius: 10px; background: var(--sunk); }
  .warning strong { color: var(--danger); font-weight: 500; }
  .warning p { margin: 0.4rem 0 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.5; }
  label { display: grid; gap: 0.5rem; color: var(--ink2); font-size: 0.81rem; font-weight: 400; }
</style>

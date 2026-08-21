<script lang="ts">
  import { X } from '@lucide/svelte';
  import { t } from '$lib/i18n';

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
    role="alertdialog"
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
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); backdrop-filter: blur(9px); }
  .dialog { width: min(34rem, 100%); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .body { padding: 1.3rem; }
  .body p { margin: 0; color: var(--muted); font-size: 0.8rem; line-height: 1.6; }
</style>

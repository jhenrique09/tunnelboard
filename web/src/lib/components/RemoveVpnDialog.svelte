<script lang="ts">
  import { X } from '@lucide/svelte';
  import type { VpnSummary } from '$lib/api/types';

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
  <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="remove-vpn-title" aria-describedby="remove-vpn-description">
    <header>
      <div>
        <p class="eyebrow">Permanent local removal</p>
        <h2 id="remove-vpn-title">Remove “{vpn.name}”?</h2>
      </div>
      <button class="icon-button" disabled={busy} aria-label="Close removal dialog" onclick={onclose}><X size={16} /></button>
    </header>

    <div class="body">
      <div class="warning" id="remove-vpn-description">
        <strong>This cannot be undone.</strong>
        <p>The container, local profile, credential-vault item and every owned route will be removed. Unlock the vault first if the operating system requires it.</p>
      </div>
      <label>
        Type <code>{vpn.name}</code> to confirm removal
        <input bind:value={confirmation} autocomplete="off" spellcheck="false" placeholder={vpn.name} />
      </label>
    </div>

    <footer>
      <button class="button secondary" disabled={busy} onclick={onclose}>Cancel</button>
      <button
        class="button danger"
        disabled={busy || confirmation !== vpn.name}
        onclick={() => onconfirm(vpn, confirmation)}
      >
        {busy ? 'Removing…' : 'Remove VPN and local files'}
      </button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 25; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.86); backdrop-filter: blur(9px); }
  .dialog { width: min(34rem, 100%); border: 1px solid rgba(255, 111, 114, 0.5); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .body { display: grid; gap: 1rem; padding: 1.3rem; }
  .warning { padding: 0.9rem; border: 1px solid rgba(255, 111, 114, 0.3); background: rgba(255, 111, 114, 0.06); }
  .warning strong { color: var(--coral); }
  .warning p { margin: 0.4rem 0 0; color: var(--muted); font-size: 0.8rem; line-height: 1.5; }
  label { display: grid; gap: 0.5rem; color: var(--muted); font-size: 0.75rem; font-weight: 700; }
  label code { color: var(--text); }
</style>

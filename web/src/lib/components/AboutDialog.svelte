<script lang="ts">
  import { X } from '@lucide/svelte';

  let {
    applicationVersion,
    apiVersion,
    onclose
  }: {
    applicationVersion: string;
    apiVersion: string;
    onclose: () => void;
  } = $props();
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="about-title">
    <header>
      <div>
        <p class="eyebrow">Application information</p>
        <h2 id="about-title">About TunnelBoard</h2>
      </div>
      <button class="icon-button" aria-label="Close About TunnelBoard" onclick={onclose}><X size={16} /></button>
    </header>
    <div class="body">
      <p>Manage isolated VPN connections and route selected destinations from one desktop workspace.</p>
      <dl>
        <div><dt>Application version</dt><dd>{applicationVersion}</dd></div>
        <div><dt>API contract</dt><dd>{apiVersion}</dd></div>
      </dl>
    </div>
    <footer><button class="button" onclick={onclose}>Close</button></footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); backdrop-filter: blur(9px); }
  .dialog { width: min(34rem, 100%); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .body { display: grid; gap: 1.2rem; padding: 1.3rem; }
  .body > p { margin: 0; color: var(--muted); font-size: 0.8rem; line-height: 1.6; }
  dl { display: grid; margin: 0; border: 1px solid var(--line); }
  dl div { display: flex; justify-content: space-between; gap: 1rem; padding: 0.8rem; border-bottom: 1px solid var(--line); }
  dl div:last-child { border-bottom: 0; }
  dt { color: var(--muted); font-size: 0.72rem; }
  dd { margin: 0; font: 0.72rem ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
</style>

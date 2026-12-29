<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import { onMount } from 'svelte';
  import type { TunnelBoardClient } from '#lib/api/client.ts';
  import type { UpdateCheck } from '#lib/api/types.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';
  import { formatDate, t } from '#lib/i18n.ts';
  import { userFacingError } from '#lib/userError.ts';

  let { client, onclose }: { client: TunnelBoardClient; onclose: () => void } = $props();

  let result = $state<UpdateCheck | null>(null);
  let failure = $state('');
  let checking = $state(false);

  async function check() {
    if (checking) return;
    checking = true;
    failure = '';
    result = null;
    try {
      result = await client.checkForUpdates();
    } catch (reason) {
      failure = userFacingError(reason, t('error_update_check_failed'));
    } finally {
      checking = false;
    }
  }

  onMount(() => void check());
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => onclose())} aria-modal="true" aria-labelledby="updates-title">
    <header>
      <div>
        <p class="eyebrow">{t('updates_eyebrow')}</p>
        <h2 id="updates-title">{t('updates_title')}</h2>
      </div>
      <button class="icon-button" aria-label={t('updates_close')} onclick={onclose}><X size={16} /></button>
    </header>
    <div class="body" aria-busy={checking}>
      <div role="status">
        {#if checking}
          <p>{t('updates_checking')}</p>
        {:else if result?.status === 'available'}
          <p class="headline">{t('updates_available', { version: result.latest_version })}</p>
          <p>{t('updates_available_help')}</p>
        {:else if result}
          <p class="headline">{t(result.status === 'current' ? 'updates_current' : 'updates_development')}</p>
        {/if}
      </div>
      {#if failure}<p role="alert">{failure}</p>{/if}
      {#if result}
        <dl>
          <div><dt>{t('updates_installed_version')}</dt><dd>{result.current_version}</dd></div>
          <div><dt>{t('updates_latest_version')}</dt><dd>{result.latest_version ?? '—'}</dd></div>
          {#if result.published_at}<div><dt>{t('updates_published')}</dt><dd>{formatDate(result.published_at)}</dd></div>{/if}
        </dl>
      {/if}
    </div>
    <footer>
      {#if result?.status === 'available'}
        <!-- Links to a new tab open outside the desktop window; see openDesktopLink. -->
        {#if result.download_url}
          <a class="button secondary" href={result.release_url} target="_blank" rel="noopener noreferrer">{t('updates_release_notes')}</a>
          <a class="button" href={result.download_url} target="_blank" rel="noopener noreferrer">{t('updates_download')}</a>
        {:else}
          <a class="button" href={result.release_url} target="_blank" rel="noopener noreferrer">{t('updates_download')}</a>
        {/if}
      {:else}
        <button class="button secondary" disabled={checking} onclick={() => void check()}>{t(failure ? 'common_retry' : 'updates_check_again')}</button>
        <button class="button" onclick={onclose}>{t('common_close')}</button>
      {/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; }
  .dialog { width: min(34rem, 100%); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { flex-wrap: wrap; justify-content: flex-end; }
  footer a { text-decoration: none; }
  .body { display: grid; gap: 1rem; }
  .body p { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.55; }
  .body .headline { color: var(--ink); font-size: 0.95rem; }
  dl { display: grid; margin: 0; border-radius: 10px; background: var(--sunk); }
  dl div { display: flex; justify-content: space-between; gap: 1rem; padding: 0.8rem; border-bottom: 1px solid var(--line); }
  dl div:last-child { border-bottom: 0; }
  dt { color: var(--ink3); font-size: 0.78rem; }
  dd { margin: 0; color: var(--ink); overflow-wrap: anywhere; text-align: right; font-size: 0.78rem; }
</style>

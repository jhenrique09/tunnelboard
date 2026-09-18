<script lang="ts">
  import { Star, X } from '@lucide/svelte';
  import { t } from '$lib/i18n';
  import type { VpnSummary } from '$lib/api/types';

  let { vpn, groups, busy = false, onclose, onsave }: {
    vpn: VpnSummary;
    groups: string[];
    busy?: boolean;
    onclose: () => void;
    onsave: (favorite: boolean, group: string | null) => void;
  } = $props();
  let favorite = $state(false);
  let group = $state('');
  $effect(() => {
    favorite = vpn.favorite;
    group = vpn.group ?? '';
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsave(favorite, group.trim() || null);
  }
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && !busy && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="organization-title" tabindex="-1">
    <header>
      <div>
        <h2 id="organization-title">{t('organization_edit')}</h2>
        <p>{t('organization_dialog_description', { name: vpn.name })}</p>
      </div>
      <button class="icon-button" type="button" aria-label={t('common_close')} disabled={busy} onclick={onclose}><X size={16} /></button>
    </header>
    <form onsubmit={submit}>
      <div class="body">
        <label class="favorite-choice">
          <input type="checkbox" bind:checked={favorite} disabled={busy} />
          <span class="favorite-icon" aria-hidden="true"><Star size={16} strokeWidth={1.8} /></span>
          <span class="choice-copy"><strong>{t('organization_favorite')}</strong><small>{t('organization_favorite_help')}</small></span>
        </label>
        <label class="field" for="connection-group">
          <span>{t('organization_group')}</span>
          <input id="connection-group" list="connection-groups" maxlength="64" bind:value={group} disabled={busy} />
          <small>{t('organization_group_help')}</small>
        </label>
        <datalist id="connection-groups">{#each groups as item}<option value={item}></option>{/each}</datalist>
      </div>
      <footer>
        <button class="button secondary" type="button" disabled={busy} onclick={onclose}>{t('common_cancel')}</button>
        <button class="button" type="submit" disabled={busy}>{t('organization_save')}</button>
      </footer>
    </form>
  </div>
</div>

<style>
  .scrim { position: fixed; z-index: 100; inset: 0; display: grid; place-items: center; }
  .dialog { width: min(32rem, 100%); }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; }
  header p { margin: .35rem 0 0; color: var(--ink2); font-size: .82rem; line-height: 1.45; }
  .body { display: grid; gap: 1.2rem; }
  .favorite-choice { display: grid; grid-template-columns: auto auto minmax(0, 1fr); align-items: center; gap: .75rem; padding: .85rem; border: 1px solid var(--line); border-radius: 10px; background: var(--sunk); cursor: pointer; }
  .favorite-choice input { width: 1rem; height: 1rem; min-height: 0; margin: 0; padding: 0; accent-color: var(--acc); }
  .favorite-icon { display: grid; width: 2rem; height: 2rem; place-items: center; border-radius: 50%; color: var(--acc); background: var(--acc-soft); }
  .choice-copy { display: grid; gap: .2rem; }
  .choice-copy strong { color: var(--ink); font-size: .84rem; font-weight: 500; }
  .choice-copy small { line-height: 1.4; }
  .field { display: grid; gap: .45rem; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: .6rem; }
</style>

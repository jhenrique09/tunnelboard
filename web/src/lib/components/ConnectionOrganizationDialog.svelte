<script lang="ts">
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
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="backdrop" role="presentation" onclick={(event) => event.target === event.currentTarget && onclose()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="organization-title" tabindex="-1">
    <p>{t('organization_eyebrow')}</p>
    <h2 id="organization-title">{vpn.name}</h2>
    <label class="favorite"><input type="checkbox" bind:checked={favorite} disabled={busy} /> {t('organization_favorite')}</label>
    <label for="connection-group">{t('organization_group')}</label>
    <input id="connection-group" list="connection-groups" maxlength="64" bind:value={group} disabled={busy} />
    <datalist id="connection-groups">{#each groups as item}<option value={item}></option>{/each}</datalist>
    <small>{t('organization_group_help')}</small>
    <footer>
      <button disabled={busy} onclick={onclose}>{t('common_cancel')}</button>
      <button class="primary" disabled={busy} onclick={() => onsave(favorite, group.trim() || null)}>{t('common_save_settings')}</button>
    </footer>
  </div>
</div>

<style>
  .backdrop { position: fixed; z-index: 100; inset: 0; display: grid; place-items: center; padding: 1rem; background: rgba(0,0,0,.48); }
  .dialog { width: min(28rem, 100%); padding: 1.5rem; border: 1px solid var(--line); border-radius: 14px; background: var(--card); box-shadow: 0 24px 70px rgba(0,0,0,.28); }
  p { margin: 0; color: var(--ink3); font-size: .76rem; text-transform: uppercase; }
  h2 { margin: .25rem 0 1.25rem; font-size: 1.25rem; }
  label:not(.favorite) { display: block; margin: 1.1rem 0 .4rem; color: var(--ink2); font-size: .82rem; }
  .favorite { display: flex; gap: .55rem; align-items: center; }
  input[list] { width: 100%; padding: .65rem .7rem; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink); background: var(--sunk); }
  small { display: block; margin-top: .45rem; color: var(--ink3); }
  footer { display: flex; justify-content: flex-end; gap: .65rem; margin-top: 1.5rem; }
  button { padding: .55rem .85rem; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink); background: var(--card); }
  button.primary { color: white; border-color: var(--acc); background: var(--acc); }
</style>

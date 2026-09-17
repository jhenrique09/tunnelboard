<script lang="ts">
  import { X } from '@lucide/svelte';
  import { t } from '$lib/i18n';
  import type { ConnectionGroup } from '$lib/api/types';

  let { groups, busy = false, onclose, onrename, onremove, onaction }: {
    groups: ConnectionGroup[];
    busy?: boolean;
    onclose: () => void;
    onrename: (group: string, replacement: string) => void;
    onremove: (group: string) => void;
    onaction: (group: string, action: 'start' | 'stop' | 'restart') => void;
  } = $props();
  let editing = $state('');
  let replacement = $state('');
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="backdrop" role="presentation" onclick={(event) => event.target === event.currentTarget && onclose()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="group-manager-title" tabindex="-1">
    <header><div><p>{t('organization_eyebrow')}</p><h2 id="group-manager-title">{t('organization_manage_groups')}</h2></div><button aria-label={t('common_close')} onclick={onclose}><X size={16} /></button></header>
    {#if groups.length}
      <ul>
        {#each groups as group (group.name)}
          <li>
            {#if editing === group.name}
              <label for={`rename-${encodeURIComponent(group.name)}`}>{t('organization_rename_group')}</label>
              <div class="rename"><input id={`rename-${encodeURIComponent(group.name)}`} maxlength="64" bind:value={replacement} /><button disabled={busy || !replacement.trim()} onclick={() => onrename(group.name, replacement)}>{t('common_save_settings')}</button></div>
            {:else}
              <div><strong>{group.name}</strong><small>{t('organization_member_count', { count: group.count })}</small></div>
              <div class="actions">
                <button disabled={busy} onclick={() => onaction(group.name, 'start')}>{t('card_start')}</button>
                <button disabled={busy} onclick={() => onaction(group.name, 'stop')}>{t('card_stop')}</button>
                <button disabled={busy} onclick={() => onaction(group.name, 'restart')}>{t('card_restart')}</button>
                <button disabled={busy} onclick={() => { editing = group.name; replacement = group.name; }}>{t('common_edit')}</button>
                <button class="danger" disabled={busy} onclick={() => onremove(group.name)}>{t('organization_clear_group')}</button>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    {:else}<p class="empty">{t('organization_no_groups')}</p>{/if}
  </div>
</div>

<style>
  .backdrop { position: fixed; z-index: 100; inset: 0; display: grid; place-items: center; padding: 1rem; background: rgba(0,0,0,.48); }
  .dialog { width: min(46rem, 100%); max-height: min(80vh, 42rem); overflow: auto; padding: 1.5rem; border: 1px solid var(--line); border-radius: 14px; background: var(--card); }
  header, li, .actions, .rename { display: flex; align-items: center; gap: .55rem; }
  header { justify-content: space-between; }
  header p { margin: 0; color: var(--ink3); font-size: .74rem; text-transform: uppercase; }
  h2 { margin: .2rem 0 1rem; font-size: 1.25rem; }
  ul { display: grid; gap: .6rem; padding: 0; list-style: none; }
  li { justify-content: space-between; padding: .8rem; border: 1px solid var(--line); border-radius: 10px; }
  li > div:first-child { display: grid; gap: .2rem; }
  small, .empty, label { color: var(--ink3); font-size: .78rem; }
  button { padding: .4rem .6rem; border: 1px solid var(--line2); border-radius: 7px; color: var(--ink2); background: transparent; }
  button.danger { color: var(--danger); }
  input { min-width: 14rem; padding: .5rem; border: 1px solid var(--line2); border-radius: 7px; color: var(--ink); background: var(--sunk); }
  @media (max-width: 700px) { li { align-items: stretch; flex-direction: column; } .actions { flex-wrap: wrap; } }
</style>

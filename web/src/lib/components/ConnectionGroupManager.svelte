<script lang="ts">
  import { Pencil, Play, RotateCw, Square, Trash2, X } from '@lucide/svelte';
  import { t } from '$lib/i18n';
  import type { ConnectionGroup } from '$lib/api/types';
  import { duplicatesExistingGroup, groupNamesEqual, normalizeGroupName } from '$lib/connectionGroups';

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
  const renameDuplicate = $derived(duplicatesExistingGroup(
    replacement,
    groups.map((group) => group.name),
    editing
  ));
  const renameUnchanged = $derived(
    groupNamesEqual(replacement, editing)
  );
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="group-manager-title" tabindex="-1">
    <header><div><h2 id="group-manager-title">{t('organization_manage_groups')}</h2><p>{t('organization_manage_groups_help')}</p></div><button class="icon-button" aria-label={t('common_close')} disabled={busy} onclick={onclose}><X size={16} /></button></header>
    <div class="body">
      {#if groups.length}
        <ul>
          {#each groups as group (group.name)}
            <li class:editing={editing === group.name}>
              {#if editing === group.name}
                <div class="rename-copy"><strong>{group.name}</strong><small>{t('organization_member_count', { count: group.count })}</small></div>
                <label class="rename-field" for={`rename-${encodeURIComponent(group.name)}`}><span>{t('organization_rename_group')}</span><input id={`rename-${encodeURIComponent(group.name)}`} maxlength="64" bind:value={replacement} onblur={() => (replacement = normalizeGroupName(replacement))} /></label>
                {#if renameDuplicate}<small class="rename-error">{t('organization_group_duplicate')}</small>{/if}
                <div class="rename-actions"><button class="button secondary compact" disabled={busy} onclick={() => { editing = ''; replacement = ''; }}>{t('common_cancel')}</button><button class="button compact" disabled={busy || !normalizeGroupName(replacement) || renameDuplicate || renameUnchanged} onclick={() => onrename(group.name, normalizeGroupName(replacement))}>{t('organization_save')}</button></div>
              {:else}
                <div class="group-copy"><strong>{group.name}</strong><small>{t('organization_member_count', { count: group.count })}</small></div>
                <div class="actions">
                  <button class="compact-action" disabled={busy} onclick={() => onaction(group.name, 'start')}><Play size={13} /> {t('card_start')}</button>
                  <button class="compact-action" disabled={busy} onclick={() => onaction(group.name, 'stop')}><Square size={12} /> {t('card_stop')}</button>
                  <button class="compact-action" disabled={busy} onclick={() => onaction(group.name, 'restart')}><RotateCw size={13} /> {t('card_restart')}</button>
                  <button class="icon-action" aria-label={t('organization_rename_group')} title={t('organization_rename_group')} disabled={busy} onclick={() => { editing = group.name; replacement = group.name; }}><Pencil size={14} /></button>
                  <button class="icon-action danger" aria-label={t('organization_clear_group')} title={t('organization_clear_group')} disabled={busy} onclick={() => onremove(group.name)}><Trash2 size={14} /></button>
                </div>
              {/if}
            </li>
          {/each}
        </ul>
      {:else}<div class="empty"><p>{t('organization_no_groups')}</p><small>{t('organization_no_groups_help')}</small></div>{/if}
    </div>
    <footer><button class="button secondary" disabled={busy} onclick={onclose}>{t('common_close')}</button></footer>
  </div>
</div>

<style>
  .scrim { position: fixed; z-index: 100; inset: 0; display: grid; place-items: center; }
  .dialog { width: min(38rem, 100%); max-height: min(82vh, 42rem); overflow: hidden; }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; }
  header p { margin: .35rem 0 0; color: var(--ink2); font-size: .82rem; line-height: 1.45; }
  .body { max-height: 29rem; overflow-y: auto; }
  ul { display: grid; gap: .6rem; margin: 0; padding: 0; list-style: none; }
  li { display: grid; grid-template-columns: minmax(8rem, 1fr) auto; align-items: center; gap: .8rem; padding: .8rem; border: 1px solid var(--line); border-radius: 10px; }
  li.editing { grid-template-columns: minmax(7rem, .65fr) minmax(12rem, 1fr) auto; }
  .group-copy, .rename-copy { display: grid; min-width: 0; gap: .2rem; }
  .group-copy strong, .rename-copy strong { overflow: hidden; color: var(--ink); font-size: .84rem; font-weight: 500; text-overflow: ellipsis; white-space: nowrap; }
  small { color: var(--ink3); font-size: .75rem; line-height: 1.4; }
  .actions, .rename-actions { display: flex; align-items: center; justify-content: flex-end; gap: .3rem; }
  .compact-action, .icon-action { display: inline-flex; min-height: 1.9rem; align-items: center; justify-content: center; gap: .35rem; padding: 0 .55rem; border: 1px solid var(--line); border-radius: 8px; color: var(--ink2); background: transparent; font-size: .75rem; }
  .icon-action { width: 1.9rem; padding: 0; }
  .compact-action:hover:not(:disabled), .icon-action:hover:not(:disabled) { color: var(--ink); border-color: var(--ink3); }
  .icon-action.danger { color: var(--danger); }
  .rename-field { display: grid; gap: .35rem; }
  .rename-field span { color: var(--ink2); font-size: .78rem; }
  .rename-error { grid-column: 2 / -1; color: var(--danger); }
  .compact { min-height: 2rem; padding: .4rem .7rem; font-size: .78rem; }
  .empty { display: grid; min-height: 7rem; place-items: center; align-content: center; gap: .35rem; text-align: center; }
  .empty p { margin: 0; color: var(--ink2); font-size: .86rem; }
  footer { display: flex; justify-content: flex-end; }
  @media (max-width: 700px) { li, li.editing { grid-template-columns: 1fr; } .rename-error { grid-column: 1; } .actions, .rename-actions { justify-content: flex-start; flex-wrap: wrap; } }
</style>

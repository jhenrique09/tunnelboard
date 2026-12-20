<script lang="ts">
  import { ChevronDown, ChevronRight, Pencil, Trash, X } from '@lucide/svelte';
  import { t } from '#lib/i18n.ts';
  import type { ConnectionGroup, VpnSummary } from '#lib/api/types.ts';
  import { duplicatesExistingGroup, groupNamesEqual, normalizeGroupName } from '#lib/connectionGroups.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let { groups, connections, busy = false, onclose, onrename, onremove, onmembership }: {
    groups: ConnectionGroup[];
    connections: VpnSummary[];
    busy?: boolean;
    onclose: () => void;
    onrename: (group: string, replacement: string) => void;
    onremove: (group: string) => void;
    onmembership: (connection: string, group: string | null) => void;
  } = $props();

  // The box shows the saved membership, not the click: put it back at once and let
  // the refreshed connection list check it, so a failed update leaves no drift.
  function requestMembership(box: HTMLInputElement, selected: boolean, connection: string, group: string) {
    const wanted = box.checked;
    box.checked = selected;
    onmembership(connection, wanted ? group : null);
  }
  let editing = $state('');
  let replacement = $state('');
  let expanded = $state('');
  const sortedConnections = $derived(
    [...connections].sort((left, right) => left.name.localeCompare(
      right.name,
      undefined,
      { sensitivity: 'base' }
    ))
  );
  const renameDuplicate = $derived(duplicatesExistingGroup(
    replacement,
    groups.map((group) => group.name),
    editing
  ));
  const renameUnchanged = $derived(
    groupNamesEqual(replacement, editing)
  );
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && onclose())} aria-modal="true" aria-labelledby="group-manager-title" tabindex="-1">
    <header><div><h2 id="group-manager-title">{t('organization_manage_groups')}</h2><p>{t('organization_manage_groups_help')}</p></div><button class="icon-button" aria-label={t('common_close')} disabled={busy} onclick={onclose}><X size={16} /></button></header>
    <div class="body">
      {#if groups.length}
        <ul>
          {#each groups as group (group.name)}
            <li class:editing={editing === group.name}>
              {#if editing === group.name}
                <div class="rename-copy"><strong>{group.name}</strong><small>{t('organization_member_count', { count: group.count })}</small></div>
                <div class="rename-field"><input aria-label={t('organization_rename_group')} id={`rename-${encodeURIComponent(group.name)}`} maxlength="64" bind:value={replacement} onblur={() => (replacement = normalizeGroupName(replacement))} /></div>
                {#if renameDuplicate}<small class="rename-error">{t('organization_group_duplicate')}</small>{/if}
                <div class="rename-actions"><button class="button secondary compact" disabled={busy} onclick={() => { editing = ''; replacement = ''; }}>{t('common_cancel')}</button><button class="button compact" disabled={busy || !normalizeGroupName(replacement) || renameDuplicate || renameUnchanged} onclick={() => onrename(group.name, normalizeGroupName(replacement))}>{t('organization_save')}</button></div>
              {:else}
                <div class="group-copy"><strong>{group.name}</strong><small>{t('organization_member_count', { count: group.count })}</small></div>
                <div class="actions">
                  <button class="compact-action" aria-expanded={expanded === group.name} aria-controls={`members-${encodeURIComponent(group.name)}`} disabled={busy} onclick={() => (expanded = expanded === group.name ? '' : group.name)}>{#if expanded === group.name}<ChevronDown size={13} />{:else}<ChevronRight size={13} />{/if} {t('organization_select_members')}</button>
                  <button class="icon-action" aria-label={t('organization_rename_group')} title={t('organization_rename_group')} disabled={busy} onclick={() => { expanded = ''; editing = group.name; replacement = group.name; }}><Pencil size={14} /></button>
                  <button class="icon-action danger" aria-label={t('organization_clear_group')} title={t('organization_clear_group')} disabled={busy} onclick={() => onremove(group.name)}><Trash size={14} /></button>
                </div>
                {#if expanded === group.name}
                  <section class="member-picker" id={`members-${encodeURIComponent(group.name)}`} aria-labelledby={`members-title-${encodeURIComponent(group.name)}`}>
                    <div class="member-heading">
                      <strong id={`members-title-${encodeURIComponent(group.name)}`}>{t('organization_group_members', { group: group.name })}</strong>
                      <p>{t('organization_group_members_help')}</p>
                    </div>
                    <div class="member-options">
                      {#each sortedConnections as connection (connection.id)}
                        {@const selected = groupNamesEqual(connection.group ?? '', group.name)}
                        <label class:checked={selected}>
                          <input type="checkbox" checked={selected} disabled={busy} onchange={(event) => requestMembership(event.currentTarget, selected, connection.id, group.name)} />
                          <span><strong>{connection.name}</strong>{#if connection.group && !selected}<small>{t('organization_current_group', { group: connection.group })}</small>{/if}</span>
                        </label>
                      {/each}
                    </div>
                  </section>
                {/if}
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
  .member-picker { display: grid; grid-column: 1 / -1; gap: .6rem; margin: 0; padding: .7rem; border: 1px solid var(--line); border-radius: 9px; background: var(--sunk); }
  .member-heading { display: grid; gap: .25rem; }
  .member-heading strong { color: var(--ink2); font-size: .78rem; font-weight: 500; }
  .member-heading p { margin: 0; color: var(--ink3); font-size: .73rem; line-height: 1.4; }
  .member-options { display: grid; max-height: min(14rem, 38vh); gap: .25rem; padding-bottom: .15rem; overflow-y: auto; }
  .member-options label { display: flex; min-height: 2.35rem; align-items: center; gap: .65rem; padding: .4rem .55rem; border-radius: 7px; color: var(--ink2); cursor: pointer; }
  .member-options label:hover, .member-options label.checked { color: var(--ink); background: var(--card); }
  .member-options input { width: 1rem; height: 1rem; min-height: 0; margin: 0; padding: 0; accent-color: var(--acc); }
  .member-options span { display: grid; min-width: 0; gap: .1rem; }
  .member-options strong { overflow: hidden; font-size: .78rem; font-weight: 500; text-overflow: ellipsis; white-space: nowrap; }
  .member-options small { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .rename-field { display: grid; }
  .rename-error { grid-column: 2 / -1; color: var(--danger); }
  .compact { min-height: 2rem; padding: .4rem .7rem; font-size: .78rem; }
  .empty { display: grid; min-height: 7rem; place-items: center; align-content: center; gap: .35rem; text-align: center; }
  .empty p { margin: 0; color: var(--ink2); font-size: .86rem; }
  footer { display: flex; justify-content: flex-end; }
  @media (max-width: 700px) { li, li.editing { grid-template-columns: 1fr; } .rename-error { grid-column: 1; } .actions, .rename-actions { justify-content: flex-start; flex-wrap: wrap; } }
</style>

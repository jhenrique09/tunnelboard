<script lang="ts">
  import { Star, X } from '@lucide/svelte';
  import { t } from '#lib/i18n.ts';
  import type { VpnSummary } from '#lib/api/types.ts';
  import { canonicalGroupName, normalizeGroupName } from '#lib/connectionGroups.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';

  let { vpn, groups, busy = false, onclose, onsave }: {
    vpn: VpnSummary;
    groups: string[];
    busy?: boolean;
    onclose: () => void;
    onsave: (favorite: boolean, group: string | null) => void;
  } = $props();
  let favorite = $state(false);
  let group = $state('');
  let newGroup = $state('');
  const selectedSavedGroup = $derived(
    groups.find((item) => canonicalGroupName(group, groups) === item) ?? ''
  );
  $effect(() => {
    favorite = vpn.favorite;
    group = vpn.group ?? '';
    newGroup = '';
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsave(favorite, canonicalGroupName(group, groups) || null);
  }

  function selectGroup(name: string) {
    group = name;
    newGroup = '';
  }

  function updateNewGroup(value: string) {
    newGroup = value;
    group = value;
  }

  function finishNewGroup() {
    const canonical = canonicalGroupName(newGroup, groups);
    group = canonical;
    newGroup = groups.includes(canonical) ? '' : canonical;
  }
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && !busy && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="organization-title" tabindex="-1">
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
        <fieldset class="group-picker">
          <legend>{t('organization_group')}</legend>
          <p>{t('organization_group_help')}</p>
          <div class="saved-groups">
            <label class:checked={!normalizeGroupName(group)}>
              <input type="radio" name="connection-group-choice" value="" checked={!normalizeGroupName(group)} disabled={busy} onchange={() => selectGroup('')} />
              <span>{t('organization_ungrouped')}</span>
            </label>
            {#each groups as item (item)}
              <label class:checked={selectedSavedGroup === item}>
                <input type="radio" name="connection-group-choice" value={item} checked={selectedSavedGroup === item} disabled={busy} onchange={() => selectGroup(item)} />
                <span>{item}</span>
              </label>
            {/each}
          </div>
          <label class="new-group" for="connection-group">
            <span>{t('organization_new_group')}</span>
            <input id="connection-group" maxlength="64" value={newGroup} disabled={busy} placeholder={t('organization_new_group_placeholder')} oninput={(event) => updateNewGroup(event.currentTarget.value)} onblur={finishNewGroup} />
          </label>
          {#if normalizeGroupName(newGroup) && selectedSavedGroup}
            <small class="canonical-note">{t('organization_existing_group_reused', { group: selectedSavedGroup })}</small>
          {/if}
        </fieldset>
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
  .group-picker { display: grid; gap: .75rem; margin: 0; padding: 0; border: 0; }
  .group-picker legend { margin-bottom: .5rem; color: var(--ink2); font-size: .81rem; }
  .group-picker > p { margin: 0; color: var(--ink3); font-size: .75rem; line-height: 1.45; }
  .saved-groups { display: grid; max-height: 10.5rem; gap: .35rem; padding: .45rem; overflow-y: auto; border: 1px solid var(--line); border-radius: 10px; background: var(--sunk); }
  .saved-groups label { display: flex; min-height: 2.25rem; align-items: center; gap: .65rem; padding: .45rem .6rem; border-radius: 8px; color: var(--ink2); cursor: pointer; }
  .saved-groups label:hover, .saved-groups label.checked { color: var(--ink); background: var(--card); }
  .saved-groups label.checked { box-shadow: 0 0 0 1px var(--line); }
  .saved-groups input { width: 1rem; height: 1rem; min-height: 0; margin: 0; padding: 0; accent-color: var(--acc); }
  .saved-groups span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .new-group { display: grid; gap: .4rem; }
  .canonical-note { color: var(--acc) !important; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: .6rem; }
</style>

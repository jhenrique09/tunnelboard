<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // The command palette (owner decision I2). Its entries come from
  // lib/commandPalette.ts; this component only shows them and runs the chosen one.
  import { tick } from 'svelte';
  import { Search } from '@lucide/svelte';
  import type { VpnSummary } from '#lib/api/types.ts';
  import type { ConnectionActions } from '#lib/connectionActions.ts';
  import type { DashboardState } from '#lib/dashboard/dashboardState.svelte.ts';
  import type { DialogState } from '#lib/dashboard/dialogState.svelte.ts';
  import { isPaletteShortcut, paletteSections, paletteStep, type PaletteEntry } from '#lib/commandPalette.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';
  import { t } from '#lib/i18n.ts';
  import { isApplePlatform } from '#lib/searchShortcut.ts';

  let { dashboard, dialogs, actions }: { dashboard: DashboardState; dialogs: DialogState; actions: ConnectionActions } = $props();

  const id = $props.id();
  const apple = typeof navigator !== 'undefined' && isApplePlatform(navigator.platform || navigator.userAgent);
  let open = $state(false);
  let query = $state('');
  let active = $state(0);

  const sections = $derived(
    open
      ? paletteSections({
          query,
          vpns: dashboard.vpns,
          navigation: [
            { id: 'nav:connections', label: t('page_connections'), run: () => (dashboard.activeTab = 'connections') },
            { id: 'nav:troubleshooting', label: t('page_troubleshooting'), run: () => (dashboard.activeTab = 'troubleshooting') },
            {
              id: 'nav:search',
              label: t('organization_search'),
              shortcut: ['/', apple ? '⌘F' : 'Ctrl+F'],
              run: () => {
                dashboard.activeTab = 'connections';
                dashboard.searchFocusRequested = true;
              }
            },
            ...(dashboard.vpns.length
              ? [{ id: 'nav:name-lookup', label: t('name_lookup_title'), run: () => (dialogs.nameLookupOpen = true) }]
              : [])
          ],
          navigationLabel: t('palette_navigation'),
          detailsLabel: t('palette_show_details'),
          availability: (vpn: VpnSummary) => ({
            runtimeAvailable: dashboard.containerRuntimeReady,
            routingAvailable: !dashboard.routingBlocksStart,
            busy: dashboard.vpnActionBusy(vpn.id) || dashboard.organizationBusy,
            cancelling: Boolean(dashboard.cancellingVpns[vpn.id])
          }),
          actions,
          showDetails: (vpn: VpnSummary) => {
            dashboard.activeTab = 'connections';
            actions.select(vpn);
          },
          routeUpdates: {
            label: (vpn: VpnSummary) => t('palette_update_vpn_networks', { name: vpn.name }),
            run: (vpn: VpnSummary) => actions.reviewRouteUpdates(vpn)
          }
        })
      : []
  );
  const entries = $derived(sections.flatMap((section) => section.entries));
  const activeEntry = $derived(entries[Math.min(active, entries.length - 1)]);

  function optionId(entry: PaletteEntry): string {
    return `${id}-${entry.id}`;
  }

  function show() {
    query = '';
    active = 0;
    open = true;
  }

  // Close first, so the palette hands focus back before the entry runs: a
  // dialog the entry opens then returns focus to the same control.
  async function choose(entry: PaletteEntry | undefined) {
    if (!entry) return;
    open = false;
    await tick();
    entry.run();
  }

  function windowKeydown(event: KeyboardEvent) {
    if (!isPaletteShortcut(event, apple)) return;
    if (!open && document.querySelector('[aria-modal="true"]')) return;
    event.preventDefault();
    if (open) open = false;
    else show();
  }

  async function inputKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      open = false;
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      void choose(activeEntry);
      return;
    }
    const next = paletteStep(Math.min(active, entries.length - 1), entries.length, event.key);
    if (next === null) return;
    event.preventDefault();
    active = next;
    await tick();
    if (activeEntry) document.getElementById(optionId(activeEntry))?.scrollIntoView({ block: 'nearest' });
  }
</script>

<svelte:window onkeydown={windowKeydown} />

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="scrim" onclick={(event) => event.target === event.currentTarget && (open = false)}>
    <div class="dialog palette" role="dialog" {@attach dialogFocus} aria-modal="true" aria-label={t('palette_title')}>
      <label class="query">
        <Search size={16} />
        <span class="sr-only">{t('palette_title')}</span>
        <input
          data-autofocus
          bind:value={query}
          oninput={() => (active = 0)}
          onkeydown={inputKeydown}
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls={`${id}-list`}
          aria-autocomplete="list"
          aria-activedescendant={activeEntry ? optionId(activeEntry) : undefined}
          placeholder={t('organization_search_placeholder')}
          autocomplete="off"
          spellcheck="false"
        />
        <kbd>Esc</kbd>
      </label>
      <div class="list" id={`${id}-list`} role="listbox" aria-label={t('palette_title')}>
        {#each sections as section (section.key)}
          <div role="group" aria-labelledby={`${id}-${section.key}`}>
            <div class="section-label" id={`${id}-${section.key}`}>{section.label}</div>
            {#each section.entries as entry (entry.id)}
              <!-- svelte-ignore a11y_click_events_have_key_events -->
              <div
                id={optionId(entry)}
                class={['option', { active: entry === activeEntry, danger: entry.danger }]}
                role="option"
                tabindex="-1"
                aria-selected={entry === activeEntry}
                onclick={() => void choose(entry)}
                onpointermove={() => (active = entries.indexOf(entry))}
              >
                <span class="text">{entry.label}{#if entry.hint}<small>{entry.hint}</small>{/if}</span>
                {#if entry.shortcut}<span class="keys">{#each entry.shortcut as keys (keys)}<kbd>{keys}</kbd>{/each}</span>{/if}
              </div>
            {/each}
          </div>
        {:else}
          <p class="empty">{t('palette_no_results')}</p>
        {/each}
      </div>
    </div>
  </div>
{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 70; display: grid; align-items: start; justify-items: center; padding-top: 12vh; background: color-mix(in srgb, var(--ink) 18%, transparent); }
  .palette { display: grid; width: min(38rem, calc(100vw - 2rem)); max-height: 70vh; grid-template-rows: auto minmax(0, 1fr); overflow: hidden; padding: 0; }
  .query { display: flex; align-items: center; gap: 0.6rem; padding: 0.75rem 1rem; border-bottom: 1px solid var(--line); color: var(--ink3); }
  .query input { min-height: 2rem; flex: 1; padding: 0; border: 0; outline: 0; color: var(--ink); background: transparent; box-shadow: none; font-size: 0.95rem; }
  .list { overflow-y: auto; padding: 0.375rem; }
  .section-label { padding: 0.55rem 0.7rem 0.25rem; color: var(--ink3); font-size: 0.72rem; font-weight: 600; }
  .option { display: flex; min-height: 2rem; align-items: center; justify-content: space-between; gap: 1rem; padding: 0.4rem 0.7rem; border-radius: 8px; color: var(--ink); font-size: 0.84rem; cursor: pointer; }
  .option.active { background: var(--acc-soft); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--acc) 40%, transparent); }
  .option.danger { color: var(--danger); }
  .text { display: grid; min-width: 0; }
  .text small { color: var(--ink3); font-size: 0.72rem; }
  .keys { display: inline-flex; flex: 0 0 auto; gap: 0.3rem; }
  kbd { padding: 0.05rem 0.4rem; border: 1px solid var(--line2); border-radius: 5px; color: var(--ink2); background: var(--sunk); font: 0.72rem ui-monospace, SFMono-Regular, Menlo, monospace; }
  .empty { margin: 0; padding: 1rem; color: var(--ink3); font-size: 0.84rem; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>

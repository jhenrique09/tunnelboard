<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { ChevronDown, ChevronRight, Folder, FolderCog, Inbox, Play, RotateCw, Search, Square, Star, X } from '@lucide/svelte';
  import type { ConnectionActions } from '#lib/connectionActions.ts';
  import { organizedConnections, searchConnections, type StatusFilter } from '#lib/connectionSearch.ts';
  import type { DashboardState } from '#lib/dashboard/dashboardState.svelte.ts';
  import { formatTime, t, type MessageId } from '#lib/i18n.ts';
  import { groupActionCounts, type GroupActionCounts } from '#lib/vpnTypes.ts';
  import { listKeyTarget } from '#lib/listNavigation.ts';
  import { isApplePlatform, isSearchShortcut } from '#lib/searchShortcut.ts';
  import VpnCard from './VpnCard.svelte';
  import VpnDetailsPanel from './VpnDetailsPanel.svelte';

  let {
    dashboard,
    actions,
    ongroupaction,
    onmanagegroups
  }: {
    dashboard: DashboardState;
    actions: ConnectionActions;
    ongroupaction: (group: string, action: 'start' | 'stop' | 'restart') => void;
    onmanagegroups: () => void;
  } = $props();

  const statusFilters: Array<{ key: StatusFilter; label: MessageId }> = [
    { key: 'all', label: 'organization_filter_all' },
    { key: 'attention', label: 'organization_filter_attention' },
    { key: 'active', label: 'organization_filter_active' },
    { key: 'idle', label: 'organization_filter_idle' },
    { key: 'route_review', label: 'organization_filter_route_review' }
  ];
  const organizedVpnGroups = $derived(
    organizedConnections(dashboard.vpns, dashboard.statusFilter, dashboard.attentionIds, dashboard.runningIds, dashboard.routeReviewIds)
  );
  // Counted from each group's full membership, which is what a group action acts on.
  const groupCounts = $derived(
    new Map(organizedVpnGroups.map((group) => [group.key, groupActionCounts(group.members)]))
  );
  const noGroupActions: GroupActionCounts = { start: 0, stop: 0, restart: 0 };
  function countsFor(key: string): GroupActionCounts {
    return groupCounts.get(key) ?? noGroupActions;
  }
  const searchMatches = $derived(searchConnections(
    organizedVpnGroups.flatMap((group) => group.items).filter(
      (vpn, index, items) => items.findIndex((candidate) => candidate.id === vpn.id) === index
    ),
    dashboard.searchQuery
  ));

  // Up and Down (and Home and End) move between the rows' selection buttons in
  // the order they are shown; Enter on one opens its details panel.
  function rowKeydown(event: KeyboardEvent) {
    const current = event.target as HTMLElement;
    if (!current.matches('[data-connection-row]')) return;
    const rows = [...(event.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('[data-connection-row]')];
    const target = listKeyTarget(event.key, rows.indexOf(current), rows.length, { orientation: 'vertical', wrap: false });
    if (target === null) return;
    event.preventDefault();
    rows[target].focus();
  }

  let searchInput = $state<HTMLInputElement>();
  const applePlatform = typeof navigator !== 'undefined' && isApplePlatform(navigator.platform || navigator.userAgent);

  // The command palette asks for the search through the dashboard state, since
  // this workspace may not be shown yet when it does.
  $effect(() => {
    if (!dashboard.searchFocusRequested || !searchInput) return;
    dashboard.searchFocusRequested = false;
    searchInput.focus();
    searchInput.select();
  });

  // `/` or the platform find shortcut focuses the search, unless a dialog is open.
  function searchShortcut(event: KeyboardEvent) {
    if (!searchInput || document.querySelector('[aria-modal="true"]')) return;
    if (!isSearchShortcut(event, document.activeElement as HTMLElement | null, applePlatform)) return;
    event.preventDefault();
    searchInput.focus();
    searchInput.select();
  }
</script>

<svelte:window onkeydown={searchShortcut} />

<div class="connections-workspace">
  <section class="connection-list" aria-label={t('page_connection_summary')}>
    <div class="overview">
      <p>
        <span class={{ warning: dashboard.attentionVpns.length > 0 }}>
          {dashboard.attentionVpns.length === 0
            ? t(dashboard.runningVpns.length === 0 ? 'page_no_active_connections' : 'page_no_attention')
            : t(dashboard.attentionVpns.length === 1 ? 'page_attention_one' : 'page_attention_other', { count: dashboard.attentionVpns.length })}
        </span>
        {#if dashboard.hasPendingRoutes}
          {t('page_pending_routes')}
        {/if}
      </p>
      {#if dashboard.latestVpnUpdate}<small>{t('page_updated_at', { time: formatTime(dashboard.latestVpnUpdate) })}</small>{/if}
      {#if dashboard.hasPendingRoutes && !dashboard.singBoxServiceReady}
        <div class="route-guidance">
          {dashboard.pendingRouteGuidance.message}
          <button onclick={() => (dashboard.activeTab = 'troubleshooting')}>{dashboard.pendingRouteGuidance.action}</button>
        </div>
      {/if}
    </div>

    <div class="organization-toolbar">
      <label class="search-field">
        <Search size={15} />
        <span class="sr-only">{t('organization_search')}</span>
        <input bind:this={searchInput} bind:value={dashboard.searchQuery} type="search" placeholder={t('organization_search_placeholder')} aria-keyshortcuts={applePlatform ? '/ Meta+F' : '/ Control+F'} />
        {#if dashboard.searchQuery}<button aria-label={t('organization_clear_search')} onclick={() => (dashboard.searchQuery = '')}><X size={14} /></button>{/if}
      </label>
      <div class="organization-toolbar-actions">
        <div class="status-filters" role="group" aria-label={t('organization_status_filter')}>
          {#each statusFilters as filter}
            <button class={{ active: dashboard.statusFilter === filter.key }} aria-pressed={dashboard.statusFilter === filter.key} onclick={() => (dashboard.statusFilter = filter.key)}>{t(filter.label)}</button>
          {/each}
        </div>
        <button class="manage-groups" aria-haspopup="dialog" onclick={onmanagegroups}><FolderCog size={14} /> <span>{t('organization_manage_groups')}</span></button>
      </div>
    </div>

    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <div class="groups" onkeydown={rowKeydown}>
      {#if dashboard.searchQuery.trim()}
        <p class="result-count" aria-live="polite">{t('organization_result_count', { count: searchMatches.length })}</p>
        {#if searchMatches.length}
          <section class="connection-group search-results" aria-labelledby="search-results-heading">
            <h2 id="search-results-heading">{t('organization_search_results')}</h2>
            <div class="rows">
              {#each searchMatches as match (match.vpn.id)}
                <div class="search-result">
                  {#if match.matchedBy}<small>{t('organization_matched_by', { value: match.matchedBy })}</small>{/if}
                  <VpnCard
                    vpn={match.vpn}
                    now={dashboard.uptimeNow}
                    selected={dashboard.focusedVpn?.id === match.vpn.id}
                    runtimeAvailable={dashboard.containerRuntimeReady}
                    routingAvailable={!dashboard.routingBlocksStart}
                    busy={dashboard.vpnActionBusy(match.vpn.id) || dashboard.organizationBusy}
                    cancelling={Boolean(dashboard.cancellingVpns[match.vpn.id])}
                    {actions}
                  />
                </div>
              {/each}
            </div>
          </section>
        {:else}<p class="empty-search">{t('organization_no_results')}</p>{/if}
      {:else}
      {#each organizedVpnGroups as group (group.key)}
        {#if group.items.length || group.key.startsWith('group:')}
          <section
            class={['connection-group card-group', { 'favorite-group': group.key === 'favorites', ungrouped: group.key === 'ungrouped' }]}
            aria-labelledby={`group-${group.key}`}
          >
            <h2 class={{ open: !dashboard.collapsedOrganizationGroups[group.key] }}>
              <button
                class="group-toggle"
                aria-expanded={!dashboard.collapsedOrganizationGroups[group.key]}
                aria-controls={group.items.length ? `rows-${group.key}` : undefined}
                onclick={() => dashboard.toggleOrganizationGroup(group.key)}
              >
                <span class="group-chevron" aria-hidden="true">
                  {#if !dashboard.collapsedOrganizationGroups[group.key]}<ChevronDown size={15} />{:else}<ChevronRight size={15} />{/if}
                </span>
                <span class="group-icon" aria-hidden="true">
                  {#if group.key === 'favorites'}
                    <Star size={14} fill="currentColor" />
                  {:else if group.key === 'ungrouped'}
                    <Inbox size={14} />
                  {:else}
                    <Folder size={14} fill="currentColor" />
                  {/if}
                </span>
                <span class="group-name" id={`group-${group.key}`}>{group.key === 'favorites' ? t('organization_favorites') : group.key === 'ungrouped' ? t('organization_ungrouped') : group.label}</span>
                <span class="group-count">{group.items.length === group.members.length ? group.items.length : t('organization_group_count_filtered', { visible: group.items.length, total: group.members.length })}</span>
              </button>
              {#if group.key.startsWith('group:') && (countsFor(group.key).start || countsFor(group.key).stop || countsFor(group.key).restart)}
                <span class="group-actions" role="group" aria-label={t('organization_group_actions', { group: group.label })}>
                  {#if countsFor(group.key).start}
                    <button class="start" aria-label={t('organization_group_start_available', { group: group.label, count: countsFor(group.key).start })} title={dashboard.routingBlocksStart ? t('error_host_routing_inactive') : t('organization_group_start_available', { group: group.label, count: countsFor(group.key).start })} disabled={!dashboard.containerRuntimeReady || dashboard.routingBlocksStart || dashboard.connectionActionsBusy} onclick={() => ongroupaction(group.label, 'start')}><Play size={13} /><span>{t('card_start')}</span><small>{countsFor(group.key).start}</small></button>
                  {/if}
                  {#if countsFor(group.key).stop}
                    <button aria-label={t('organization_group_stop_available', { group: group.label, count: countsFor(group.key).stop })} title={t('organization_group_stop_available', { group: group.label, count: countsFor(group.key).stop })} disabled={!dashboard.containerRuntimeReady || dashboard.connectionActionsBusy} onclick={() => ongroupaction(group.label, 'stop')}><Square size={12} /><span>{t('card_stop')}</span><small>{countsFor(group.key).stop}</small></button>
                  {/if}
                  {#if countsFor(group.key).restart}
                    <button aria-label={t('organization_group_restart_available', { group: group.label, count: countsFor(group.key).restart })} title={dashboard.routingBlocksStart ? t('error_host_routing_inactive') : t('organization_group_restart_available', { group: group.label, count: countsFor(group.key).restart })} disabled={!dashboard.containerRuntimeReady || dashboard.routingBlocksStart || dashboard.connectionActionsBusy} onclick={() => ongroupaction(group.label, 'restart')}><RotateCw size={13} /><span>{t('card_restart')}</span><small>{countsFor(group.key).restart}</small></button>
                  {/if}
                </span>
              {/if}
            </h2>
            {#if !dashboard.collapsedOrganizationGroups[group.key] && group.items.length}
              <div class="rows" id={`rows-${group.key}`}>
                {#each group.items as vpn (vpn.id)}
                  <VpnCard
                    {vpn}
                    now={dashboard.uptimeNow}
                    selected={dashboard.focusedVpn?.id === vpn.id}
                    runtimeAvailable={dashboard.containerRuntimeReady}
                    routingAvailable={!dashboard.routingBlocksStart}
                    busy={dashboard.vpnActionBusy(vpn.id) || dashboard.organizationBusy}
                    cancelling={Boolean(dashboard.cancellingVpns[vpn.id])}
                    {actions}
                  />
                {/each}
              </div>
            {/if}
          </section>
        {/if}
      {/each}
      {/if}
    </div>
  </section>

  {#if dashboard.focusedVpn}
    <VpnDetailsPanel
      vpn={dashboard.focusedVpn}
      now={dashboard.uptimeNow}
      runtimeAvailable={dashboard.containerRuntimeReady}
      routingAvailable={!dashboard.routingBlocksStart}
      busy={dashboard.vpnActionBusy(dashboard.focusedVpn.id)}
      cancelling={Boolean(dashboard.cancellingVpns[dashboard.focusedVpn.id])}
      checking={Boolean(dashboard.routeSyncChecking[dashboard.focusedVpn.id])}
      {actions}
    />
  {/if}
</div>

<style>
  .connections-workspace { display: flex; min-height: calc(100vh - 3.75rem); align-items: stretch; }
  .connection-list { min-width: 0; flex: 1; padding: 0.75rem 1.5rem 1.5rem; }
  /* Past this width a row's status and actions drift too far from its name. */
  .connection-list > * { max-width: 76rem; }
  .organization-toolbar { display: grid; grid-template-columns: minmax(16rem, 1fr) auto; align-items: stretch; gap: .5rem; margin: .625rem 0 .75rem; }
  .search-field { display: flex; width: 100%; min-width: 0; min-height: 2.125rem; align-items: center; gap: .5rem; padding: 0 .25rem 0 .625rem; border: 1px solid var(--line); border-radius: 8px; color: var(--ink3); background: var(--card); transition: border-color .15s ease, box-shadow .15s ease, color .15s ease; }
  .search-field:focus-within { border-color: color-mix(in srgb, var(--acc) 58%, var(--line)); color: var(--acc); box-shadow: 0 0 0 3px var(--acc-soft); }
  .search-field input { min-width: 0; min-height: 2rem; flex: 1; padding: 0; border: 0; outline: 0; color: var(--ink); background: transparent; box-shadow: none; }
  .search-field input::-webkit-search-cancel-button { display: none; }
  .search-field input::placeholder { color: var(--ink3); opacity: .9; }
  .search-field button { display: grid; width: 1.75rem; height: 1.75rem; flex: 0 0 auto; padding: 0; border: 0; border-radius: 6px; place-items: center; color: var(--ink3); background: transparent; transition: color .15s ease, background .15s ease; }
  .search-field button:hover { color: var(--ink); background: var(--sunk); }
  .search-field button:focus-visible { outline: 2px solid var(--acc); outline-offset: 1px; }
  .organization-toolbar-actions { display: flex; min-width: 0; align-items: stretch; justify-content: flex-end; gap: .5rem; }
  .status-filters { display: flex; flex: 0 0 auto; align-items: stretch; gap: 0; padding: 0; overflow: hidden; border: 1px solid var(--line); border-radius: 8px; background: var(--card); }
  .status-filters button { min-width: 3.55rem; min-height: 2rem; padding: 0 .75rem; border: 0; border-radius: 0; color: var(--ink2); background: transparent; font-size: .76rem; font-weight: 500; transition: color .15s ease, background .15s ease, box-shadow .15s ease; }
  .status-filters button:hover:not(.active) { color: var(--ink); background: var(--sunk); }
  .status-filters button.active { color: var(--acc); background: var(--acc-soft); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--acc) 18%, transparent); }
  .status-filters button:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
  .manage-groups { display: inline-flex; min-height: 2.125rem; flex: 0 0 auto; align-items: center; justify-content: center; gap: .45rem; padding: 0 .75rem; border: 1px solid var(--line); border-radius: 8px; color: var(--ink2); background: var(--card); font-size: .76rem; font-weight: 500; white-space: nowrap; transition: border-color .15s ease, color .15s ease, background .15s ease, box-shadow .15s ease; }
  .manage-groups:hover { border-color: color-mix(in srgb, var(--acc) 38%, var(--line)); color: var(--acc); background: var(--acc-soft); }
  .manage-groups:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .connection-group h2 { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: .75rem; }
  .connection-group.card-group { overflow: hidden; border: 1px solid var(--line); border-radius: 10px; background: color-mix(in srgb, var(--card) 78%, transparent); box-shadow: 0 1px 2px color-mix(in srgb, var(--ink) 5%, transparent); }
  .connection-group.card-group:has(:global(.settings-menu.open)) { position: relative; z-index: 10; overflow: visible; }
  .connection-group.card-group > h2 { margin: 0; padding: .0625rem .375rem; background: color-mix(in srgb, var(--sunk) 72%, transparent); }
  .connection-group.card-group > h2.open { border-bottom: 1px solid var(--line); }
  .connection-group.card-group > .rows { padding: .25rem .375rem .375rem; }
  .group-actions { display: inline-flex; flex: 0 0 auto; align-items: center; gap: .25rem; padding-left: .375rem; border-left: 1px solid var(--line); }
  .connection-group > h2 .group-actions button { display: inline-flex; min-width: 2rem; min-height: 2rem; align-items: center; justify-content: center; gap: .35rem; margin: 0; padding: 0 .55rem; border: 1px solid transparent; border-radius: 6px; color: var(--ink2); background: transparent; font-size: .72rem; font-weight: 500; white-space: nowrap; transition: border-color .15s ease, color .15s ease, background .15s ease; }
  .connection-group > h2 .group-actions button.start { color: var(--acc); background: var(--acc-soft); }
  .connection-group > h2 .group-actions button:hover:not(:disabled) { border-color: var(--line2); color: var(--ink); background: var(--card); }
  .connection-group > h2 .group-actions button:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .connection-group > h2 .group-actions button:disabled { opacity: .45; }
  .connection-group > h2 .group-actions small { display: inline-grid; min-width: 1rem; height: 1rem; padding: 0 .2rem; place-items: center; border-radius: 999px; color: var(--ink3); background: color-mix(in srgb, var(--ink) 8%, transparent); font-size: .62rem; line-height: 1; }
  .result-count, .empty-search { color: var(--ink3); font-size: .8rem; }
  .search-result > small { display: block; margin: .15rem .85rem 0; color: var(--acc); font-size: .72rem; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  .overview { display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem .75rem; }
  .overview > p { margin: 0; color: var(--ink); font-size: 1rem; line-height: 1.5rem; letter-spacing: -0.005em; text-wrap: pretty; }
  .overview > p span.warning { color: var(--warn); }
  .overview > small { color: var(--ink3); font-size: 0.76rem; }
  .route-guidance button { padding: 0; border: 0; color: var(--ink2); background: transparent; font-size: 0.8rem; }
  .route-guidance button:hover { color: var(--ink); }
  .route-guidance { display: flex; flex-basis: 100%; align-items: center; gap: 0.5rem; color: var(--warn); font-size: 0.76rem; }
  .route-guidance button { color: var(--acc); }
  .groups { margin-top: 0; }
  .connection-group + .connection-group { margin-top: .75rem; }
  .connection-group > h2 { margin: 0 0 0.5rem; color: var(--ink3); font-size: 0.78rem; font-weight: 500; letter-spacing: 0; }
  .connection-group > h2 > .group-toggle { display: flex; width: 100%; min-width: 0; min-height: 2rem; align-items: center; gap: .5rem; margin: 0; padding: 0 .375rem; overflow: hidden; border: 0; border-radius: 6px; color: var(--ink); background: transparent; font: inherit; text-align: left; white-space: nowrap; cursor: pointer; }
  .connection-group > h2 > .group-toggle:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .group-chevron { display: grid; flex: 0 0 auto; place-items: center; color: var(--ink3); }
  .group-icon { display: grid; width: 1.5rem; height: 1.5rem; flex: 0 0 auto; place-items: center; border-radius: 6px; color: var(--acc); background: var(--acc-soft); }
  .group-icon :global(svg) { fill-opacity: .16; }
  .favorite-group .group-icon { color: var(--warn); background: color-mix(in srgb, var(--warn) 11%, transparent); }
  .ungrouped .group-icon { color: var(--ink3); background: color-mix(in srgb, var(--ink) 7%, transparent); }
  .group-name { min-width: 0; overflow: hidden; font-size: .84rem; font-weight: 600; letter-spacing: -.005em; text-overflow: ellipsis; }
  .group-count { display: inline-grid; min-width: 1.45rem; height: 1.35rem; padding: 0 .38rem; place-items: center; border: 1px solid var(--line); border-radius: 999px; color: var(--ink2); background: var(--card); font-size: .68rem; font-weight: 600; }
  /* Columns of every row in every group: status indicator, name with the free
     space, status up to 16rem, route state up to 14rem, and one for each of the
     lifecycle, routes, and menu actions. A long status is cut with an ellipsis and
     read in full from its tooltip or the details panel; it never takes the name's
     space.
     Groups, their rows, and each VpnCard are subgrids, so the columns line up
     across the whole list. */
  .groups { display: grid; grid-template-columns: auto minmax(0, 1fr) fit-content(16rem) fit-content(14rem) auto auto auto; column-gap: .75rem; }
  .groups > *, .connection-group > h2, .search-result > small { grid-column: 1 / -1; }
  .connection-group, .rows, .search-result { display: grid; grid-column: 1 / -1; grid-template-columns: subgrid; }
  .rows { row-gap: 2px; }
  @media (max-width: 980px) { .connections-workspace { flex-direction: column; } }
  /* Matches VpnCard, which hides the route state below this width. */
  @media (max-width: 760px) { .groups { grid-template-columns: auto minmax(0, 1fr) fit-content(12rem) auto auto auto; } }
  @media (max-width: 700px) { .connection-group > h2 { grid-template-columns: minmax(0, 1fr); gap: .25rem; } .group-actions { width: 100%; padding: .3rem .42rem 0; border-top: 1px solid var(--line); border-left: 0; } .connection-group > h2 .group-actions button { flex: 1; } }
  @media (max-width: 480px) { .connection-group > h2 .group-actions button > span { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; } }
  @media (max-width: 820px) { .organization-toolbar { grid-template-columns: minmax(0, 1fr); } .organization-toolbar-actions { width: 100%; justify-content: space-between; } .status-filters { flex: 1; } .status-filters button { min-width: 0; flex: 1; } }
  @media (max-width: 640px) { .connection-list { padding: 0.75rem 0.85rem; } .status-filters { max-width: 100%; overflow-x: auto; } }
  @media (max-width: 520px) { .organization-toolbar-actions { display: grid; grid-template-columns: minmax(0, 1fr); } .manage-groups { width: 100%; } }
</style>

<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { Download, Info, Plus, RefreshCw, Route as RouteIcon, Search, Settings, Upload, Wrench } from '@lucide/svelte';
  import type { DesktopWindowAction, DesktopWindowActionResult, SystemInfo } from '#lib/api/types.ts';
  import type { DashboardState } from '#lib/dashboard/dashboardState.svelte.ts';
  import type { DialogState } from '#lib/dashboard/dialogState.svelte.ts';
  import { t } from '#lib/i18n.ts';
  import { listKeyTarget } from '#lib/listNavigation.ts';
  import { routeReviewConnections, routeUpdateMark, routeUpdatesMenuText } from '#lib/routeSyncStatus.ts';
  import { windowDragRegion } from '#lib/windowDragRegion.ts';
  import WindowControls from './WindowControls.svelte';
  import Menu from './Menu.svelte';

  let {
    dashboard,
    dialogs,
    windowControls,
    loadingPreferences,
    onapplyroutes,
    onopensettings,
    onwindowaction
  }: {
    dashboard: DashboardState;
    dialogs: DialogState;
    windowControls: SystemInfo['window_controls'] | null;
    loadingPreferences: boolean;
    onapplyroutes: (force: boolean) => void;
    onopensettings: () => void;
    onwindowaction: (action: DesktopWindowAction) => Promise<DesktopWindowActionResult | null>;
  } = $props();

  const routeUpdates = $derived(routeReviewConnections(dashboard.vpns));
  const routeUpdatesMenu = $derived(routeUpdatesMenuText(routeUpdates.length));

  // On Linux the compositor owns window placement, so it has to perform the drag.
  const nativeDrag = {
    start: () => void onwindowaction('start_drag'),
    toggleMaximize: () => void onwindowaction('toggle_maximize')
  };

  // Arrow keys move between the tabs and select the one they reach; only the
  // selected tab is in the Tab order.
  function tabKeydown(event: KeyboardEvent) {
    const tabs = [...(event.currentTarget as HTMLElement).querySelectorAll<HTMLButtonElement>('[role="tab"]')];
    const target = listKeyTarget(event.key, tabs.indexOf(document.activeElement as HTMLButtonElement), tabs.length, { orientation: 'horizontal', wrap: true });
    if (target === null) return;
    event.preventDefault();
    tabs[target].focus();
    dashboard.activeTab = tabs[target].dataset.tab === 'troubleshooting' ? 'troubleshooting' : 'connections';
  }
</script>

<!-- class: directives, not a class expression: the drag-region action adds its own
     class to this element, and a changing class expression would overwrite it. -->
<div
  class="workspace-bar"
  use:windowDragRegion={{ enabled: Boolean(windowControls), native: windowControls?.platform === 'linux' ? nativeDrag : undefined }}
  class:desktop-window={Boolean(windowControls)}
  class:right-window-controls={Boolean(windowControls && windowControls.platform !== 'macos')}
>
  {#if windowControls?.platform === 'macos'}
    <WindowControls platform={windowControls.platform} onaction={onwindowaction} />
  {/if}
  <div class="brand"><img src="./favicon-32.png" alt="" /><span>{t('app_name')}</span></div>
  <div class="tabs" aria-label={t('page_workspace')} role="tablist" tabindex="-1" onkeydown={tabKeydown}>
    <button role="tab" aria-selected={dashboard.activeTab === 'connections'} tabindex={dashboard.activeTab === 'connections' ? 0 : -1} data-tab="connections" class={{ active: dashboard.activeTab === 'connections' }} onclick={() => (dashboard.activeTab = 'connections')}>{t('page_connections')}{#if dashboard.unavailableServiceCount > 0}<span class="attention" aria-label={t('services_unavailable_count', { count: dashboard.unavailableServiceCount })}>{dashboard.unavailableServiceCount}</span>{/if}</button>
    <button role="tab" aria-selected={dashboard.activeTab === 'troubleshooting'} tabindex={dashboard.activeTab === 'troubleshooting' ? 0 : -1} data-tab="troubleshooting" class={{ active: dashboard.activeTab === 'troubleshooting' }} onclick={() => (dashboard.activeTab = 'troubleshooting')}>
      {t('page_troubleshooting')}
      {#if dashboard.attentionCount > 0}<span class="attention" aria-label={t('page_attention_count', { count: dashboard.attentionCount })}>{dashboard.attentionCount}</span>{/if}
    </button>
  </div>
  <div class="window-drag-region" aria-hidden="true"></div>
  <div class="workspace-actions">
    {#if dashboard.activeTab === 'connections'}
      <!-- Neutral, unlike the green apply action: nothing is pending activation yet. -->
      {#if routeUpdates.length}
        <Menu class="route-updates-menu" variant="toolbar" label={routeUpdatesMenu.label} title={routeUpdatesMenu.text}>
          {#snippet trigger()}<RouteIcon size={15} /> <span>{routeUpdatesMenu.text}</span>{/snippet}
          {#each routeUpdates as vpn (vpn.id)}
            <button class="menu-item" role="menuitem" tabindex="-1" onclick={() => dialogs.requestRouteSyncReview(vpn.id)}>
              <span class="update-item"><strong>{vpn.name}</strong><small class={routeUpdateMark(vpn)?.tone}>{routeUpdateMark(vpn)?.label}</small></span>
            </button>
          {/each}
        </Menu>
      {/if}
      {#if dashboard.hasPendingRoutes}
        <button
          class="button top-route-action"
          disabled={dashboard.connectionActionsBusy || !dashboard.singBoxServiceReady}
          title={!dashboard.singBoxServiceReady ? t('routing_must_run_apply') : undefined}
          onclick={() => onapplyroutes(false)}
        ><RouteIcon size={15} /> <span>{t('page_apply_route_changes')}</span></button>
      {/if}
      <button
        class="button add-connection"
        disabled={!dashboard.containerRuntimeReady || dashboard.connectionActionsBusy}
        title={!dashboard.containerRuntimeReady ? t('error_runtime_unavailable') : undefined}
        onclick={() => (dialogs.showWizard = true)}
      ><Plus size={15} /> <span>{t('wizard_title')}</span></button>
    {/if}
    <Menu bind:open={dialogs.applicationMenuOpen} class="application-menu" variant="toolbar" label={t('page_menu_open')} title={t('page_menu_title')}>
      {#snippet trigger()}<Settings size={17} />{/snippet}
      <button
        class="menu-item"
        role="menuitem"
        tabindex="-1"
        disabled={dashboard.connectionActionsBusy || !dashboard.singBoxServiceReady}
        title={!dashboard.singBoxServiceReady ? t('page_routing_must_run_reapply') : undefined}
        onclick={() => onapplyroutes(true)}
      ><span class="menu-label"><RefreshCw size={15} /> {t('page_reapply_action')}</span></button>
      <button class="menu-item" role="menuitem" tabindex="-1" disabled={dashboard.vpns.length === 0} onclick={() => (dialogs.nameLookupOpen = true)}><span class="menu-label"><Search size={15} /> {t('name_lookup_title')}</span></button>
      <button class="menu-item" role="menuitem" tabindex="-1" onclick={() => (dialogs.routingHistoryOpen = true)}><span class="menu-label"><RouteIcon size={15} /> {t('route_history_title')}</span></button>
      <button class="menu-item" role="menuitem" tabindex="-1" onclick={() => (dashboard.activeTab = 'troubleshooting')}><span class="menu-label"><Wrench size={15} /> {t('page_routing_setup_action')}</span></button>
      <button class="menu-item" role="menuitem" tabindex="-1" aria-busy={loadingPreferences} onclick={onopensettings}><span class="menu-label"><Settings size={15} /> {t('settings_title')}</span></button>
      <div class="menu-separator" role="separator"></div>
      <button class="menu-item" role="menuitem" tabindex="-1" disabled={dashboard.vpns.length === 0 || dashboard.connectionActionsBusy} onclick={() => (dialogs.transferMode = 'export')}><span class="menu-label"><Download size={15} /> {t('transfer_export_title')}</span></button>
      <button class="menu-item" role="menuitem" tabindex="-1" disabled={dashboard.connectionActionsBusy} onclick={() => (dialogs.transferMode = 'import')}><span class="menu-label"><Upload size={15} /> {t('transfer_import_title')}</span></button>
      <div class="menu-separator" role="separator"></div>
      <button class="menu-item" role="menuitem" tabindex="-1" onclick={() => (dialogs.updatesOpen = true)}><span class="menu-label"><RefreshCw size={15} /> {t('page_check_updates')}</span></button>
      <button class="menu-item" role="menuitem" tabindex="-1" onclick={() => (dialogs.aboutOpen = true)}><span class="menu-label"><Info size={15} /> {t('about_title')}</span></button>
    </Menu>
  </div>
  {#if windowControls?.platform === 'windows' || windowControls?.platform === 'linux'}
    <WindowControls platform={windowControls.platform} onaction={onwindowaction} />
  {/if}
</div>

<style>
  .top-route-action { min-height: 2rem; padding: 0.4rem 0.95rem; color: var(--paper); background: var(--ok); font-size: 0.84rem; }
  .menu-item { display: flex; min-height: 2.2rem; align-items: center; justify-content: space-between; gap: 0.8rem; padding: 0.55rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .menu-item:not(:disabled):hover, .menu-item:focus-visible { background: var(--sunk); }
  .menu-item:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
  .menu-item:disabled { color: var(--ink3); opacity: 0.6; }
  .menu-label { display: inline-flex; align-items: center; gap: 0.55rem; }
  .menu-separator { height: 1px; margin: 0.3rem 0; background: var(--line); }
  :global(.route-updates-menu .menu-trigger) { display: inline-flex; width: auto; min-height: 2rem; align-items: center; gap: 0.4rem; padding: 0.4rem 0.85rem; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink); background: var(--card); font-size: 0.84rem; white-space: nowrap; }
  .update-item { display: grid; gap: 0.15rem; }
  .update-item strong { font-weight: 500; }
  .update-item small { color: var(--ink3); font-size: 0.72rem; }
  .update-item small.warning { color: var(--warn); }
</style>

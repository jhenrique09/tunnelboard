<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { Download, Info, Plus, RefreshCw, Route as RouteIcon, Settings, Upload, Wrench } from '@lucide/svelte';
  import type { DesktopWindowAction, DesktopWindowActionResult, SystemInfo } from '#lib/api/types.ts';
  import type { DashboardState } from '#lib/dashboard/dashboardState.svelte.ts';
  import type { DialogState } from '#lib/dashboard/dialogState.svelte.ts';
  import { t } from '#lib/i18n.ts';
  import { windowDragRegion } from '#lib/windowDragRegion.ts';
  import WindowControls from './WindowControls.svelte';

  let {
    dashboard,
    dialogs,
    windowControls,
    loadingPreferences,
    applicationMenuOpen = $bindable(),
    onapplyroutes,
    onopensettings,
    onwindowaction
  }: {
    dashboard: DashboardState;
    dialogs: DialogState;
    windowControls: SystemInfo['window_controls'] | null;
    loadingPreferences: boolean;
    applicationMenuOpen: boolean;
    onapplyroutes: (force: boolean) => void;
    onopensettings: () => void;
    onwindowaction: (action: DesktopWindowAction) => Promise<DesktopWindowActionResult | null>;
  } = $props();
</script>

<!-- class: directives, not a class expression: the drag-region action adds its own
     class to this element, and a changing class expression would overwrite it. -->
<div
  class="workspace-bar"
  use:windowDragRegion={Boolean(windowControls)}
  class:desktop-window={Boolean(windowControls)}
  class:right-window-controls={Boolean(windowControls && windowControls.platform !== 'macos')}
>
  {#if windowControls?.platform === 'macos'}
    <WindowControls platform={windowControls.platform} onaction={onwindowaction} />
  {/if}
  <div class="brand"><img src="./favicon-32.png" alt="" /><span>{t('app_name')}</span></div>
  <div class="tabs" aria-label={t('page_workspace')} role="tablist">
    <button role="tab" aria-selected={dashboard.activeTab === 'connections'} class={{ active: dashboard.activeTab === 'connections' }} onclick={() => (dashboard.activeTab = 'connections')}>{t('page_connections')}{#if dashboard.unavailableServiceCount > 0}<span class="attention" aria-label={t('services_unavailable_count', { count: dashboard.unavailableServiceCount })}>{dashboard.unavailableServiceCount}</span>{/if}</button>
    <button role="tab" aria-selected={dashboard.activeTab === 'troubleshooting'} class={{ active: dashboard.activeTab === 'troubleshooting' }} onclick={() => (dashboard.activeTab = 'troubleshooting')}>
      {t('page_troubleshooting')}
      {#if dashboard.attentionCount > 0}<span class="attention" aria-label={t('page_attention_count', { count: dashboard.attentionCount })}>{dashboard.attentionCount}</span>{/if}
    </button>
  </div>
  <div class="window-drag-region" aria-hidden="true"></div>
  <div class="workspace-actions">
    {#if dashboard.activeTab === 'connections'}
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
    <details
      class="application-menu"
      open={applicationMenuOpen}
      ontoggle={(event) => (applicationMenuOpen = event.currentTarget.open)}
    >
      <summary aria-label={t('page_menu_open')} title={t('page_menu_title')}>
        <Settings size={17} />
      </summary>
      <div class="application-menu-popover">
        <button
          disabled={dashboard.connectionActionsBusy || !dashboard.singBoxServiceReady}
          title={!dashboard.singBoxServiceReady ? t('page_routing_must_run_reapply') : undefined}
          onclick={() => { applicationMenuOpen = false; onapplyroutes(true); }}
        ><span class="menu-label"><RefreshCw size={15} /> {t('page_reapply_action')}</span></button>
        <button onclick={() => { applicationMenuOpen = false; dialogs.routingHistoryOpen = true; }}><span class="menu-label"><RouteIcon size={15} /> {t('route_history_title')}</span></button>
        <button
          onclick={() => { applicationMenuOpen = false; dashboard.activeTab = 'troubleshooting'; }}
        ><span class="menu-label"><Wrench size={15} /> {t('page_routing_setup_action')}</span></button>
        <button
          aria-busy={loadingPreferences}
          onclick={onopensettings}
        ><span class="menu-label"><Settings size={15} /> {t('settings_title')}</span></button>
        <div class="menu-separator"></div>
        <button disabled={dashboard.vpns.length === 0 || dashboard.connectionActionsBusy} onclick={() => { applicationMenuOpen = false; dialogs.transferMode = 'export'; }}><span class="menu-label"><Download size={15} /> {t('transfer_export_title')}</span></button>
        <button disabled={dashboard.connectionActionsBusy} onclick={() => { applicationMenuOpen = false; dialogs.transferMode = 'import'; }}><span class="menu-label"><Upload size={15} /> {t('transfer_import_title')}</span></button>
        <div class="menu-separator"></div>
        <button disabled title={t('page_updates_future')}><span class="menu-label"><RefreshCw size={15} /> {t('page_check_updates')}</span></button>
        <button onclick={() => { applicationMenuOpen = false; dialogs.aboutOpen = true; }}><span class="menu-label"><Info size={15} /> {t('about_title')}</span></button>
      </div>
    </details>
  </div>
  {#if windowControls?.platform === 'windows' || windowControls?.platform === 'linux'}
    <WindowControls platform={windowControls.platform} onaction={onwindowaction} />
  {/if}
</div>

<style>
  .top-route-action { min-height: 2rem; padding: 0.4rem 0.95rem; color: var(--paper); background: var(--ok); font-size: 0.84rem; }
  .application-menu { position: relative; }
  .application-menu summary { display: grid; width: 2rem; height: 2rem; place-items: center; border: 0; border-radius: 8px; color: var(--ink); background: transparent; cursor: pointer; list-style: none; }
  .application-menu summary::-webkit-details-marker { display: none; }
  .application-menu summary:hover, .application-menu[open] summary { color: var(--ink); background: var(--sunk); }
  .application-menu summary:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .application-menu-popover { position: absolute; top: calc(100% + 0.55rem); right: 0; z-index: 20; display: grid; width: 15.75rem; padding: 0.375rem; border-radius: 12px; background: var(--card); box-shadow: 0 0 0 1px var(--line), 0 16px 44px rgba(20, 22, 25, 0.2); }
  .application-menu-popover button { display: flex; min-height: 2.2rem; align-items: center; justify-content: space-between; gap: 0.8rem; padding: 0.55rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .application-menu-popover button:not(:disabled):hover { background: var(--sunk); }
  .application-menu-popover button:disabled { color: var(--ink3); opacity: 0.6; }
  .menu-label { display: inline-flex; align-items: center; gap: 0.55rem; }
  .menu-separator { height: 1px; margin: 0.3rem 0; background: var(--line); }
</style>

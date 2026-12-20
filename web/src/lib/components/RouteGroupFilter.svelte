<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // Shows one route group at a time: every route, those added by you, or those
  // from the VPN (lib/routeGroups.ts).
  import type { RouteValue } from '#lib/api/types.ts';
  import { groupRoutes, type RouteGroupFilter } from '#lib/routeGroups.ts';
  import { t, type MessageId } from '#lib/i18n.ts';

  let { routes, value = $bindable('all') }: { routes: RouteValue[]; value?: RouteGroupFilter } = $props();

  const groups = $derived(groupRoutes(routes));
  const options: Array<{ key: RouteGroupFilter; label: MessageId }> = [
    { key: 'all', label: 'route_group_filter_all' },
    { key: 'manual', label: 'route_group_manual' },
    { key: 'vpn', label: 'route_group_vpn' }
  ];

  function count(key: RouteGroupFilter): number {
    return key === 'all' ? routes.length : groups[key].length;
  }
</script>

<div class="route-filter" role="group" aria-label={t('route_group_filter')}>
  {#each options as option (option.key)}
    <button type="button" class={{ active: value === option.key }} aria-pressed={value === option.key} onclick={() => (value = option.key)}>
      {t(option.label)} <span>{count(option.key)}</span>
    </button>
  {/each}
</div>

<style>
  .route-filter { display: inline-flex; overflow: hidden; border: 1px solid var(--line); border-radius: 8px; background: var(--card); }
  button { display: inline-flex; min-height: 1.85rem; align-items: center; gap: 0.35rem; padding: 0 0.65rem; border: 0; color: var(--ink2); background: transparent; font-size: 0.74rem; font-weight: 500; }
  button span { color: var(--ink3); font-variant-numeric: tabular-nums; }
  button:hover:not(.active) { color: var(--ink); background: var(--sunk); }
  button.active { color: var(--acc); background: var(--acc-soft); }
  button.active span { color: inherit; }
  button:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
</style>

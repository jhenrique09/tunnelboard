<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount } from 'svelte';
  import { EllipsisVertical, Pencil, Pin, Plus, RefreshCw, Trash2 } from '@lucide/svelte';
  import Menu from './Menu.svelte';
  import { ApiError, TunnelBoardClient } from '#lib/api/client.ts';
  import type { RouteConflict, RouteKind, RouteOrigin, RouteSyncReview, RouteValue, VpnSummary } from '#lib/api/types.ts';
  import { validateRouteOwnership } from '#lib/routeValidation.ts';
  import { isVpnRoute, manageableNetworks, routeFilterAvailable, routesAreGrouped, visibleRouteGroups, type RouteGroupFilter as GroupFilter } from '#lib/routeGroups.ts';
  import RouteGroupFilter from './RouteGroupFilter.svelte';
  import { needsRouteReview } from '#lib/routeSyncStatus.ts';
  import { userFacingError } from '#lib/userError.ts';
  import ConfirmationDialog from './ConfirmationDialog.svelte';
  import { formatList, t } from '#lib/i18n.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let {
    vpn,
    vpns,
    localNetworks,
    client,
    onclose,
    onsaved,
    onreview,
    initialRoute = null
  }: {
    vpn: VpnSummary;
    vpns: VpnSummary[];
    localNetworks: string[];
    client: TunnelBoardClient;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
    /** Open "Update networks from VPN" for this connection. */
    onreview?: () => void;
    initialRoute?: { kind: RouteKind; value: string } | null;
  } = $props();

  let formVisible = $state(false);
  let original = $state<RouteValue | null>(null);
  let kind = $state<RouteKind>('domain');
  let domainMatch = $state<'exact' | 'wildcard'>('exact');
  let value = $state('');
  let end = $state('');
  let alias = $state('');
  let busy = $state(false);
  let error = $state('');
  let serverConflicts = $state<RouteConflict[]>([]);
  let routeToRemove = $state<RouteValue | null>(null);
  let groupFilter = $state<GroupFilter>('all');
  // The review knows the routing revision an origin change must name, and which
  // manual routes the VPN offers exactly; the route list alone cannot tell.
  let syncReview = $state<RouteSyncReview | null>(null);
  let removedVpnNetwork = $state<string | null>(null);
  let notice = $state('');
  const groups = $derived(visibleRouteGroups(vpn.routes, groupFilter));
  const grouped = $derived(routesAreGrouped(vpn.routes));
  const manageable = $derived(manageableNetworks(syncReview));

  async function loadSyncReview(): Promise<RouteSyncReview | null> {
    try {
      syncReview = await client.routeSyncReview(vpn.id);
    } catch {
      syncReview = null;
    }
    return syncReview;
  }

  function resetFeedback() {
    error = '';
    notice = '';
    removedVpnNetwork = null;
    serverConflicts = [];
  }

  function routeValueChanged() {
    if (kind === 'domain' && value.trim().startsWith('*.')) {
      domainMatch = 'wildcard';
      value = value.trim().slice(2);
    }
    resetFeedback();
  }

  function addRoute(seed: { kind: RouteKind; value: string } | null = null) {
    original = null;
    kind = seed?.kind ?? 'domain';
    domainMatch = 'exact';
    value = seed?.value ?? '';
    end = '';
    alias = '';
    resetFeedback();
    formVisible = true;
  }

  onMount(() => {
    if (initialRoute) addRoute(initialRoute);
    void loadSyncReview();
  });

  function editRoute(route: RouteValue) {
    original = route;
    kind = route.kind;
    domainMatch = route.kind === 'domain' && route.value.startsWith('*.') ? 'wildcard' : 'exact';
    value = route.kind === 'ip'
      ? route.value.replace(/\/(32|128)$/, '')
      : route.kind === 'domain'
        ? route.value.replace(/^\*\./, '')
        : route.value;
    end = '';
    alias = route.alias ?? '';
    resetFeedback();
    formVisible = true;
  }

  function backToRoutes() {
    formVisible = false;
    original = null;
    resetFeedback();
  }

  function input() {
    const domain = value.trim().replace(/^\*\./, '');
    const routeValue = kind === 'domain'
      ? domainMatch === 'wildcard' ? `*.${domain}` : domain
      : value;
    return {
      kind,
      value: routeValue,
      end: kind === 'network' && end ? end : undefined,
      alias: kind === 'ip' && alias.trim() ? alias.trim() : undefined
    };
  }

  const validation = $derived(
    validateRouteOwnership(vpn, vpns, input(), original ?? undefined, localNetworks)
  );
  const normalized = $derived(validation.routes);
  const conflicts = $derived([...validation.conflicts, ...serverConflicts]);

  async function save(transfer: boolean) {
    busy = true;
    error = '';
    try {
      const routeInput = { ...input(), transfer };
      if (original) {
        await client.updateRoute(vpn.id, original, routeInput);
      } else {
        await client.addRoute(vpn.id, routeInput);
      }
      await onsaved();
      backToRoutes();
      void loadSyncReview();
    } catch (reason) {
      if (reason instanceof ApiError && reason.body.code === 'error.route_conflict') {
        serverConflicts = [reason.body as RouteConflict];
      } else {
        error = userFacingError(reason, t('route_save_failed'));
      }
    } finally {
      busy = false;
    }
  }

  async function removeRoute(route: RouteValue) {
    routeToRemove = null;
    busy = true;
    error = '';
    notice = '';
    removedVpnNetwork = null;
    try {
      const removed = await client.removeRoute(vpn.id, route);
      await onsaved();
      if (removed.ignored) {
        removedVpnNetwork = route.value;
        notice = t('route_removed_vpn_notice', { route: route.value });
      }
      void loadSyncReview();
    } catch (reason) {
      error = userFacingError(reason, t('route_remove_failed'));
    } finally {
      busy = false;
    }
  }

  async function allowSuggestionAgain(network: string) {
    busy = true;
    error = '';
    try {
      syncReview = await client.routeSyncRestoreIgnored(vpn.id, [network]);
      removedVpnNetwork = null;
      notice = t('route_suggest_again_done', { route: network });
      await onsaved();
    } catch (reason) {
      error = userFacingError(reason, t('route_origin_failed'));
    } finally {
      busy = false;
    }
  }

  // "Keep this route" (manual) and "Let the VPN manage this route" (vpn) change who
  // keeps the route, nothing else, so they need no activation. The review is read
  // again first: any route edit moves the revision the change must name.
  async function changeOrigin(route: RouteValue, origin: RouteOrigin) {
    busy = true;
    error = '';
    notice = '';
    removedVpnNetwork = null;
    try {
      const current = await client.routeSyncReview(vpn.id);
      if (!current.expected_revision) throw new Error(t('route_origin_failed'));
      syncReview = await client.setRouteOrigin(vpn.id, route.value, origin, current.expected_revision);
      await onsaved();
    } catch (reason) {
      error = userFacingError(reason, t('route_origin_failed'));
      void loadSyncReview();
    } finally {
      busy = false;
    }
  }

  function confirmRouteRemoval() {
    const route = routeToRemove;
    if (route) void removeRoute(route);
  }

  function routeKindLabel(routeKind: RouteKind): string {
    return t(routeKind === 'domain' ? 'route_domain' : routeKind === 'ip' ? 'route_ip' : 'route_network');
  }
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => { if (busy) return; if (formVisible) backToRoutes(); else onclose(); })} aria-modal="true" aria-labelledby="route-title">
    <header>
      <div>
        <h2 id="route-title">
          {formVisible ? (original ? t('route_edit_title') : t('route_add_title')) : t('route_manage_title')}
        </h2>
        <p>{t(formVisible ? 'route_form_description' : 'route_manage_description')}</p>
      </div>
    </header>

    {#if formVisible}
      <div class="body">
        <label>
          {t('route_type')}
          <select bind:value={kind} onchange={resetFeedback}>
            <option value="domain">{t('route_domain')}</option>
            <option value="ip">{t('route_ip')}</option>
            <option value="network">{t('route_network')}</option>
          </select>
        </label>
        {#if kind === 'domain'}
          <label>
            {t('route_domain_match')}
            <select bind:value={domainMatch} onchange={resetFeedback}>
              <option value="exact">{t('route_exact_domain')}</option>
              <option value="wildcard">{t('route_wildcard_domain')}</option>
            </select>
            <small>{domainMatch === 'exact' ? t('route_exact_help') : t('route_wildcard_help')}</small>
          </label>
        {/if}
        <label>
          {kind === 'domain' ? t('route_domain') : kind === 'ip' ? t('route_ip') : t('route_cidr_or_first')}
          <input bind:value oninput={routeValueChanged} placeholder={kind === 'domain' ? 'corp.example' : kind === 'ip' ? '10.20.0.8' : '10.20.0.0/24'} />
        </label>
        {#if kind === 'network'}
          <label>
            {t('route_last_ip')} <span>{t('route_optional_cidr')}</span>
            <input bind:value={end} oninput={resetFeedback} placeholder="10.20.0.255" />
          </label>
        {/if}
        {#if kind === 'ip'}
          <label>
            {t('route_local_dns')} <span>({t('common_optional')})</span>
            <input bind:value={alias} oninput={resetFeedback} placeholder="servicename.internal" />
            <small>{t('route_local_dns_help')}</small>
          </label>
        {/if}

        {#if original && isVpnRoute(original)}
          <p class="vpn-note" role="note">{t('route_edit_vpn_note')}</p>
        {/if}
        {#if conflicts.length}
          <div class="conflict" role="alert">
            <strong>{t('route_already_owned')}</strong>
            {#each conflicts as conflict}
              <p>{t('route_owned_by', { route: conflict.existing, owner: conflict.owner })}</p>
            {/each}
            <p>{t('route_transfer_warning')}</p>
          </div>
        {/if}
        {#if validation.localOverlaps.length}
          <div class="local-overlap" role="alert">
            <strong>{t('route_local_overlap_title')}</strong>
            <p>
              {t('route_local_overlap_description', { networks: formatList(validation.localOverlaps) })}
            </p>
            {#if kind === 'ip'}
              <p>
                {alias.trim()
                  ? t('route_local_overlap_alias_ready')
                  : t('route_local_overlap_alias_needed')}
              </p>
            {:else}
              <p>{t('route_local_overlap_range')}</p>
            {/if}
          </div>
        {/if}
        {#if validation.error}<p class="error" role="alert">{validation.error}</p>{/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
      </div>

      <footer>
        <button class="button secondary" disabled={busy} onclick={backToRoutes}>{t('route_back')}</button>
        {#if conflicts.length}
          <button class="button danger" disabled={busy} aria-busy={busy} onclick={() => save(true)}>
            {#if busy}<span class="button-spinner" aria-hidden="true"></span>{/if}
            {original ? t('route_transfer_save') : t('route_transfer')}
          </button>
        {:else}
          <button class="button" disabled={busy || !normalized.length || Boolean(validation.error)} aria-busy={busy} onclick={() => save(false)}>
            {#if busy}<span class="button-spinner" aria-hidden="true"></span>{/if}
            {original ? t('route_save_changes') : t('route_add')}
          </button>
        {/if}
      </footer>
    {:else}
      <div class="route-list">
        {#if onreview && needsRouteReview(vpn)}
          <div class="notice" role="status">
            <p>{t('route_dialog_updates_available')}</p>
            <button class="button secondary" disabled={busy} onclick={onreview}>{t('route_sync_review_action')}</button>
          </div>
        {/if}
        {#if vpn.routes.length}
          {#if routeFilterAvailable(vpn.routes)}
            <div class="filter-bar"><RouteGroupFilter routes={vpn.routes} bind:value={groupFilter} /></div>
          {/if}
          {#each groups as group (group.key)}
            <section class="route-group" aria-label={grouped ? t(group.key === 'vpn' ? 'route_group_vpn' : 'route_group_manual') : undefined}>
              <!-- The filter already names a single group; repeating it as a heading is noise. -->
              {#if grouped && groupFilter === 'all'}
                <h3>{t(group.key === 'vpn' ? 'route_group_vpn' : 'route_group_manual')} <span>{group.routes.length}</span></h3>
              {/if}
              <div class="route-rows">
                {#each group.routes as route (`${route.kind}:${route.value}`)}
                  <div class="route-row">
                    <div class="route-main">
                      <div class="route-value">
                        <code title={route.value}>{route.value}</code>
                        {#if isVpnRoute(route)}<span class="vpn-badge" role="img" aria-label={t('route_vpn_badge_label')} title={t('route_vpn_badge_label')}>{t('route_vpn_badge')}</span>{/if}
                      </div>
                      <span class="route-kind">{route.alias ?? routeKindLabel(route.kind)}</span>
                    </div>
                    <div class="row-actions">
                      <button class="edit" disabled={busy} onclick={() => editRoute(route)}><Pencil size={13} /> <span>{t('common_edit')}</span></button>
                      <Menu label={t('route_row_actions', { route: route.value })} title={t('route_row_actions', { route: route.value })}>
                        {#snippet trigger()}<EllipsisVertical size={16} />{/snippet}
                        {#if isVpnRoute(route)}
                          <button class="menu-item" role="menuitem" tabindex="-1" disabled={busy} onclick={() => changeOrigin(route, 'manual')}>
                            <Pin size={15} /> <span class="item-text">{t('route_keep_action')}<small>{t('route_keep_help')}</small></span>
                          </button>
                        {:else if route.kind === 'network' && manageable.has(route.value)}
                          <button class="menu-item" role="menuitem" tabindex="-1" disabled={busy} onclick={() => changeOrigin(route, 'vpn')}>
                            <RefreshCw size={15} /> <span class="item-text">{t('route_manage_action')}<small>{t('route_manage_help')}</small></span>
                          </button>
                        {/if}
                        {#if isVpnRoute(route) || (route.kind === 'network' && manageable.has(route.value))}
                          <div class="menu-separator" role="separator"></div>
                        {/if}
                        <button class="menu-item danger-item" role="menuitem" tabindex="-1" disabled={busy} onclick={() => (routeToRemove = route)}>
                          <Trash2 size={15} /> <span class="item-text">{t('route_remove_action')}</span>
                        </button>
                      </Menu>
                    </div>
                  </div>
                {/each}
              </div>
            </section>
          {/each}
        {:else}
          <div class="empty-routes">
            <strong>{t('route_empty_title')}</strong>
            <p>{t('route_empty_description')}</p>
          </div>
        {/if}
        {#if notice}
          <div class="notice" role="status">
            <p>{notice}</p>
            {#if removedVpnNetwork}
              <button class="button secondary" disabled={busy} onclick={() => removedVpnNetwork && allowSuggestionAgain(removedVpnNetwork)}>{t('route_allow_suggest_again')}</button>
            {/if}
          </div>
        {/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
      </div>
      <footer class="list-footer">
        <button class="button secondary add-route" disabled={busy} onclick={() => addRoute()}><Plus size={15} /> {t('route_add')}</button>
        <span></span>
        <button class="button" onclick={onclose}>{t('common_close')}</button>
      </footer>
    {/if}
  </div>
</div>

{#if routeToRemove}
  <ConfirmationDialog
    eyebrow={t('route_eyebrow')}
    title={t('route_remove_title', { route: routeToRemove.value })}
    message={isVpnRoute(routeToRemove)
      ? t('route_remove_vpn_description', { name: vpn.name })
      : t('route_remove_description', { name: vpn.name })}
    confirmLabel={t('route_remove_action')}
    danger={true}
    onclose={() => (routeToRemove = null)}
    onconfirm={confirmRouteRemoval}
  />
{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 20; display: grid; place-items: center; padding: 1.75rem; background: rgba(24, 26, 29, 0.36); backdrop-filter: blur(4px); }
  .dialog { display: flex; width: min(41.25rem, 100%); max-height: calc(100vh - 3.5rem); flex-direction: column; overflow: hidden; border: 0; border-radius: 14px; background: var(--card); box-shadow: var(--dialog-shadow); }
  header { padding: 1.625rem 1.75rem 0; }
  header p { margin: 0.5rem 0 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; text-wrap: pretty; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: 0.625rem; padding: 1rem 1.75rem; border-top: 1px solid var(--line); }
  footer .button.secondary { border-color: transparent; background: transparent; }
  h2 { font-size: 1.5rem; line-height: 2rem; font-weight: 500; }
  .body { display: grid; gap: 1rem; padding: 1.25rem 1.75rem 1.5rem; overflow-y: auto; }
  label { display: grid; gap: 0.5rem; color: var(--ink2); font-size: 0.81rem; font-weight: 400; letter-spacing: 0; }
  label span { font-weight: 400; }
  label small { color: var(--ink3); font-size: 0.76rem; font-weight: 400; letter-spacing: 0; line-height: 1.4; }
  .conflict, .local-overlap { display: block; padding: 1rem; border: 0; border-radius: 10px; color: var(--ink2); background: var(--sunk); font-size: 0.78rem; }
  .conflict strong, .local-overlap strong { color: var(--warn); font-size: 0.86rem; font-weight: 500; }
  .conflict p { margin: 0.45rem 0 0; }
  .local-overlap p { margin: 0.45rem 0 0; line-height: 1.5; }
  .error { margin: 0; color: var(--danger); font-size: 0.8rem; }
  .route-list { display: grid; gap: 1rem; padding: 1.25rem 1.75rem 1.5rem; overflow-y: auto; }
  .route-rows { display: flex; flex-direction: column; gap: 2px; }
  .route-group { display: grid; gap: 0.35rem; }
  .route-group h3 { display: flex; align-items: baseline; gap: 0.45rem; margin: 0; padding: 0 0.75rem; color: var(--ink2); font-size: 0.8rem; font-weight: 500; }
  .route-group h3 span { color: var(--ink3); font-variant-numeric: tabular-nums; }
  .route-value { display: flex; min-width: 0; align-items: center; gap: 0.45rem; }
  .vpn-badge { flex: 0 0 auto; padding: 0.05rem 0.35rem; border: 1px solid color-mix(in srgb, var(--acc) 35%, var(--line)); border-radius: 5px; color: var(--acc); background: var(--acc-soft); font-size: 0.64rem; font-weight: 600; letter-spacing: 0.02em; }
  .vpn-note { margin: 0; padding: 0.75rem 1rem; border-radius: 10px; color: var(--ink2); background: var(--sunk); font-size: 0.78rem; line-height: 1.5; }
  .notice { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.75rem 1rem; border-radius: 10px; background: var(--sunk); }
  .notice p { margin: 0; color: var(--ink2); font-size: 0.8rem; }
  .filter-bar { display: flex; }
  .route-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 1rem; padding: 0.6rem 0.5rem 0.6rem 0.75rem; border-radius: 10px; }
  .route-row:hover, .route-row:focus-within { background: var(--sunk); }
  .route-main { display: grid; min-width: 0; gap: 0.2rem; }
  /* The full destination is the point of the row: wrap it, never truncate it. */
  .route-row code { min-width: 0; color: var(--ink); font-size: 0.86rem; line-height: 1.35; overflow-wrap: anywhere; }
  .route-kind { color: var(--ink3); font-size: 0.75rem; overflow-wrap: anywhere; }
  .row-actions { display: flex; align-items: center; gap: 0.25rem; }
  .row-actions .edit { display: inline-flex; min-height: 2rem; align-items: center; gap: 0.35rem; padding: 0 0.6rem; border: 0; border-radius: 8px; color: var(--ink2); background: transparent; font-size: 0.8rem; font-weight: 400; }
  .row-actions .edit:hover:not(:disabled) { color: var(--ink); background: var(--card); }
  .row-actions .edit:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .menu-item { display: flex; min-height: 2rem; align-items: center; gap: 0.7rem; padding: 0.45rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .menu-item:hover:not(:disabled), .menu-item:focus-visible { background: var(--sunk); }
  .menu-item:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
  .menu-item:disabled { color: var(--ink3); }
  .menu-item.danger-item { color: var(--danger); }
  .menu-item :global(svg) { flex: 0 0 auto; align-self: flex-start; margin-top: 0.1rem; }
  .item-text { display: grid; min-width: 0; gap: 0.15rem; }
  .item-text small { color: var(--ink3); font-size: 0.72rem; line-height: 1.35; white-space: normal; }
  .menu-separator { height: 1px; margin: 0.2rem 0.35rem; background: var(--line); }
  .empty-routes { padding: 2rem; border-radius: 10px; background: var(--sunk); text-align: center; }
  .empty-routes p { margin: 0.5rem 0 0; color: var(--ink2); font-size: 0.78rem; }
  .list-footer span { flex: 1; }
  .list-footer .button.add-route { display: inline-flex; align-items: center; gap: 0.4rem; border-color: var(--line2); color: var(--ink); }
  @media (max-width: 640px) { .scrim { padding: 0.75rem; } .dialog { max-height: calc(100vh - 1.5rem); } header, footer, .body, .route-list { padding-inline: 1.25rem; } }
</style>

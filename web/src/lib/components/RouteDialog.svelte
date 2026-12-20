<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount } from 'svelte';
  import { ApiError, TunnelBoardClient } from '#lib/api/client.ts';
  import type { RouteConflict, RouteKind, RouteValue, VpnSummary } from '#lib/api/types.ts';
  import { validateRouteOwnership } from '#lib/routeValidation.ts';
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
    initialRoute = null
  }: {
    vpn: VpnSummary;
    vpns: VpnSummary[];
    localNetworks: string[];
    client: TunnelBoardClient;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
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

  function resetFeedback() {
    error = '';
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
    try {
      await client.removeRoute(vpn.id, route);
      await onsaved();
    } catch (reason) {
      error = userFacingError(reason, t('route_remove_failed'));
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
          <button class="button danger" disabled={busy} onclick={() => save(true)}>
            {original ? t('route_transfer_save') : t('route_transfer')}
          </button>
        {:else}
          <button class="button" disabled={busy || !normalized.length || Boolean(validation.error)} onclick={() => save(false)}>
            {original ? t('route_save_changes') : t('route_add')}
          </button>
        {/if}
      </footer>
    {:else}
      <div class="route-list">
        {#if vpn.routes.length}
          <div class="route-rows">
            {#each vpn.routes as route}
              <div class="route-row">
                <code>{route.value}</code>
                <span>{route.alias ?? routeKindLabel(route.kind)}</span>
                <div class="row-actions">
                  <button disabled={busy} onclick={() => editRoute(route)}>{t('common_edit')}</button>
                  <button class="danger-text" disabled={busy} onclick={() => (routeToRemove = route)}>{t('common_remove')}</button>
                </div>
              </div>
            {/each}
          </div>
        {:else}
          <div class="empty-routes">
            <strong>{t('route_empty_title')}</strong>
            <p>{t('route_empty_description')}</p>
          </div>
        {/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
      </div>
      <footer class="list-footer">
        <button class="button secondary add-route" disabled={busy} onclick={() => addRoute()}>{t('route_add')}</button>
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
    message={t('route_remove_description', { name: vpn.name })}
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
  .route-row { display: grid; grid-template-columns: minmax(0, 1fr) 12rem auto; align-items: center; gap: 1rem; padding: 0.75rem; border-radius: 10px; }
  .route-row:hover { background: var(--sunk); }
  .route-row code { overflow: hidden; color: var(--ink); font-size: 0.86rem; text-overflow: ellipsis; white-space: nowrap; }
  .route-row > span { color: var(--ink3); font-size: 0.8rem; }
  .row-actions { display: flex; justify-content: flex-end; gap: 0.75rem; white-space: nowrap; }
  .row-actions button { padding: 0; border: 0; color: var(--acc); background: transparent; font-size: 0.8rem; font-weight: 400; }
  .row-actions button:hover:not(:disabled) { color: var(--ink); }
  .row-actions button.danger-text { color: var(--danger); }
  .empty-routes { padding: 2rem; border-radius: 10px; background: var(--sunk); text-align: center; }
  .empty-routes p { margin: 0.5rem 0 0; color: var(--ink2); font-size: 0.78rem; }
  .list-footer span { flex: 1; }
  .list-footer .add-route { border: 1px solid var(--line2); color: var(--ink); }
  @media (max-width: 640px) { .scrim { padding: 0.75rem; } .dialog { max-height: calc(100vh - 1.5rem); } header, footer, .body, .route-list { padding-inline: 1.25rem; } .route-row { grid-template-columns: 1fr auto; } .route-row > span { grid-column: 1; } .row-actions { grid-column: 2; grid-row: 1 / 3; flex-direction: column; } }
</style>

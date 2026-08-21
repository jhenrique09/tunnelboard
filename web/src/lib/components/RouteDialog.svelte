<script lang="ts">
  import { X } from '@lucide/svelte';
  import { ApiError, TunnelBoardClient } from '$lib/api/client';
  import type { RouteConflict, RouteKind, RouteValue, VpnSummary } from '$lib/api/types';
  import { validateRouteOwnership } from '$lib/routeValidation';
  import { userFacingError } from '$lib/userError';
  import ConfirmationDialog from './ConfirmationDialog.svelte';
  import { formatList, t } from '$lib/i18n';

  let {
    vpn,
    vpns,
    localNetworks,
    client,
    onclose,
    onsaved
  }: {
    vpn: VpnSummary;
    vpns: VpnSummary[];
    localNetworks: string[];
    client: TunnelBoardClient;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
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

  function addRoute() {
    original = null;
    kind = 'domain';
    domainMatch = 'exact';
    value = '';
    end = '';
    alias = '';
    resetFeedback();
    formVisible = true;
  }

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
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="route-title">
    <header>
      <div>
        <p class="eyebrow">{t('route_eyebrow')}</p>
        <h2 id="route-title">
          {formVisible ? (original ? t('route_edit_title') : t('route_add_title')) : t('route_manage_title', { name: vpn.name })}
        </h2>
      </div>
      <button class="icon-button" aria-label={t('route_close')} onclick={onclose}><X size={16} /></button>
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
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>{t('route_table_type')}</th><th>{t('route_table_destination')}</th><th>{t('route_local_dns')}</th><th><span class="sr-only">{t('route_table_actions')}</span></th></tr>
              </thead>
              <tbody>
                {#each vpn.routes as route}
                  <tr>
                    <td><span class="kind">{route.kind}</span></td>
                    <td><code>{route.value}</code></td>
                    <td>{route.alias ?? '—'}</td>
                    <td class="row-actions">
                      <button disabled={busy} onclick={() => editRoute(route)}>{t('common_edit')}</button>
                      <button class="danger-text" disabled={busy} onclick={() => (routeToRemove = route)}>{t('common_remove')}</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {:else}
          <div class="empty-routes">
            <strong>{t('route_empty_title')}</strong>
            <p>{t('route_empty_description')}</p>
          </div>
        {/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
      </div>
      <footer>
        <button class="button secondary" onclick={onclose}>{t('common_close')}</button>
        <button class="button" disabled={busy} onclick={addRoute}>{t('route_add')}</button>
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
  .scrim { position: fixed; inset: 0; z-index: 20; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.82); backdrop-filter: blur(9px); }
  .dialog { width: min(48rem, 100%); max-height: calc(100vh - 2rem); overflow: auto; border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.5); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .body { display: grid; gap: 1rem; padding: 1.3rem; }
  label { display: grid; gap: 0.45rem; color: var(--muted); font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em; }
  label span { font-weight: 400; }
  label small { color: var(--muted); font-size: 0.68rem; font-weight: 400; letter-spacing: 0; line-height: 1.4; }
  .conflict { padding: 0.8rem; border: 1px solid var(--line); color: var(--muted); font-size: 0.76rem; }
  .conflict { display: block; border-color: rgba(255, 183, 77, 0.35); background: rgba(255, 183, 77, 0.06); }
  .conflict strong { color: var(--amber); }
  .conflict p { margin: 0.45rem 0 0; }
  .local-overlap { padding: 0.8rem; border: 1px solid rgba(255, 183, 77, 0.35); background: rgba(255, 183, 77, 0.06); color: var(--muted); font-size: 0.76rem; }
  .local-overlap strong { color: var(--amber); }
  .local-overlap p { margin: 0.45rem 0 0; line-height: 1.5; }
  .error { margin: 0; color: var(--coral); font-size: 0.8rem; }
  .route-list { display: grid; gap: 1rem; padding: 1.3rem; }
  .table-wrap { overflow-x: auto; border: 1px solid var(--line); }
  table { width: 100%; border-collapse: collapse; text-align: left; }
  th, td { padding: 0.8rem 0.85rem; border-bottom: 1px solid var(--line); font-size: 0.75rem; }
  th { color: var(--muted); font-size: 0.65rem; letter-spacing: 0.08em; text-transform: uppercase; background: rgba(89, 169, 255, 0.04); }
  tbody tr:last-child td { border-bottom: 0; }
  td code { color: var(--blue); }
  .kind { color: var(--muted); text-transform: capitalize; }
  .row-actions { display: flex; justify-content: flex-end; gap: 0.4rem; white-space: nowrap; }
  .row-actions button { padding: 0.3rem 0.45rem; border: 1px solid var(--line-strong); color: var(--muted); background: transparent; font-size: 0.66rem; font-weight: 700; }
  .row-actions button:hover:not(:disabled) { border-color: var(--mint); color: var(--mint); }
  .row-actions button.danger-text { color: var(--coral); }
  .empty-routes { padding: 2rem; border: 1px dashed var(--line-strong); text-align: center; }
  .empty-routes p { margin: 0.5rem 0 0; color: var(--muted); font-size: 0.78rem; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); }
</style>

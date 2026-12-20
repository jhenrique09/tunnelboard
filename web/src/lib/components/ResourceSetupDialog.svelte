<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { tick, untrack } from 'svelte';
  import type { FavoriteServiceProtocol, OperationRecord, ResourceSetupPreview, ResourceSetupRequest, ResourceTestResult, RouteChangeReview, RouteKind, VpnSummary } from '#lib/api/types.ts';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import { formatMessage, t, tDynamic } from '#lib/i18n.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { canApplyResource, canSaveResource, initialResourceSetupStep, portInput, resourceSetupRequest, type ResourceDestinationChoice } from '#lib/resourceSetup.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let { client, vpn, onclose, onchanged }: {
    client: TunnelBoardClient;
    vpn: VpnSummary;
    onclose: () => void;
    onchanged: () => void | Promise<void>;
  } = $props();

  let step = $state(1);
  let initialized = false;
  $effect(() => {
    if (!initialized) {
      step = initialResourceSetupStep(vpn.resource_setup.state, vpn.resource_setup.destination);
      initialized = true;
    }
  });
  let choice = $state<ResourceDestinationChoice>('exact_domain');
  let value = $state('');
  let end = $state('');
  let alias = $state('');
  let port = $state<string | number | null>('');
  // A number field reports text it cannot parse as empty; only its validity says so.
  let portUnreadable = $state(false);
  // Prefill the saved server so finishing setup never removes it unnoticed; the
  // request compares against this snapshot to leave it unchanged.
  const savedInternalDns = untrack(() => vpn.internal_dns);
  let internalDns = $state(untrack(() => vpn.internal_dns ?? ''));
  let removesInternalDns = $state(false);
  let serviceName = $state('');
  let serviceProtocol = $state<FavoriteServiceProtocol>('https');
  let serviceHost = $state('');
  let servicePort = $state<string | number | null>('443');
  let servicePath = $state('/');
  let serviceRouteChecked = $state(true);
  let serviceRouteKind = $state<RouteKind>('domain');
  let serviceRouteValue = $state('');
  let preview = $state<ResourceSetupPreview | null>(null);
  let review = $state<RouteChangeReview | null>(null);
  let transfer = $state(false);
  let interruptionsAcknowledged = $state(false);
  let result = $state<ResourceTestResult | null>(null);
  let operation = $state<OperationRecord | null>(null);
  let busy = $state(false);
  let error = $state('');

  const savedDestination = $derived(vpn.resource_setup.destination);
  const canTest = $derived(Boolean(savedDestination?.host && savedDestination.port));
  const canApply = $derived(canApplyResource(review, interruptionsAcknowledged));

  $effect(() => {
    step;
    void tick().then(() => document.getElementById('resource-setup-title')?.focus());
  });

  function request(): ResourceSetupRequest {
    return resourceSetupRequest({
      choice, value, end, alias, port, internalDns, transfer,
      currentInternalDns: savedInternalDns,
      serviceRouteKind,
      serviceRouteValue,
      service: choice === 'service' ? {
        name: serviceName.trim(),
        protocol: serviceProtocol,
        host: serviceHost.trim(),
        port: Number(servicePort),
        path: serviceProtocol === 'http' || serviceProtocol === 'https' ? servicePath.trim() || null : null,
        action: serviceProtocol === 'http' || serviceProtocol === 'https' ? 'open' : 'copy',
        probe_interval_seconds: null,
        routing_pending: false
      } : undefined
    });
  }

  function continueToDns() {
    const testable = choice === 'exact_domain' || choice === 'ip';
    const invalid = choice === 'service'
      ? portUnreadable || typeof portInput(servicePort) !== 'number'
      : testable && (portUnreadable || portInput(port) === undefined);
    error = invalid ? t('resource_setup_port_invalid') : '';
    if (!invalid) step = 2;
  }

  function readPortValidity(event: Event & { currentTarget: HTMLInputElement }) {
    portUnreadable = event.currentTarget.validity.badInput;
  }

  async function previewSetup() {
    busy = true;
    error = '';
    try {
      const next = request();
      preview = await client.previewFirstResource(vpn.id, next);
      removesInternalDns = next.internal_dns === '';
      step = 3;
    } catch (reason) {
      error = userFacingError(reason, t('resource_setup_preview_failed'));
    } finally {
      busy = false;
    }
  }

  async function saveSetup() {
    if (preview?.conflicts.length && !transfer) return;
    busy = true;
    error = '';
    try {
      await client.saveFirstResource(vpn.id, request());
      await onchanged();
      review = await client.routeChangeReview();
      step = 4;
    } catch (reason) {
      error = userFacingError(reason, t('resource_setup_save_failed'));
    } finally {
      busy = false;
    }
  }

  async function loadReview() {
    busy = true;
    error = '';
    try {
      review = await client.routeChangeReview();
    } catch (reason) {
      error = userFacingError(reason, t('resource_setup_review_failed'));
    } finally {
      busy = false;
    }
  }

  // Load the review once when the activation step is reached. Retrying a failed
  // load is the operator's choice; reacting to `busy` re-ran it in a tight loop.
  let reviewRequestedForStep = false;
  $effect(() => {
    if (step !== 4) {
      reviewRequestedForStep = false;
      return;
    }
    if (review === null && !reviewRequestedForStep) {
      reviewRequestedForStep = true;
      void untrack(loadReview);
    }
  });

  async function waitForOperation(id: string): Promise<OperationRecord> {
    while (true) {
      const next = await client.operation(id);
      operation = next;
      if (next.status !== 'running' && next.status !== 'queued') return next;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }

  async function applyRoutes() {
    if (!review || !canApply) return;
    busy = true;
    error = '';
    try {
      operation = await client.applyRoutes(review);
      const completed = await waitForOperation(operation.id);
      if (completed.status !== 'succeeded') {
        error = completed.error_code
          ? formatMessage(completed.error_code, completed.error_arguments)
          : t('resource_setup_apply_failed');
        return;
      }
      await onchanged();
      step = 5;
    } catch (reason) {
      error = userFacingError(reason, t('resource_setup_apply_failed'));
    } finally {
      busy = false;
    }
  }

  async function testAccess() {
    const destination = savedDestination;
    if (!destination?.host || !destination.port) return;
    busy = true;
    error = '';
    try {
      result = await client.testFirstResource(vpn.id, destination.host, destination.port);
      await onchanged();
    } catch (reason) {
      error = userFacingError(reason, t('resource_setup_test_failed'));
    } finally {
      busy = false;
    }
  }

  function title(): string {
    if (step === 5 && !canTest) return t('resource_setup_routing_ready_title');
    return t(step === 1 ? 'resource_setup_destination_title'
      : step === 2 ? 'resource_setup_dns_title'
      : step === 3 ? 'resource_setup_preview_title'
      : step === 4 ? 'resource_setup_activation_title'
      : 'resource_setup_test_title');
  }

  function remainingWork(): string {
    if (step < 4) return t('resource_setup_exit_destination');
    if (step === 4) return t('resource_setup_exit_routes_pending');
    if (!canTest) return t('resource_setup_exit_routing_ready');
    if (result?.diagnosis.outcome === 'reachable') return t('resource_setup_exit_complete');
    return t('resource_setup_exit_unverified');
  }

  function changedFieldLabel(field: string): string {
    if (field === 'routes') return t('card_routes');
    if (field === 'internal_dns') return t('resource_setup_internal_dns');
    if (field === 'services') return t('services_title');
    return t('resource_setup_test_target');
  }
</script>

<div class="scrim" role="presentation">
  <div class="wizard" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && onclose())} aria-modal="true" aria-labelledby="resource-setup-title">
    <div class="progress" aria-hidden="true"><span style:width={`${step * 20}%`}></span></div>
    <header>
      <p class="step-label">{t('wizard_step_of', { step, total: 5 })}</p>
      <h2 id="resource-setup-title" tabindex="-1">{title()}</h2>
      <p>{t(step === 5 && !canTest ? 'resource_setup_routing_ready_description' : `resource_setup_step_${step}_description` as Parameters<typeof t>[0], { client: vpn.name })}</p>
    </header>
    <section>
      {#if step === 1}
        <label>{t('resource_setup_destination_kind')}
          <select bind:value={choice} onchange={() => (portUnreadable = false)}>
            <option value="exact_domain">{t('resource_setup_exact_domain')}</option>
            <option value="wildcard_domain">{t('resource_setup_wildcard_domain')}</option>
            <option value="ip">{t('resource_setup_ip')}</option>
            <option value="network">{t('resource_setup_network')}</option>
            <option value="range">{t('resource_setup_range')}</option>
            <option value="service">{t('resource_setup_named_service')}</option>
          </select>
        </label>
        {#if choice === 'service'}
          <label>{t('services_name')}<input bind:value={serviceName} required maxlength="80" /></label>
          <label>{t('services_protocol')}<select bind:value={serviceProtocol}><option value="https">HTTPS</option><option value="http">HTTP</option><option value="ssh">SSH</option><option value="tcp">TCP</option></select></label>
          <label>{t('services_host')}<input bind:value={serviceHost} required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="app.example.com" /></label>
          <label>{t('services_port')}<input bind:value={servicePort} required type="number" min="1" max="65535" oninput={readPortValidity} /></label>
          {#if serviceProtocol === 'http' || serviceProtocol === 'https'}<label>{t('services_path')} <span>({t('common_optional')})</span><input bind:value={servicePath} autocomplete="off" /></label>{/if}
          <div class="route-proposal">
            <label class="check"><input type="checkbox" bind:checked={serviceRouteChecked} /> <span>{t('resource_setup_add_service_route')}</span></label>
            <label>{t('resource_setup_route_kind')}<select bind:value={serviceRouteKind}><option value="domain">{t('route_domain')}</option><option value="ip">{t('route_ip')}</option><option value="network">{t('route_network')}</option></select></label>
            <label>{t('resource_setup_route')}<input bind:value={serviceRouteValue} required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="app.example.com" /></label>
          </div>
        {:else}
          <label>{t(choice === 'range' ? 'resource_setup_range_start' : 'resource_setup_destination')}
            <input bind:value autocomplete="off" autocapitalize="none" spellcheck="false" placeholder={choice.includes('domain') ? 'app.example.com' : '192.0.2.10'} />
          </label>
          {#if choice === 'range'}<label>{t('resource_setup_range_end')}<input bind:value={end} autocomplete="off" /></label>{/if}
          {#if choice === 'ip'}<label>{t('resource_setup_alias')} <span>({t('common_optional')})</span><input bind:value={alias} placeholder="app.example.com" /></label>{/if}
          {#if choice === 'exact_domain' || choice === 'ip'}<label>{t('resource_setup_port')} <span>({t('common_optional')})</span><input bind:value={port} type="number" min="1" max="65535" oninput={readPortValidity} /></label>{/if}
        {/if}
      {:else if step === 2}
        <label>{t('resource_setup_internal_dns')} <span>({t('common_optional')})</span>
          <input bind:value={internalDns} autocomplete="off" placeholder="192.0.2.53" />
          <small>{t('resource_setup_dns_help')}</small>
        </label>
      {:else if step === 3 && preview}
        <div class="summary" aria-live="polite">
          {#each preview.routes as route}<p><strong>{t('resource_setup_route')}</strong><code>{route.value}</code></p>{/each}
          {#if removesInternalDns}<p><strong>{t('resource_setup_internal_dns')}</strong><span>{t('resource_setup_internal_dns_removed', { server: savedInternalDns ?? '' })}</span></p>
          {:else if preview.internal_dns}<p><strong>{t('resource_setup_internal_dns')}</strong><code>{preview.internal_dns}</code></p>{/if}
          {#if choice === 'service'}<p><strong>{t('services_name')}</strong><span>{serviceName} — {serviceProtocol.toUpperCase()} {serviceHost}:{servicePort}</span></p>{/if}
          <p><strong>{t('resource_setup_test_target')}</strong><span>{preview.destination?.display_target ?? t('resource_setup_routing_only')}</span></p>
          <p><strong>{t('resource_setup_fields_changed')}</strong><span>{preview.changed_fields.map(changedFieldLabel).join(', ')}</span></p>
        </div>
        <button class="text-action" disabled={busy} onclick={() => (step = 1)}>{t('resource_setup_edit')}</button>
        {#if preview.conflicts.length}
          <div class="warning" role="alert"><strong>{t('resource_setup_conflicts')}</strong><ul>{#each preview.conflicts as conflict}<li>{conflict.requested} — {conflict.owner} ({conflict.existing})</li>{/each}</ul>
            <label class="check"><input type="checkbox" bind:checked={transfer} /> <span>{t('resource_setup_transfer_ack')}</span></label>
          </div>
        {/if}
        {#if preview.local_overlaps.length}<div class="warning" role="status"><strong>{t('resource_setup_local_overlap')}</strong><ul>{#each preview.local_overlaps as overlap}<li>{overlap.route} — {overlap.local_network}</li>{/each}</ul></div>{/if}
      {:else if step === 4}
        {#if review}
          <div class="summary" aria-live="polite">
            <p><strong>{t('resource_setup_saved_revision')}</strong><code>{review.saved_revision_id.slice(0, 12)}</code></p>
            <p><strong>{t('resource_setup_route_changes')}</strong><span>{review.changes.added.length + review.changes.removed.length + review.changes.transfers.length}</span></p>
          </div>
          {#if review.interruptions.length}<div class="warning" role="status"><strong>{t('route_review_interruptions')}</strong><ul>{#each review.interruptions as item}<li>{item.connection} — {item.risk === 'automatic' ? t('route_review_auth_automatic') : t('route_review_auth_may_need_sign_in')}</li>{/each}</ul><label class="check"><input type="checkbox" bind:checked={interruptionsAcknowledged} /> <span>{t('route_review_acknowledge_interruptions')}</span></label></div>{/if}
          {#if !review.provider_ready}<p class="warning" role="alert">{t('route_review_provider_not_ready')}</p>{/if}
          {#if operation}<p role="status">{formatMessage(operation.message_code, operation.message_arguments)}</p>{/if}
        {:else if busy}<p role="status">{t('common_loading')}</p>
        {:else if error}<button class="text-action" onclick={loadReview}>{t('common_retry')}</button>{/if}
      {:else if step === 5}
        <div class="summary">
          <p><strong>{t('resource_setup_connection')}</strong><span>{vpn.name}</span></p>
          <p><strong>{t('resource_setup_applied_state')}</strong><span>{vpn.routes_pending_apply ? t('resource_setup_pending') : t('resource_setup_active')}</span></p>
          <p><strong>{t('resource_setup_test_target')}</strong><span>{savedDestination?.display_target ?? t('resource_setup_routing_only')}</span></p>
        </div>
        {#if result}<div class:success={result.diagnosis.outcome === 'reachable'} class="test-result" role="status"><strong>{tDynamic(`resource_setup_outcome_${result.diagnosis.outcome}`, 'resource_setup_outcome_unreachable')}</strong><ul>{#each result.diagnosis.stages as stage}<li>{formatMessage(stage.message_code, stage.message_arguments)}</li>{/each}</ul></div>{/if}
        {#if !canTest}<div class="routing-ready" role="status"><strong>{t('resource_setup_routing_ready_status')}</strong><p>{t('resource_setup_no_test_port')}</p></div>{/if}
      {/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </section>
    <footer>
      <small class="remaining" role="status">{remainingWork()}</small>
      <button class="button" class:secondary={step !== 5 || canTest} disabled={busy} onclick={onclose}>{step === 5 ? (canTest ? t('common_close') : t('resource_setup_complete')) : t('resource_setup_finish_later')}</button>
      {#if step === 1}<button class="button" disabled={busy || (choice === 'service' ? (!serviceName.trim() || !serviceHost.trim() || !serviceRouteChecked || !serviceRouteValue.trim()) : (!value.trim() || (choice === 'range' && !end.trim())))} onclick={continueToDns}>{t('common_continue')}</button>
      {:else if step === 2}<button class="button secondary" disabled={busy} onclick={() => (step = 1)}>{t('common_back')}</button><button class="button" disabled={busy} onclick={previewSetup}>{t('resource_setup_preview')}</button>
      {:else if step === 3}<button class="button" disabled={busy || !canSaveResource(preview?.conflicts.length ?? 0, transfer)} onclick={saveSetup}>{t('resource_setup_save')}</button>
      {:else if step === 4}<button class="button" disabled={busy || !canApply} onclick={applyRoutes}>{t('resource_setup_apply')}</button>
      {:else if canTest}<button class="button" disabled={busy} onclick={testAccess}>{t('resource_setup_test')}</button>{/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 90; display: grid; place-items: center; padding: 1rem; background: rgba(24, 26, 29, .42); backdrop-filter: blur(4px); }
  .wizard { width: min(42rem, 100%); max-height: calc(100vh - 2rem); overflow: hidden; border-radius: 14px; background: var(--card); box-shadow: var(--dialog-shadow); }
  .progress { height: 2px; background: var(--line); } .progress span { display: block; height: 100%; background: var(--acc); }
  header { padding: 1.5rem 1.75rem 0; } header p { color: var(--ink2); font-size: .84rem; line-height: 1.5; } .step-label { margin: 0; color: var(--ink3); font-size: .78rem; }
  h2 { margin: .4rem 0 0; font-size: 1.5rem; font-weight: 500; } h2:focus { outline: none; }
  section { display: grid; max-height: calc(100vh - 14rem); min-height: 14rem; gap: 1rem; padding: 1.25rem 1.75rem; overflow-y: auto; }
  label { display: grid; gap: .45rem; color: var(--ink2); font-size: .82rem; } label span, small { color: var(--ink3); font-size: .76rem; }
  .summary { display: grid; gap: .7rem; } .summary p { display: flex; justify-content: space-between; gap: 1rem; margin: 0; } .summary strong { color: var(--ink3); font-size: .8rem; font-weight: 400; } .summary span, code { overflow-wrap: anywhere; text-align: right; }
  .warning, .test-result { padding: .85rem; border: 1px solid color-mix(in srgb, var(--warn) 50%, var(--line)); border-radius: 10px; color: var(--ink2); font-size: .82rem; } .test-result.success { border-color: color-mix(in srgb, var(--ok) 50%, var(--line)); }
  .routing-ready { padding: .85rem; border: 1px solid color-mix(in srgb, var(--ok) 45%, var(--line)); border-radius: 10px; background: color-mix(in srgb, var(--ok) 6%, transparent); }
  .routing-ready strong { color: var(--ok); font-size: .82rem; font-weight: 500; }
  .routing-ready p { margin: .35rem 0 0; color: var(--ink2); font-size: .78rem; line-height: 1.45; }
  .route-proposal { display: grid; gap: .8rem; padding: .85rem; border: 1px solid var(--line); border-radius: 10px; }
  .text-action { justify-self: start; padding: 0; border: 0; color: var(--acc); background: transparent; }
  ul { margin: .5rem 0 0; padding-left: 1.2rem; line-height: 1.5; } .check { display: flex; grid-template-columns: auto 1fr; align-items: start; margin-top: .75rem; }
  .error { margin: 0; color: var(--danger); font-size: .8rem; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: .6rem; padding: 1rem 1.75rem; border-top: 1px solid var(--line); } .remaining { max-width: 19rem; margin-right: auto; color: var(--ink3); font-size: .72rem; line-height: 1.35; }
  @media (max-width: 600px) { .scrim { align-items: end; } header, section, footer { padding-inline: 1.2rem; } }
</style>

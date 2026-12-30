<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onDestroy } from 'svelte';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import type { AuthChallenge, AuthMethod, ContainerRuntimeStatus, DriverInfo, OperationRecord, RouteChangeReview, VpnSummary } from '#lib/api/types.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { offersRootfulSwitch, rootlessBlock } from '#lib/rootlessRuntime.ts';
  import { formatList, formatMessage, formatNumber, t } from '#lib/i18n.ts';
  import {
    authLabel,
    connectionSetupStatus,
    gatewayFields,
    isBrowserSignIn,
    profileAccept,
    profileSelectionError
  } from '#lib/vpnTypes.ts';
  import AuthChallengeDialog from './AuthChallengeDialog.svelte';
  import ComposeLogsDialog from './ComposeLogsDialog.svelte';
  import ResourceSetupDialog from './ResourceSetupDialog.svelte';
  import RouteSyncReview from './RouteSyncReview.svelte';
  import { offersNetworkImport } from '#lib/routeSyncReview.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';
  import {
    gatewayOptionConfig,
    invalidNumberOptions,
    missingRequiredOptions,
    type GatewayOptions
  } from '#lib/gatewayOptions.ts';

  let {
    client,
    drivers = [],
    onclose,
    oncreated,
    onapplyroutes,
    resumeVpn = null,
    runtime = null,
    rootfulSwitching = false,
    rootfulFailure = '',
    onenablerootful
  }: {
    client: TunnelBoardClient;
    drivers?: DriverInfo[];
    onclose: () => void;
    oncreated: (name: string) => void | Promise<void>;
    /** "Apply now" after the networks the VPN offers were saved. */
    onapplyroutes?: (review: RouteChangeReview) => void;
    resumeVpn?: VpnSummary | null;
    runtime?: ContainerRuntimeStatus | null;
    rootfulSwitching?: boolean;
    rootfulFailure?: string;
    onenablerootful?: () => void;
  } = $props();

  let step = $state(1);
  // The driver list arrives from the API after the first render, so the effective
  // selection follows it until the operator picks one the backend still offers.
  let chosenKind = $state('');
  const selectable = $derived(drivers.filter((driver) => driver.available));
  const driver = $derived(
    drivers.find((item) => item.kind === chosenKind) ?? selectable[0] ?? drivers[0]
  );
  const blocked = $derived(rootlessBlock(driver, runtime));
  const methods = $derived<AuthMethod[]>(driver?.auth_methods ?? ['password']);

  let name = $state('');
  let profile = $state<File | null>(null);
  let profileError = $state('');
  let supportFiles = $state<File[]>([]);
  let username = $state('');
  let password = $state('');
  let authentication = $state<AuthMethod | ''>('');
  let options = $state<GatewayOptions>({});
  let operation = $state<OperationRecord | null>(null);
  let challenge = $state<AuthChallenge | null>(null);
  let hiddenChallenge = $state<string | null>(null);
  let error = $state('');
  let submitting = $state(false);
  let showLogs = $state(false);
  let reachedConnectionTest = false;
  // Confirm persistence after failure before offering another start. An unknown
  // result permits closing only, since recreating may also duplicate a saved entry.
  let persisted = $state<boolean | null>(false);
  let active = true;
  let resourceVpn = $state<VpnSummary | null>(null);
  // The final step for a new connection without network routes: the networks the
  // VPN offers, before resource setup.
  let networksVpn = $state<VpnSummary | null>(null);
  let resumeInitialized = false;
  $effect(() => {
    if (!resumeInitialized) {
      resourceVpn = resumeVpn;
      resumeInitialized = true;
    }
  });

  const method = $derived<AuthMethod>(
    methods.includes(authentication as AuthMethod)
      ? (authentication as AuthMethod)
      : (driver?.default_auth ?? 'password')
  );
  const fields = $derived(gatewayFields(driver, method));
  $effect(() => {
    const defaults = Object.fromEntries(
      fields
        .filter((field) => field.defaultValue !== undefined && options[field.name] === undefined)
        .map((field) => [field.name, field.defaultValue as string])
    );
    if (Object.keys(defaults).length) options = { ...options, ...defaults };
  });
  // Credentials are only asked for here when the method actually uses them and the
  // driver has no interactive flow of its own to ask through.
  const wantsStoredCredentials = $derived(method === 'password' || method === 'otp');

  onDestroy(() => {
    active = false;
  });

  const validName = $derived(/^[a-z][a-z0-9-]{0,62}$/.test(name));
  const validCredentials = $derived((username.length === 0) === (password.length === 0));
  const requiredOptions = $derived(
    Array.from(
      new Set([
        ...(driver?.required_options ?? []),
        ...fields.filter((field) => field.required).map((field) => field.name)
      ])
    )
  );
  const missingRequired = $derived(
    missingRequiredOptions(requiredOptions, options)
  );
  const invalidNumbers = $derived(
    invalidNumberOptions(fields, options).length > 0
  );
  const readyToImport = $derived(
    driver?.needs_profile
      ? Boolean(profile) && !profileError && validCredentials
      : missingRequired.length === 0 && !invalidNumbers && validCredentials
  );
  // A suppressed step reports null, which keeps the status already on screen
  // rather than replacing a meaningful phase with a blank one.
  let setupStatus = $state(t('setup_preparing'));
  $effect(() => {
    const next = connectionSetupStatus(operation);
    if (next !== null) setupStatus = next;
  });

  function chooseDriver(kind: string) {
    chosenKind = kind;
    profile = null;
    profileError = '';
    supportFiles = [];
  }

  function stepTitle(): string {
    return t(step === 1 ? 'wizard_type_title' : step === 2 ? 'wizard_access_title' : step === 3 ? 'wizard_review_title' : 'wizard_preparing_title');
  }

  function stepDescription(): string {
    return t(step === 1 ? 'wizard_type_description' : step === 2 ? 'wizard_access_description' : step === 3 ? 'wizard_review_description' : 'wizard_preparing_description');
  }

  function chooseProfile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const selected = input.files?.[0] ?? null;
    const selectionError = selected ? profileSelectionError(driver, selected.name) : null;
    if (selectionError) {
      profile = null;
      profileError = selectionError;
      supportFiles = [];
      input.value = '';
      return;
    }
    profile = selected;
    profileError = '';
    if (!profile) supportFiles = [];
  }

  function chooseSupportFiles(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    supportFiles = Array.from(input.files ?? []);
  }

  async function close() {
    password = '';
    if (persisted) await oncreated(name);
    onclose();
  }

  function driverConfig(): Record<string, string | number> {
    return gatewayOptionConfig(fields, options);
  }

  async function waitForOperation(id: string) {
    while (active) {
      const nextOperation = await client.operation(id);
      if (!active) return;
      operation = nextOperation;
      if (operation.status === 'running' && operation.step && ![
        'starting', 'validating', 'waiting_for_credential_store'
      ].includes(operation.step)) persisted = true;
      // The pause in the middle. The record already carries it, so there is
      // nothing to subscribe to.
      const pending = operation.challenge ?? null;
      if (!pending) challenge = null;
      else if (pending.id !== hiddenChallenge) challenge = pending;
      if (operation.step === 'testing_connection') reachedConnectionTest = true;
      if (operation.status === 'succeeded') {
        password = '';
        challenge = null;
        await oncreated(name);
        const created = (await client.vpns()).find((item) => item.id === name) ?? null;
        if (created && offersNetworkImport(created)) networksVpn = created;
        else resourceVpn = created;
        return;
      }
      if (operation.status === 'failed') {
        persisted = null;
        try {
          persisted = (await client.vpns()).some((vpn) => vpn.id === name);
        } catch {
          // Keep recovery unavailable until the saved connection can be verified.
        }
        error = operation.error_code
          ? formatMessage(operation.error_code, operation.error_arguments)
          : t('wizard_connection_failed');
        password = '';
        challenge = null;
        if (reachedConnectionTest) showLogs = true;
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1200));
    }
  }

  async function retry() {
    submitting = true;
    error = '';
    showLogs = false;
    reachedConnectionTest = false;
    try {
      // The saved connection is started, not created again: that rebuilds the image
      // when the missing one is what failed, and reuses everything already stored.
      operation = await client.lifecycle(name, 'start');
      await waitForOperation(operation.id);
    } catch (reason) {
      error = userFacingError(reason, t('wizard_retry_failed'));
    } finally {
      submitting = false;
    }
  }

  async function createVpn() {
    if (!readyToImport || !validName) return;
    submitting = true;
    error = '';
    try {
      operation = await client.createVpn({
        name,
        profile: driver?.needs_profile ? profile : null,
        supportFiles: driver?.needs_profile ? supportFiles : [],
        username,
        password,
        driver: driver?.kind,
        authentication: method,
        driverConfig: driverConfig()
      });
      reachedConnectionTest = false;
      step = 4;
      await waitForOperation(operation.id);
    } catch (reason) {
      error = userFacingError(reason, t('wizard_create_failed'));
      password = '';
    } finally {
      submitting = false;
    }
  }

  async function continueToResourceSetup() {
    const current = networksVpn;
    if (!current) return;
    try {
      resourceVpn = (await client.vpns()).find((item) => item.id === current.id) ?? current;
    } catch {
      resourceVpn = current;
    }
    networksVpn = null;
  }

  function returnToConfiguration() {
    operation = null;
    error = '';
    showLogs = false;
    step = 2;
  }
</script>

{#snippet rootfulButton()}
  <button class="button secondary" disabled={rootfulSwitching || submitting} aria-busy={rootfulSwitching} onclick={() => onenablerootful?.()}>
    {#if rootfulSwitching}<span class="button-spinner" aria-hidden="true"></span>{/if}
    {t('rootful_action')}
  </button>
  {#if rootfulFailure}<p class="error" role="alert">{rootfulFailure}</p>{/if}
{/snippet}

{#if resourceVpn}
  <ResourceSetupDialog vpn={resourceVpn} {client} {onclose} onchanged={async () => {
    await oncreated(resourceVpn!.id);
    resourceVpn = (await client.vpns()).find((item) => item.id === resourceVpn!.id) ?? resourceVpn;
  }} />
{:else if networksVpn}
<div class="scrim" role="presentation">
  <div class="wizard" role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="wizard-title">
    <div class="progress" aria-hidden="true"><span style:width="100%"></span></div>
    <header>
      <p class="step-label">{t('wizard_networks_step')}</p>
      <h2 id="wizard-title">{t('route_sync_title')}</h2>
      <p class="step-description">{t('wizard_networks_description')}</p>
    </header>
    <section>
      <RouteSyncReview
        {client}
        connection={networksVpn.id}
        embedded
        waitForOffer
        onclose={() => void continueToResourceSetup()}
        onsaved={() => oncreated(name)}
        onapply={onapplyroutes}
        onresourcesetup={() => void continueToResourceSetup()}
      />
    </section>
  </div>
</div>
{:else}
<div class="scrim" role="presentation">
  <div class="wizard" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => step === 1 && !submitting && close())} aria-modal="true" aria-labelledby="wizard-title">
    <div class="progress" aria-hidden="true"><span style:width={`${step * 25}%`}></span></div>
    <header>
      <p class="step-label">{t('wizard_step_of', { step, total: 4 })}</p>
      <h2 id="wizard-title">{stepTitle()}</h2>
      <p class="step-description">{stepDescription()}</p>
    </header>

    <section>
      {#if step === 1}
        <label>
          {t('wizard_driver')}
          <select
            class="driver-select"
            value={driver?.kind ?? ''}
            onchange={(event) => chooseDriver(event.currentTarget.value)}
          >
            {#if !driver}
              <option value="" disabled>{t('wizard_choose_driver')}</option>
            {/if}
            {#each drivers as item (item.kind)}
              <option value={item.kind} disabled={!item.available}>
                {item.label}{item.available ? '' : ` — ${t('wizard_unavailable')}`}
              </option>
            {/each}
          </select>
        </label>
        {#if blocked && driver}
          <div class="engine-warning" role="status">
            <p>{t(blocked === 'host' ? 'rootful_wizard_host' : 'rootful_wizard_machine', { driver: driver.label })}</p>
            {#if blocked !== 'host'}{@render rootfulButton()}{/if}
          </div>
        {/if}
        <label>
          {t('wizard_identifier')}
          <input bind:value={name} autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="customer-a" />
          <small>{t('wizard_identifier_help')}</small>
        </label>
        {#if name && !validName}<p class="error">{t('wizard_identifier_error')}</p>{/if}
      {:else if step === 2}
        {#if driver?.needs_profile}
          <label class="file-field">
            {t('wizard_driver_profile', { driver: driver.label })}
            <input type="file" accept={profileAccept(driver)} onchange={chooseProfile} />
            <span class="picker">{profile?.name ?? t('wizard_choose_profile')}</span>
            <small>{t('wizard_bundle_limit')}</small>
          </label>
          {#if profileError}<p class="error" role="alert">{profileError}</p>{/if}
          <label class="file-field support-files">
            {t('wizard_support_files')} <em>({t('common_optional')})</em>
            <input type="file" multiple onchange={chooseSupportFiles} />
            <span class="picker">{supportFiles.length ? t('wizard_support_selected', { count: formatNumber(supportFiles.length) }) : t('wizard_add_support')}</span>
            <small>{t('wizard_support_help')}</small>
          </label>
        {:else}
          <div class="field-grid">
            {#each fields as field (field.name)}
              <label>
                {field.label} {#if !field.required}<span>({t('common_optional')})</span>{/if}
                <input
                  type={field.kind === 'number' ? 'number' : 'text'}
                  placeholder={field.placeholder ?? ''}
                  bind:value={options[field.name]}
                  autocomplete="off"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck="false"
                  min={field.kind === 'number' ? (field.minimum ?? 1) : undefined}
                  max={field.kind === 'number' ? (field.maximum ?? 65535) : undefined}
                  step={field.kind === 'number' ? 1 : undefined}
                />
                <small>{field.hint}</small>
              </label>
            {/each}
          </div>
          {#if missingRequired.length}
            <p class="error">{t('wizard_fill_fields', { fields: formatList(missingRequired) })}</p>
          {/if}
          {#if invalidNumbers}
            <p class="error">{t('wizard_number_error')}</p>
          {/if}
        {/if}

        <label>
          {t('wizard_sign_in_method')}
          <select
            value={method}
            disabled={methods.length < 2}
            onchange={(event) => (authentication = event.currentTarget.value as AuthMethod)}
          >
            {#each methods as value (value)}
              <option {value}>{authLabel(value)}</option>
            {/each}
          </select>
          <small>{isBrowserSignIn(method) ? t('wizard_browser_method_help') : t('wizard_method_help')}</small>
        </label>

        {#if wantsStoredCredentials}
          <div class="credentials">
            <span>{t('wizard_credentials')}</span>
            <div class="credential-grid">
              <label>
                {t('wizard_username')} <span>({t('common_optional')})</span>
                <input bind:value={username} autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" />
              </label>
              <label>
                {t('wizard_password')} <span>({t('common_optional')})</span>
                <input bind:value={password} type="password" autocomplete="off" />
              </label>
            </div>
            <small class="hint">{t('wizard_credentials_help')}</small>
          </div>
          {#if !validCredentials}<p class="error">{t('wizard_credentials_error')}</p>{/if}
        {/if}
      {:else if step === 3}
        <div class="review">
          <div><span>{t('wizard_driver')}</span><strong>{driver?.label ?? '—'}</strong></div>
          <div><span>{t('wizard_identifier')}</span><strong>{name}</strong></div>
          <div><span>{t('wizard_sign_in')}</span><strong>{authLabel(method)}</strong></div>
          <div>
            <span>{driver?.needs_profile ? t('wizard_profile') : t('wizard_gateway')}</span>
            <strong>{driver?.needs_profile ? (profile?.name ?? '—') : (options.gateway ?? '—')}</strong>
          </div>
          {#if driver?.needs_profile}
            <div><span>{t('wizard_support_files')}</span><strong>{supportFiles.length ? formatNumber(supportFiles.length) : t('common_none')}</strong></div>
          {/if}
          <div>
            <span>{t('wizard_credentials')}</span>
            <strong>{username ? t('wizard_os_vault') : isBrowserSignIn(method) ? t('wizard_browser_sign_in') : t('wizard_prompted')}</strong>
          </div>
        </div>
        <p class="review-notice">{t('wizard_storage_notice')}</p>
      {:else}
        <div class="operation" class:failed={operation?.status === 'failed'}>
          <div class="spinner" class:complete={operation?.status === 'succeeded'}></div>
          <p class="eyebrow">{operation?.status === 'failed' ? t('wizard_needs_attention') : t('wizard_setting_up')}</p>
          <h3>{setupStatus}</h3>
        </div>
      {/if}
      {#if error}<p class="error error-box" role="alert">{error}</p>{/if}
      {#if error && blocked && blocked !== 'host' && offersRootfulSwitch(operation?.error_code)}
        <div class="engine-warning">{@render rootfulButton()}</div>
      {/if}
      {#if error && persisted}
        <p class="hint">
          {t('wizard_saved_retry')}
        </p>
      {/if}
    </section>

    <footer>
      {#if step < 4}
        <button class="button secondary" disabled={submitting} onclick={step === 1 ? close : () => step--}>
          {step === 1 ? t('common_cancel') : t('common_back')}
        </button>
        {#if step === 1}
          <button class="button" disabled={!validName || !driver?.available || rootfulSwitching} onclick={() => step = 2}>{t('common_continue')}</button>
        {:else if step === 2}
          <button class="button" disabled={!readyToImport} onclick={() => step = 3}>{t('wizard_review')}</button>
        {:else}
          <button class="button" disabled={submitting} onclick={createVpn}>{t('wizard_create_connect')}</button>
        {/if}
      {:else if operation?.status === 'failed'}
        {#if persisted}
          <button class="button secondary" disabled={submitting} onclick={close}>{t('common_close')}</button>
          <button class="button" disabled={submitting || rootfulSwitching} onclick={retry}>{t('common_retry')}</button>
        {:else if persisted === false}
          <button class="button secondary" disabled={submitting} onclick={close}>{t('common_cancel')}</button>
          <button class="button" disabled={submitting} onclick={returnToConfiguration}>{t('common_back')}</button>
        {:else}
          <button class="button secondary" disabled={submitting} onclick={close}>{t('common_close')}</button>
        {/if}
      {:else}
        <button class="button secondary" disabled={submitting && !persisted} onclick={close}>{t('common_close')}</button>
      {/if}
    </footer>
  </div>
</div>
{/if}

{#if challenge}
  <AuthChallengeDialog
    {challenge}
    {name}
    {client}
    onclose={(answered) => {
      hiddenChallenge = answered.id;
      if (challenge?.id === answered.id) challenge = null;
    }}
  />
{/if}

{#if showLogs}
  <ComposeLogsDialog
    vpnName={name}
    {client}
    reason={error}
    onclose={() => (showLogs = false)}
  />
{/if}

<style>
  .scrim { position: fixed; inset: 0; z-index: 30; display: grid; place-items: center; padding: 1.75rem; background: rgba(24, 26, 29, 0.36); backdrop-filter: blur(4px); }
  .wizard { width: min(37.5rem, 100%); max-height: calc(100vh - 3.5rem); overflow: hidden; border: 0; border-radius: 14px; background: var(--card); box-shadow: var(--dialog-shadow); }
  .progress { height: 2px; background: var(--line); }
  .progress span { display: block; height: 100%; background: var(--acc); transition: width 160ms ease; }
  header { padding: 1.625rem 1.75rem 0; }
  .step-label { margin: 0; color: var(--ink3); font-size: 0.78rem; }
  h2 { margin: 0.5rem 0 0; font-size: 1.5rem; line-height: 2rem; font-weight: 500; }
  .step-description { margin: 0.5rem 0 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; text-wrap: pretty; }
  section { display: grid; min-height: 14.75rem; max-height: calc(100vh - 15rem); align-content: start; gap: 1rem; padding: 1.375rem 1.75rem 1.625rem; overflow-y: auto; }
  label { display: grid; gap: 0.5rem; color: var(--ink2); font-size: 0.81rem; font-weight: 400; }
  label > span { font-weight: 400; }
  label small, .hint { color: var(--ink3); font-weight: 400; line-height: 1.45; font-size: 0.76rem; }
  .driver-select { min-height: 3rem; background-color: var(--sunk); font-size: 0.875rem; font-weight: 500; }
  .field-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem; }
  .field-grid label:only-child { grid-column: 1 / -1; }
  .file-field input { position: absolute; width: 1px; height: 1px; opacity: 0; }
  .file-field em { color: var(--ink3); font-style: normal; }
  .file-field > .picker { display: grid; min-height: 4.5rem; place-items: center; border: 1px dashed var(--line2); border-radius: 10px; color: var(--acc); background: var(--sunk); cursor: pointer; }
  .support-files > .picker { min-height: 3.4rem; }
  .credentials { display: grid; gap: 0.5rem; padding-top: 0.875rem; border-top: 1px solid var(--line); }
  .credentials > span { color: var(--ink2); font-size: 0.81rem; }
  .credential-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }
  .review { display: flex; flex-direction: column; gap: 0.8rem; }
  .review div { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; }
  .review span { color: var(--ink3); font-size: 0.81rem; }
  .review strong { max-width: 66%; font-size: 0.875rem; font-weight: 400; overflow-wrap: anywhere; text-align: right; }
  .review-notice { margin: 0.5rem 0 0; color: var(--ink2); font-size: 0.81rem; line-height: 1.5; }
  .operation { display: grid; min-height: 10rem; place-items: center; align-content: center; text-align: center; }
  .operation h3 { margin-top: 0.4rem; }
  .spinner { width: 1rem; height: 1rem; margin-bottom: 1rem; border: 2px solid var(--line2); border-top-color: var(--acc); border-radius: 50%; animation: spin 0.85s linear infinite; }
  .spinner.complete { border-color: var(--ok); background: var(--ok); animation: none; }
  .failed .spinner { border-color: var(--danger); animation: none; }
  .error { margin: -0.25rem 0 0; color: var(--danger); font-size: 0.78rem; }
  .engine-warning { display: grid; justify-items: start; gap: 0.7rem; padding: 0.875rem; border: 1px solid color-mix(in srgb, var(--warn) 40%, var(--line)); border-radius: 10px; }
  .engine-warning p { margin: 0; color: var(--ink2); font-size: 0.81rem; line-height: 1.5; }
  .engine-warning p.error { color: var(--danger); }
  .error-box { margin: 0; padding: 0.875rem; border-radius: 10px; background: var(--sunk); }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: 0.625rem; padding: 1rem 1.75rem; border-top: 1px solid var(--line); }
  footer .button.secondary { border-color: transparent; background: transparent; }
  @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } .progress span { transition: none; } }
  @media (max-width: 600px) {
    .scrim { align-items: end; padding: 0.75rem; }
    .wizard { max-height: calc(100vh - 1.5rem); }
    header { padding: 1.35rem 1.25rem 0; }
    section { max-height: calc(100vh - 13rem); padding: 1.2rem 1.25rem 1.35rem; }
    footer { padding: 0.85rem 1.25rem; }
    .field-grid, .credential-grid { grid-template-columns: 1fr; }
    .field-grid label:only-child { grid-column: auto; }
  }
</style>

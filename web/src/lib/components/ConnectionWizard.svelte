<script lang="ts">
  import { onDestroy } from 'svelte';
  import { X } from '@lucide/svelte';
  import { TunnelBoardClient } from '$lib/api/client';
  import type { AuthChallenge, AuthMethod, DriverInfo, OperationRecord } from '$lib/api/types';
  import { userFacingError } from '$lib/userError';
  import { formatList, formatMessage, formatNumber, t } from '$lib/i18n';
  import {
    authLabel,
    connectionSetupStatus,
    gatewayFields,
    isBrowserSignIn,
    profileAccept,
    profileSelectionError
  } from '$lib/vpnTypes';
  import AuthChallengeDialog from './AuthChallengeDialog.svelte';
  import ComposeLogsDialog from './ComposeLogsDialog.svelte';

  let {
    client,
    drivers = [],
    onclose,
    oncreated
  }: {
    client: TunnelBoardClient;
    drivers?: DriverInfo[];
    onclose: () => void;
    oncreated: () => void;
  } = $props();

  let step = $state(1);
  // The driver list arrives from the API after the first render, so the effective
  // selection follows it until the operator picks one the backend still offers.
  let chosenKind = $state('');
  const selectable = $derived(drivers.filter((driver) => driver.available));
  const driver = $derived(
    drivers.find((item) => item.kind === chosenKind) ?? selectable[0] ?? drivers[0]
  );
  const methods = $derived<AuthMethod[]>(driver?.auth_methods ?? ['password']);

  let name = $state('');
  let profile = $state<File | null>(null);
  let profileError = $state('');
  let supportFiles = $state<File[]>([]);
  let username = $state('');
  let password = $state('');
  let authentication = $state<AuthMethod | ''>('');
  let options = $state<Record<string, string>>({});
  let operation = $state<OperationRecord | null>(null);
  let challenge = $state<AuthChallenge | null>(null);
  let hiddenChallenge = $state<string | null>(null);
  let error = $state('');
  let submitting = $state(false);
  let showLogs = $state(false);
  let reachedConnectionTest = false;
  // The connection is written before its image is built, so once the operation
  // leaves validation the profile is saved whatever happens next. Closing then has
  // to refresh the list, and retrying is a start rather than another create.
  let persisted = $state(false);
  let active = true;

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

  function driverDescription(kind: string): string {
    const descriptions = {
      openvpn: 'driver_openvpn_description',
      fortinet: 'driver_fortinet_description',
      pangolin: 'driver_pangolin_description',
      azure: 'driver_azure_description'
    } as const;
    return t(descriptions[kind as keyof typeof descriptions] ?? 'driver_generic_description');
  }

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
    requiredOptions.filter((option) => !(options[option] ?? '').trim())
  );
  const invalidNumbers = $derived(
    fields
      .filter((field) => field.kind === 'number' && (options[field.name] ?? '').trim())
      .some((field) => {
        const value = Number(options[field.name]);
        return (
          !Number.isInteger(value) ||
          value < (field.minimum ?? 1) ||
          value > (field.maximum ?? 65535)
        );
      })
  );
  const readyToImport = $derived(
    driver?.needs_profile
      ? Boolean(profile) && !profileError && validCredentials
      : missingRequired.length === 0 && !invalidNumbers && validCredentials
  );
  const setupStatus = $derived(connectionSetupStatus(operation));

  function chooseDriver(event: Event) {
    chosenKind = (event.currentTarget as HTMLSelectElement).value;
    profile = null;
    profileError = '';
    supportFiles = [];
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

  function close() {
    password = '';
    if (persisted) oncreated();
    else onclose();
  }

  function driverConfig(): Record<string, string | number> {
    const config: Record<string, string | number> = {};
    for (const field of fields) {
      const value = (options[field.name] ?? '').trim();
      if (!value) continue;
      config[field.name] = field.kind === 'number' ? Number(value) : value;
    }
    return config;
  }

  async function waitForOperation(id: string) {
    while (active) {
      const nextOperation = await client.operation(id);
      if (!active) return;
      operation = nextOperation;
      if (operation.step && operation.step !== 'validating') persisted = true;
      // The pause in the middle. The record already carries it, so there is
      // nothing to subscribe to.
      const pending = operation.challenge ?? null;
      if (!pending) challenge = null;
      else if (pending.id !== hiddenChallenge) challenge = pending;
      if (operation.step === 'testing_connection') reachedConnectionTest = true;
      if (operation.status === 'succeeded') {
        password = '';
        challenge = null;
        oncreated();
        return;
      }
      if (operation.status === 'failed') {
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

  function returnToConfiguration() {
    operation = null;
    error = '';
    showLogs = false;
    step = 2;
  }
</script>

<div class="scrim" role="presentation">
  <div class="wizard" role="dialog" aria-modal="true" aria-labelledby="wizard-title">
    <header>
      <div>
        <p class="eyebrow">{t('wizard_eyebrow')}</p>
        <h2 id="wizard-title">{t('wizard_title')}</h2>
      </div>
      <button class="icon-button" aria-label={t('wizard_close')} disabled={submitting} onclick={close}><X size={16} /></button>
    </header>

    <ol aria-label={t('wizard_progress')}>
      <li class:active={step >= 1}><span>1</span> {t('wizard_identify')}</li>
      <li class:active={step >= 2}><span>2</span> {t('wizard_configure')}</li>
      <li class:active={step >= 3}><span>3</span> {t('wizard_review')}</li>
      <li class:active={step >= 4}><span>4</span> {t('wizard_connect')}</li>
    </ol>

    <section>
      {#if step === 1}
        <label>
          {t('wizard_driver')}
          <select
            value={driver?.kind ?? ''}
            onchange={chooseDriver}
          >
            <!-- An unavailable driver is shown disabled with its reason rather than
                 hidden, so the operator learns why a type cannot be used. -->
            {#each drivers as item (item.kind)}
              <option value={item.kind} disabled={!item.available}>
                {item.label}{item.available ? '' : ` — ${t('wizard_unavailable')}`}
              </option>
            {/each}
          </select>
          {#if driver}
            <small>{driverDescription(driver.kind)}</small>
            {#if !driver.available}
              <p class="error">{formatMessage(driver.unavailable_reason_code, driver.unavailable_reason_arguments)}</p>
            {/if}
          {/if}
        </label>
        <label>
          {t('wizard_identifier')}
          <input bind:value={name} autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="company-vpn" />
          <small>{t('wizard_identifier_help')}</small>
        </label>
        {#if name && !validName}<p class="error">{t('wizard_identifier_error')}</p>{/if}
      {:else if step === 2}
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
          <small>
            {isBrowserSignIn(method)
              ? t('wizard_browser_method_help')
              : t('wizard_method_help')}
          </small>
        </label>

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
          {#if missingRequired.length}
            <p class="error">{t('wizard_fill_fields', { fields: formatList(missingRequired) })}</p>
          {/if}
          {#if invalidNumbers}
            <p class="error">{t('wizard_number_error')}</p>
          {/if}
        {/if}

        {#if wantsStoredCredentials}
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
          <small class="hint">
            {t('wizard_credentials_help')}
          </small>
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
        <div class="notice">
          {t('wizard_storage_notice')}
        </div>
      {:else}
        <div class="operation" class:failed={operation?.status === 'failed'}>
          <div class="spinner" class:complete={operation?.status === 'succeeded'}></div>
          <p class="eyebrow">{operation?.status === 'failed' ? t('wizard_needs_attention') : t('wizard_setting_up')}</p>
          <h3>{setupStatus}</h3>
        </div>
      {/if}
      {#if error}<p class="error error-box" role="alert">{error}</p>{/if}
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
          <button class="button" disabled={!validName || !driver?.available} onclick={() => step = 2}>{t('common_continue')}</button>
        {:else if step === 2}
          <button class="button" disabled={!readyToImport} onclick={() => step = 3}>{t('wizard_review')}</button>
        {:else}
          <button class="button" disabled={submitting} onclick={createVpn}>{t('wizard_create_connect')}</button>
        {/if}
      {:else if operation?.status === 'failed'}
        {#if persisted}
          <button class="button secondary" disabled={submitting} onclick={close}>{t('common_close')}</button>
          <button class="button" disabled={submitting} onclick={retry}>{t('common_retry')}</button>
        {:else}
          <button class="button secondary" disabled={submitting} onclick={close}>{t('common_cancel')}</button>
          <button class="button" disabled={submitting} onclick={returnToConfiguration}>{t('common_back')}</button>
        {/if}
      {/if}
    </footer>
  </div>
</div>

{#if challenge}
  <AuthChallengeDialog
    {challenge}
    {client}
    onclose={() => {
      hiddenChallenge = challenge?.id ?? null;
      challenge = null;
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
  .scrim { position: fixed; inset: 0; z-index: 30; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); }
  .wizard { width: min(42rem, 100%); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.35rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.2rem; }
  ol { display: grid; grid-template-columns: repeat(4, 1fr); margin: 0; padding: 0; border-bottom: 1px solid var(--line); list-style: none; }
  li { display: flex; align-items: center; justify-content: center; gap: 0.45rem; padding: 0.8rem 0.3rem; border-right: 1px solid var(--line); color: #4e606b; font-size: 0.68rem; font-weight: 750; }
  li:last-child { border-right: 0; }
  li span { display: grid; place-items: center; width: 1.25rem; height: 1.25rem; border: 1px solid currentColor; }
  li.active { color: var(--mint); background: rgba(73, 229, 180, 0.04); }
  section { display: grid; min-height: 22rem; align-content: safe center; gap: 1.2rem; padding: 2rem 2.2rem; overflow-y: auto; max-height: 62vh; }
  label { display: grid; gap: 0.5rem; color: var(--muted); font-size: 0.76rem; font-weight: 750; }
  label > span { font-weight: 400; }
  label small, .hint { color: #60727e; font-weight: 400; line-height: 1.45; font-size: 0.72rem; }
  .file-field input { position: absolute; width: 1px; height: 1px; opacity: 0; }
  .file-field em { color: #60727e; font-style: normal; font-weight: 400; }
  .file-field > .picker { display: grid; min-height: 6rem; place-items: center; border: 1px dashed var(--line-strong); color: var(--blue); background: rgba(89, 169, 255, 0.04); cursor: pointer; }
  .support-files > .picker { min-height: 3.6rem; }
  .credential-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.8rem; }
  .review { display: grid; grid-template-columns: 1fr 1fr; border: 1px solid var(--line); }
  .review div { padding: 1rem; border-right: 1px solid var(--line); border-bottom: 1px solid var(--line); }
  .review div:nth-child(2n) { border-right: 0; }
  .review span, .review strong { display: block; }
  .review span { color: var(--muted); font-size: 0.68rem; }
  .review strong { margin-top: 0.35rem; font-size: 0.86rem; overflow-wrap: anywhere; }
  .notice { padding: 0.9rem; border-left: 2px solid var(--mint); color: var(--muted); background: rgba(73, 229, 180, 0.05); font-size: 0.76rem; }
  .operation { display: grid; place-items: center; text-align: center; }
  .operation h3 { margin-top: 0.4rem; }
  .spinner { width: 3.2rem; height: 3.2rem; margin-bottom: 1.2rem; border: 2px solid var(--line); border-top-color: var(--mint); border-radius: 50%; animation: spin 0.85s linear infinite; }
  .spinner.complete { border-color: var(--mint); animation: none; }
  .failed .spinner { border-color: var(--coral); animation: none; }
  .error { margin: -0.5rem 0 0; color: var(--coral); font-size: 0.76rem; }
  .error-box { margin: 0; padding: 0.8rem; border: 1px solid rgba(255, 111, 114, 0.3); background: rgba(255, 111, 114, 0.06); }
  @media (prefers-reduced-motion: reduce) {
    .spinner { animation: none; }
  }
  @media (max-width: 600px) {
    .scrim { align-items: end; padding: 0; }
    .wizard { max-height: 96vh; overflow: auto; }
    section { min-height: 20rem; padding: 1.35rem; }
    li { font-size: 0; }
    li span { font-size: 0.68rem; }
    .credential-grid, .review { grid-template-columns: 1fr; }
    .review div { border-right: 0; }
  }
</style>

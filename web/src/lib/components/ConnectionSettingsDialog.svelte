<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { untrack } from 'svelte';
  import { X } from '@lucide/svelte';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import { userFacingError } from '#lib/userError.ts';
  import type {
    AuthMethod,
    CredentialUpdate,
    DriverInfo,
    VpnSummary
  } from '#lib/api/types.ts';
  import {
    authLabel,
    gatewayFields,
    isBrowserSignIn,
    profileAccept
  } from '#lib/vpnTypes.ts';
  import { formatList, formatNumber, t } from '#lib/i18n.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';

  let {
    vpn,
    driver,
    client,
    onclose,
    onsaved
  }: {
    vpn: VpnSummary;
    driver: DriverInfo;
    client: TunnelBoardClient;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  } = $props();

  let name = $state(untrack(() => vpn.name));
  let authentication = $state<AuthMethod>(untrack(() => vpn.authentication));
  let options = $state<Record<string, string>>(
    untrack(() =>
      Object.fromEntries(
        Object.entries(vpn.driver_config)
          .filter(([, value]) => value !== null)
          .map(([name, value]) => [name, String(value)])
      )
    )
  );
  let saving = $state(false);
  let error = $state('');
  let credentials = $state<CredentialUpdate>('keep');
  let username = $state('');
  let password = $state('');
  let profile = $state<File | null>(null);
  let supportFiles = $state<File[]>([]);

  const fields = $derived(gatewayFields(driver, authentication));
  const supportsStoredCredentials = $derived(
    authentication === 'password' || authentication === 'otp'
  );
  const showStoredCredentials = $derived(
    !isBrowserSignIn(authentication) &&
      (supportsStoredCredentials || vpn.credentials_configured)
  );
  const validName = $derived(/^[a-z][a-z0-9-]{0,62}$/.test(name));
  const validCredentials = $derived(
    credentials !== 'replace' || (username.length > 0 && password.length > 0)
  );
  const validProfileReplacement = $derived(
    supportFiles.length === 0 || profile !== null
  );
  $effect(() => {
    const defaults = Object.fromEntries(
      fields
        .filter((field) => field.defaultValue !== undefined && options[field.name] === undefined)
        .map((field) => [field.name, field.defaultValue as string])
    );
    if (Object.keys(defaults).length) options = { ...options, ...defaults };
  });
  const requiredOptions = $derived(
    Array.from(
      new Set([
        ...driver.required_options,
        ...fields.filter((field) => field.required).map((field) => field.name)
      ])
    )
  );
  const missingRequired = $derived(
    requiredOptions.filter((name) => !(options[name] ?? '').trim())
  );
  const invalidNumbers = $derived(
    fields
      .filter((field) => field.kind === 'number' && (options[field.name] ?? '').trim())
      .filter((field) => {
        const value = Number(options[field.name]);
        return (
          !Number.isInteger(value) ||
          value < (field.minimum ?? 1) ||
          value > (field.maximum ?? 65535)
        );
      })
      .map((field) => field.name)
  );
  function chooseProfile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    profile = input.files?.[0] ?? null;
    if (!profile) supportFiles = [];
  }

  function chooseSupportFiles(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    supportFiles = Array.from(input.files ?? []);
  }

  function driverConfig(): Record<string, string | number | boolean | null> {
    if (driver.needs_profile) {
      return { ...vpn.driver_config };
    }
    const config: Record<string, string | number> = {};
    // The Fortinet certificate pin is internal connection state. It is learned or
    // explicitly confirmed through the dedicated trust flow, never edited as an
    // ordinary gateway field. Preserve it while the operator changes other options.
    const trustedCertificate = vpn.driver_config.trusted_cert;
    if (driver.kind === 'fortinet' && typeof trustedCertificate === 'string') {
      config.trusted_cert = trustedCertificate;
    }
    for (const field of fields) {
      const value = (options[field.name] ?? '').trim();
      if (!value) continue;
      config[field.name] = field.kind === 'number' ? Number(value) : value;
    }
    return config;
  }

  async function save(event: Event) {
    event.preventDefault();
    if (
      saving ||
      !validName ||
      !validCredentials ||
      !validProfileReplacement ||
      missingRequired.length ||
      invalidNumbers.length
    ) return;
    saving = true;
    error = '';
    try {
      await client.updateVpnConfiguration(vpn.id, {
        name,
        authentication,
        driverConfig: driverConfig(),
        credentials,
        username: credentials === 'replace' ? username : '',
        password: credentials === 'replace' ? password : '',
        profile,
        supportFiles
      });
      password = '';
      await onsaved();
    } catch (reason) {
      error = userFacingError(reason, t('connection_settings_save_failed'));
    } finally {
      saving = false;
    }
  }
</script>

<svelte:window
  onkeydown={(event) => {
    if (event.key === 'Escape' && !saving) onclose();
  }}
/>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="settings-title">
    <header>
      <div>
        <h2 id="settings-title">{t('connection_settings_title', { name: vpn.name })}</h2>
        <p>{t('connection_settings_description')}</p>
      </div>
      <button class="icon-button" aria-label={t('connection_settings_close')} disabled={saving} onclick={onclose}><X size={16} /></button>
    </header>

    <form onsubmit={save}>
      <div class="identity-grid">
        <label>
          {t('wizard_identifier')}
          <input
            bind:value={name}
            autocomplete="off"
            disabled={saving}
            maxlength="63"
            placeholder="customer-a"
          />
          <small>{t('connection_settings_identifier_help')}</small>
        </label>
        <div class="read-only-field">
          <span>{t('wizard_driver')}</span>
          <strong>{driver.label}</strong>
          <small>{t('connection_settings_driver_help')}</small>
        </div>
        {#if name && !validName}<p class="error wide">{t('wizard_identifier_error')}</p>{/if}
      </div>

      {#if driver.needs_profile}
        <fieldset>
          <legend>{t('connection_settings_imported_profile')}</legend>
          <div class="read-only-field">
            <span>{t('connection_settings_current_profile')}</span>
            <code>{vpn.profile_name ?? t('status_missing')}</code>
            <small>{t('connection_settings_profile_name_help')}</small>
          </div>
          <label class="file-field">
            {t('connection_settings_replacement_profile')} <span>({t('common_optional')})</span>
            <input type="file" accept={profileAccept(driver)} onchange={chooseProfile} disabled={saving} />
            <span class="picker">{profile?.name ?? t('connection_settings_keep_profile')}</span>
            <small>{t('connection_settings_replace_profile_help')}</small>
          </label>
          <label class="file-field support-files">
            {t('connection_settings_replacement_support')} <span>({t('common_optional')})</span>
            <input type="file" multiple onchange={chooseSupportFiles} disabled={saving || !profile} />
            <span class="picker">
              {supportFiles.length
                ? t('wizard_support_selected', { count: formatNumber(supportFiles.length) })
                : profile
                  ? t('connection_settings_add_referenced')
                  : t('connection_settings_choose_replacement')}
            </span>
            <small>{t('connection_settings_support_help')}</small>
          </label>
        </fieldset>
      {/if}

      <label>
        {t('wizard_sign_in_method')}
        <select bind:value={authentication} disabled={saving}>
          {#each driver.auth_methods as method (method)}
            <option value={method}>{authLabel(method)}</option>
          {/each}
        </select>
        <small>
          {isBrowserSignIn(authentication)
            ? t('connection_settings_browser_help')
            : t('connection_settings_method_help')}
        </small>
      </label>

      {#each fields as field (field.name)}
        <label>
          {field.label} {#if !field.required}<span>({t('common_optional')})</span>{/if}
          <input
            type={field.kind === 'number' ? 'number' : 'text'}
            placeholder={field.placeholder ?? ''}
            bind:value={options[field.name]}
            autocomplete="off"
            disabled={saving}
            min={field.kind === 'number' ? (field.minimum ?? 1) : undefined}
            max={field.kind === 'number' ? (field.maximum ?? 65535) : undefined}
            step={field.kind === 'number' ? 1 : undefined}
          />
          <small>{field.hint}</small>
        </label>
      {/each}

      {#if showStoredCredentials}
        <fieldset>
          <legend>{t('connection_settings_stored_credentials')}</legend>
          <label>
            {t('connection_settings_credential_action')}
            <select bind:value={credentials} disabled={saving}>
              <option value="keep">
                {vpn.credentials_configured ? t('connection_settings_keep_credentials') : t('connection_settings_keep_empty')}
              </option>
              {#if supportsStoredCredentials}
                <option value="replace">
                  {vpn.credentials_configured ? t('connection_settings_replace_credentials') : t('connection_settings_store_credentials')}
                </option>
              {/if}
              {#if vpn.credentials_configured}
                <option value="remove">{t('connection_settings_remove_credentials')}</option>
              {/if}
            </select>
            <small>{t('connection_settings_credentials_help')}</small>
          </label>
          {#if credentials === 'replace'}
            <label>
              {t('auth_field_username')}
              <input bind:value={username} autocomplete="username" disabled={saving} maxlength="1024" />
            </label>
            <label>
              {t('auth_field_password')}
              <input type="password" bind:value={password} autocomplete="new-password" disabled={saving} maxlength="1024" />
            </label>
            {#if !validCredentials}
              <p class="error">{t('connection_settings_credentials_error')}</p>
            {/if}
          {/if}
        </fieldset>
      {/if}

      {#if missingRequired.length}
        <p class="error">{t('wizard_fill_fields', { fields: formatList(missingRequired) })}</p>
      {/if}
      {#if invalidNumbers.length}
        <p class="error">{t('connection_settings_number_error', { fields: formatList(invalidNumbers) })}</p>
      {/if}
      {#if !validProfileReplacement}
        <p class="error">{t('connection_settings_replacement_required')}</p>
      {/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </form>

    <footer>
      <button class="button secondary" disabled={saving} onclick={onclose}>{t('common_cancel')}</button>
      <button class="button" disabled={saving || !validName || !validCredentials || !validProfileReplacement || missingRequired.length > 0 || invalidNumbers.length > 0} onclick={save}>
        {t('route_save_changes')}
      </button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 38; display: grid; place-items: center; padding: 1.75rem; background: rgba(24, 26, 29, 0.36); backdrop-filter: blur(4px); }
  .dialog { display: flex; width: min(38.75rem, 100%); max-height: calc(100vh - 3.5rem); flex-direction: column; overflow: hidden; border: 0; border-radius: 14px; background: var(--card); box-shadow: var(--dialog-shadow); }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; padding: 1.625rem 1.75rem 1.125rem; }
  header p { margin: 0.5rem 0 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; }
  h2 { font-size: 1.5rem; line-height: 2rem; font-weight: 500; }
  form { display: grid; gap: 1.125rem; padding: 0 1.75rem 1.5rem; overflow-y: auto; }
  .identity-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.875rem; }
  .wide { grid-column: 1 / -1; }
  label { display: grid; align-content: start; gap: 0.5rem; color: var(--ink2); font-size: 0.81rem; font-weight: 400; }
  label span { font-weight: 400; }
  .read-only-field { display: grid; align-content: start; gap: 0.5rem; }
  .read-only-field > span, legend { color: var(--ink2); font-size: 0.81rem; font-weight: 400; }
  .read-only-field strong, .read-only-field code { min-height: 2.625rem; padding: 0.72rem 0.8rem; border: 1px solid var(--line); border-radius: 10px; color: var(--ink3); background: var(--sunk); font-size: 0.82rem; font-weight: 400; }
  fieldset { display: grid; gap: 0.875rem; margin: 0; padding: 1.125rem 0 0; border: 0; border-top: 1px solid var(--line); }
  legend { padding: 0 0 0.75rem; color: var(--ink); font-size: 0.9rem; font-weight: 500; }
  small { color: var(--ink3); font-size: 0.76rem; font-weight: 400; line-height: 1.45; }
  .file-field input { position: absolute; width: 1px; height: 1px; opacity: 0; }
  .file-field > .picker { display: grid; min-height: 4.5rem; place-items: center; padding: 0.8rem; border: 1px dashed var(--line2); border-radius: 10px; color: var(--acc); background: var(--sunk); text-align: center; cursor: pointer; }
  .file-field input:disabled + .picker { cursor: not-allowed; opacity: 0.45; }
  .support-files > .picker { min-height: 3.5rem; }
  .error { margin: 0; color: var(--danger); font-size: 0.78rem; }
  footer { display: flex; justify-content: flex-end; gap: 0.625rem; padding: 1rem 1.75rem; border-top: 1px solid var(--line); }
  footer .button.secondary { border-color: transparent; background: transparent; }
  @media (max-width: 600px) { .scrim { padding: 0.75rem; } .dialog { max-height: calc(100vh - 1.5rem); } .identity-grid { grid-template-columns: 1fr; } .wide { grid-column: auto; } header, footer { padding-inline: 1.25rem; } form { padding-inline: 1.25rem; } }
</style>

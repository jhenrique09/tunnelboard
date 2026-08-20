<script lang="ts">
  import { untrack } from 'svelte';
  import { VpnHubClient } from '$lib/api/client';
  import type {
    AuthMethod,
    CredentialUpdate,
    DriverInfo,
    VpnSummary
  } from '$lib/api/types';
  import {
    authLabel,
    certificateDigest,
    gatewayFields,
    isBrowserSignIn,
    profileAccept
  } from '$lib/vpnTypes';

  let {
    vpn,
    driver,
    client,
    suggestedFingerprint = null,
    onclose,
    onsaved
  }: {
    vpn: VpnSummary;
    driver: DriverInfo;
    client: VpnHubClient;
    suggestedFingerprint?: string | null;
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
  let fingerprintVerified = $state(false);
  let credentials = $state<CredentialUpdate>('keep');
  let username = $state('');
  let password = $state('');
  let profile = $state<File | null>(null);
  let supportFiles = $state<File[]>([]);

  const fields = $derived(gatewayFields(driver, authentication));
  const supportsStoredCredentials = $derived(
    driver.auth_methods.includes('password') || driver.auth_methods.includes('otp')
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
  const suggestedDigest = $derived(
    suggestedFingerprint ? certificateDigest(suggestedFingerprint) : null
  );
  const suggestionApplied = $derived(
    suggestedDigest !== null && options.trusted_cert === suggestedDigest
  );

  function useVerifiedFingerprint() {
    if (!fingerprintVerified || !suggestedDigest) return;
    options = { ...options, trusted_cert: suggestedDigest };
  }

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
      error = reason instanceof Error ? reason.message : 'Could not save the connection.';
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
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="settings-title">
    <header>
      <div>
        <p class="eyebrow">{driver.label}</p>
        <h2 id="settings-title">Edit connection</h2>
      </div>
      <button class="close" aria-label="Close" disabled={saving} onclick={onclose}>×</button>
    </header>

    <form onsubmit={save}>
      {#if suggestedFingerprint}
        <section class="certificate-review" aria-labelledby="certificate-review-title">
          <p class="eyebrow">Gateway identity</p>
          <h3 id="certificate-review-title">Confirm the gateway certificate change</h3>
          <p>
            This gateway previously used another certificate. VPN Hub will keep the saved
            fingerprint until you explicitly approve this replacement.
          </p>
          <code>{suggestedFingerprint}</code>
          <label class="verification">
            <input type="checkbox" bind:checked={fingerprintVerified} disabled={saving} />
            I recognize this gateway and want to replace its saved fingerprint.
          </label>
          <button
            class="button secondary"
            type="button"
            disabled={saving || !fingerprintVerified || suggestionApplied}
            onclick={useVerifiedFingerprint}
          >{suggestionApplied ? 'Fingerprint ready to save' : 'Use new fingerprint'}</button>
        </section>
      {/if}

      <label>
        Connection identifier
        <input
          bind:value={name}
          autocomplete="off"
          disabled={saving}
          maxlength="63"
          placeholder="company-vpn"
        />
        <small>
          Lowercase letters, numbers and hyphens. Renaming preserves the SOCKS port and
          routes, and renames the managed profile file when one exists.
        </small>
      </label>
      {#if name && !validName}
        <p class="error">Use a safe identifier such as company-vpn.</p>
      {/if}

      <div class="read-only-field">
        <span>Connection driver</span>
        <strong>{driver.label}</strong>
        <small>The driver cannot be changed because it determines the profile format and container image.</small>
      </div>

      {#if driver.needs_profile}
        <fieldset>
          <legend>Imported profile</legend>
          <div class="read-only-field">
            <span>Current profile</span>
            <code>{vpn.profile_name ?? 'Missing'}</code>
            <small>The managed filename follows the connection identifier when you rename it.</small>
          </div>
          <label class="file-field">
            Replacement profile <span>(optional)</span>
            <input type="file" accept={profileAccept(driver)} onchange={chooseProfile} disabled={saving} />
            <span class="picker">{profile?.name ?? 'Keep the current profile and support bundle'}</span>
            <small>Selecting a new profile replaces the complete imported bundle atomically.</small>
          </label>
          <label class="file-field support-files">
            Replacement certificates and keys <span>(optional)</span>
            <input type="file" multiple onchange={chooseSupportFiles} disabled={saving || !profile} />
            <span class="picker">
              {supportFiles.length
                ? `${supportFiles.length} support file${supportFiles.length === 1 ? '' : 's'} selected`
                : profile
                  ? 'Add files referenced by the replacement profile'
                  : 'Choose a replacement profile first'}
            </span>
            <small>Choose every relative file referenced by the new profile. Up to 32 files.</small>
          </label>
        </fieldset>
      {/if}

      <label>
        How you sign in
        <select bind:value={authentication} disabled={saving}>
          {#each driver.auth_methods as method (method)}
            <option value={method}>{authLabel(method)}</option>
          {/each}
        </select>
        <small>
          {isBrowserSignIn(authentication)
            ? 'The gateway opens its sign-in page in your browser when this connection starts.'
            : 'The driver asks for the credentials required by this method.'}
        </small>
      </label>

      {#each fields as field (field.name)}
        <label>
          {field.label} {#if !field.required}<span>(optional)</span>{/if}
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

      {#if supportsStoredCredentials || vpn.credentials_configured}
        <fieldset>
          <legend>Stored credentials</legend>
          <label>
            Credential action
            <select bind:value={credentials} disabled={saving}>
              <option value="keep">
                {vpn.credentials_configured ? 'Keep current credentials' : 'Keep without stored credentials'}
              </option>
              {#if supportsStoredCredentials}
                <option value="replace">
                  {vpn.credentials_configured ? 'Replace credentials' : 'Store credentials'}
                </option>
              {/if}
              {#if vpn.credentials_configured}
                <option value="remove">Remove stored credentials</option>
              {/if}
            </select>
            <small>Stored values are never displayed. They are used only when the driver requests them.</small>
          </label>
          {#if credentials === 'replace'}
            <label>
              Username
              <input bind:value={username} autocomplete="username" disabled={saving} maxlength="1024" />
            </label>
            <label>
              Password
              <input type="password" bind:value={password} autocomplete="new-password" disabled={saving} maxlength="1024" />
            </label>
            {#if !validCredentials}
              <p class="error">Fill in both username and password.</p>
            {/if}
          {/if}
        </fieldset>
      {/if}

      {#if missingRequired.length}
        <p class="error">Fill in: {missingRequired.join(', ')}.</p>
      {/if}
      {#if invalidNumbers.length}
        <p class="error">Use whole numbers within the displayed limits for: {invalidNumbers.join(', ')}.</p>
      {/if}
      {#if !validProfileReplacement}
        <p class="error">Choose a replacement profile before selecting support files.</p>
      {/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      <p class="notice">
        Saving preserves routes and the allocated SOCKS port. The stopped container is removed
        so the next Start recreates it with this configuration.
      </p>
    </form>

    <footer>
      <button class="button secondary" disabled={saving} onclick={onclose}>Cancel</button>
      <button class="button" disabled={saving || !validName || !validCredentials || !validProfileReplacement || missingRequired.length > 0 || invalidNumbers.length > 0} onclick={save}>
        Save changes
      </button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 38; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); }
  .dialog { width: min(35rem, 100%); max-height: calc(100vh - 2rem); overflow: auto; border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { padding: 1.1rem 1.35rem; }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.9rem; border-bottom: 1px solid var(--line); }
  h2 { margin: 0.15rem 0 0; font-size: 1.05rem; }
  .close { padding: 0 0.35rem; border: 0; background: none; color: var(--muted); font-size: 1.35rem; line-height: 1; cursor: pointer; }
  form { display: grid; gap: 1rem; padding: 1.35rem; }
  .certificate-review { display: grid; gap: 0.7rem; padding: 1rem; border: 1px solid rgba(255, 183, 77, 0.45); background: rgba(255, 183, 77, 0.06); }
  .certificate-review h3, .certificate-review p { margin: 0; }
  .certificate-review h3 { font-size: 0.92rem; }
  .certificate-review p:not(.eyebrow) { color: var(--muted); font-size: 0.74rem; line-height: 1.5; }
  .certificate-review code { overflow-wrap: anywhere; color: var(--amber); font-size: 0.7rem; }
  .certificate-review .verification { grid-template-columns: auto 1fr; align-items: start; }
  .certificate-review .verification input { margin-top: 0.15rem; }
  .certificate-review .button { justify-self: start; }
  label { display: grid; gap: 0.4rem; color: var(--muted); font-size: 0.74rem; font-weight: 750; }
  label span { font-weight: 400; }
  .read-only-field { display: grid; gap: 0.4rem; padding: 0.8rem; border: 1px solid var(--line); }
  .read-only-field > span, legend { color: var(--muted); font-size: 0.74rem; font-weight: 750; }
  .read-only-field strong { font-size: 0.82rem; }
  .read-only-field code { color: var(--text); font-size: 0.75rem; }
  fieldset { display: grid; gap: 0.85rem; margin: 0; padding: 1rem; border: 1px solid var(--line); }
  legend { padding: 0 0.35rem; }
  small { color: #60727e; font-size: 0.7rem; font-weight: 400; line-height: 1.45; }
  .file-field input { position: absolute; width: 1px; height: 1px; opacity: 0; }
  .file-field > .picker { display: grid; min-height: 4.5rem; place-items: center; padding: 0.8rem; border: 1px dashed var(--line-strong); color: var(--blue); background: rgba(89, 169, 255, 0.04); text-align: center; cursor: pointer; }
  .file-field input:disabled + .picker { cursor: not-allowed; opacity: 0.45; }
  .support-files > .picker { min-height: 3.5rem; }
  .notice { margin: 0; padding: 0.8rem; border: 1px solid var(--line); color: var(--muted); font-size: 0.72rem; line-height: 1.5; }
  .error { margin: 0; color: var(--coral); font-size: 0.76rem; }
  footer { display: flex; justify-content: flex-end; gap: 0.6rem; border-top: 1px solid var(--line); }
</style>

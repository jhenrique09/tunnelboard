<script lang="ts">
  import { onDestroy } from 'svelte';
  import { VpnHubClient } from '$lib/api/client';
  import type { OperationRecord } from '$lib/api/types';
  import { profileAccept, typeLabel } from '$lib/vpnTypes';
  import ComposeLogsDialog from './ComposeLogsDialog.svelte';

  let {
    client,
    supportedTypes = ['openvpn'],
    onclose,
    oncreated
  }: {
    client: VpnHubClient;
    supportedTypes?: string[];
    onclose: () => void;
    oncreated: () => void;
  } = $props();

  let step = $state(1);
  // supportedTypes arrives from the API after the first render, so the effective
  // type follows it until the operator picks one that the backend still offers.
  let chosenType = $state('');
  const vpnType = $derived(
    supportedTypes.includes(chosenType) ? chosenType : (supportedTypes[0] ?? 'openvpn')
  );
  let name = $state('');
  let profile = $state<File | null>(null);
  let supportFiles = $state<File[]>([]);
  let username = $state('');
  let password = $state('');
  let operation = $state<OperationRecord | null>(null);
  let error = $state('');
  let submitting = $state(false);
  let showLogs = $state(false);
  let reachedConnectionTest = false;
  let active = true;

  onDestroy(() => {
    active = false;
  });

  const validName = $derived(/^[a-z][a-z0-9-]{0,62}$/.test(name));
  const validCredentials = $derived((username.length === 0) === (password.length === 0));

  function chooseProfile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    profile = input.files?.[0] ?? null;
  }

  function chooseSupportFiles(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    supportFiles = Array.from(input.files ?? []);
  }

  function close() {
    password = '';
    onclose();
  }

  async function waitForOperation(id: string) {
    while (active) {
      const nextOperation = await client.operation(id);
      if (!active) return;
      operation = nextOperation;
      if (operation.step === 'testing_connection') reachedConnectionTest = true;
      if (operation.status === 'succeeded') {
        password = '';
        oncreated();
        return;
      }
      if (operation.status === 'failed') {
        error = operation.error ?? 'The connection could not be established.';
        password = '';
        if (reachedConnectionTest) showLogs = true;
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1200));
    }
  }

  async function createVpn() {
    if (!profile || !validName || !validCredentials) return;
    submitting = true;
    error = '';
    try {
      operation = await client.createVpn({
        name,
        profile,
        supportFiles,
        username,
        password
      });
      reachedConnectionTest = false;
      step = 4;
      await waitForOperation(operation.id);
    } catch (reason) {
      error = reason instanceof Error ? reason.message : 'Could not create this VPN.';
      password = '';
    } finally {
      submitting = false;
    }
  }
</script>

<div class="scrim" role="presentation" onclick={(event) => event.target === event.currentTarget && !submitting && close()}>
  <div class="wizard" role="dialog" aria-modal="true" aria-labelledby="wizard-title">
    <header>
      <div>
        <p class="eyebrow">Local connection setup</p>
        <h2 id="wizard-title">Add connection</h2>
      </div>
      <button class="icon-button" aria-label="Close connection setup" disabled={submitting} onclick={close}>×</button>
    </header>

    <ol aria-label="Setup progress">
      <li class:active={step >= 1}><span>1</span> Identify</li>
      <li class:active={step >= 2}><span>2</span> Import</li>
      <li class:active={step >= 3}><span>3</span> Review</li>
      <li class:active={step >= 4}><span>4</span> Connect</li>
    </ol>

    <section>
      {#if step === 1}
        <label>
          Connection type
          <select
            value={vpnType}
            disabled={supportedTypes.length < 2}
            onchange={(event) => (chosenType = event.currentTarget.value)}
          >
            {#each supportedTypes as value (value)}
              <option {value}>{typeLabel(value)}</option>
            {/each}
          </select>
          <small>
            {supportedTypes.length < 2
              ? `${typeLabel(vpnType)} is the only type this build can run. More are planned.`
              : 'Each type brings its own profile format and tunnel driver.'}
          </small>
        </label>
        <label>
          Connection identifier
          <input bind:value={name} autocomplete="off" placeholder="company-vpn" />
          <small>Lowercase letters, numbers and hyphens. This becomes the local container name.</small>
        </label>
        {#if name && !validName}<p class="error">Use a safe identifier such as company-vpn.</p>{/if}
      {:else if step === 2}
        <label class="file-field">
          {typeLabel(vpnType)} profile
          <input type="file" accept={profileAccept(vpnType)} onchange={chooseProfile} />
          <span class="picker">{profile?.name ?? 'Choose one profile file'}</span>
          <small>The complete bundle can use up to 10 MiB.</small>
        </label>
        <label class="file-field support-files">
          Referenced certificates and keys <em>(optional)</em>
          <input type="file" multiple onchange={chooseSupportFiles} />
          <span class="picker">{supportFiles.length ? `${supportFiles.length} support file${supportFiles.length === 1 ? '' : 's'} selected` : 'Add CA, certificate or key files'}</span>
          <small>Select the files referenced by relative name in the profile. Up to 32 support files.</small>
        </label>
        <div class="credential-grid">
          <label>
            VPN username <span>(optional)</span>
            <input bind:value={username} autocomplete="username" />
          </label>
          <label>
            VPN password <span>(optional)</span>
            <input bind:value={password} type="password" autocomplete="new-password" />
          </label>
        </div>
        {#if !validCredentials}<p class="error">Provide both username and password, or leave both empty.</p>{/if}
      {:else if step === 3}
        <div class="review">
          <div><span>Type</span><strong>{typeLabel(vpnType)}</strong></div>
          <div><span>Identifier</span><strong>{name}</strong></div>
          <div><span>Profile</span><strong>{profile?.name}</strong></div>
          <div><span>Support files</span><strong>{supportFiles.length || 'None'}</strong></div>
          <div><span>Credentials</span><strong>{username ? 'Stored locally' : 'Certificate only'}</strong></div>
        </div>
        <div class="notice">
          Profile and credentials never leave this machine. The password is not shown again.
        </div>
      {:else}
        <div class="operation" class:failed={operation?.status === 'failed'}>
          <div class="spinner" class:complete={operation?.status === 'succeeded'}></div>
          <p class="eyebrow">{operation?.status ?? 'queued'}</p>
          <h3>{operation?.message ?? 'Preparing local operation'}</h3>
          <p>{operation?.step?.replaceAll('_', ' ')}</p>
          {#if operation?.status === 'running' || operation?.status === 'queued'}
            <small>VPN Hub is validating files, starting Gluetun and testing local SOCKS.</small>
          {/if}
        </div>
      {/if}
      {#if error}<p class="error error-box" role="alert">{error}</p>{/if}
    </section>

    <footer>
      {#if step < 4}
        <button class="button secondary" disabled={submitting} onclick={step === 1 ? close : () => step--}>
          {step === 1 ? 'Cancel' : 'Back'}
        </button>
        {#if step === 1}
          <button class="button" disabled={!validName} onclick={() => step = 2}>Continue</button>
        {:else if step === 2}
          <button class="button" disabled={!profile || !validCredentials} onclick={() => step = 3}>Review</button>
        {:else}
          <button class="button" disabled={submitting} onclick={createVpn}>Create and connect</button>
        {/if}
      {:else if operation?.status === 'failed'}
        <button class="button secondary" onclick={close}>Close</button>
      {/if}
    </footer>
  </div>
</div>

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
  section { display: grid; min-height: 22rem; align-content: center; gap: 1.2rem; padding: 2rem 2.2rem; }
  label { display: grid; gap: 0.5rem; color: var(--muted); font-size: 0.76rem; font-weight: 750; }
  label > span { font-weight: 400; }
  label small { color: #60727e; font-weight: 400; line-height: 1.45; }
  .file-field input { position: absolute; width: 1px; height: 1px; opacity: 0; }
  .file-field em { color: #60727e; font-style: normal; font-weight: 400; }
  .file-field > .picker { display: grid; min-height: 6rem; place-items: center; border: 1px dashed var(--line-strong); color: var(--blue); background: rgba(89, 169, 255, 0.04); cursor: pointer; }
  .support-files > .picker { min-height: 3.6rem; }
  .credential-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.8rem; }
  .review { display: grid; grid-template-columns: 1fr 1fr; border: 1px solid var(--line); }
  .review div { padding: 1rem; border-right: 1px solid var(--line); border-bottom: 1px solid var(--line); }
  .review div:nth-child(2n) { border-right: 0; }
  .review div:nth-child(n+5) { border-bottom: 0; }
  .review span, .review strong { display: block; }
  .review span { color: var(--muted); font-size: 0.68rem; }
  .review strong { margin-top: 0.35rem; font-size: 0.86rem; overflow-wrap: anywhere; }
  .notice { padding: 0.9rem; border-left: 2px solid var(--mint); color: var(--muted); background: rgba(73, 229, 180, 0.05); font-size: 0.76rem; }
  .operation { display: grid; place-items: center; text-align: center; }
  .operation h3 { margin-top: 0.4rem; }
  .operation > p:not(.eyebrow), .operation small { margin: 0.55rem 0 0; color: var(--muted); text-transform: capitalize; }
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
    .review div:nth-child(n+3) { border-bottom: 1px solid var(--line); }
    .review div:last-child { border-bottom: 0; }
  }
</style>

<script lang="ts">
  import type { PrerequisiteReport } from '$lib/api/types';
  import StatusBadge from './StatusBadge.svelte';

  let {
    report,
    busy,
    oncheck,
    oninstall,
    onsetup,
    onstop,
    onuninstall,
    onlogs
  }: {
    report: PrerequisiteReport;
    busy: boolean;
    oncheck: (deep: boolean) => void;
    oninstall: (version: string) => void;
    onsetup: () => void;
    onstop: () => void;
    onuninstall: () => void;
    onlogs: () => void;
  } = $props();

  const singBoxBinary = $derived(report.checks.find((check) => check.id === 'sing_box_binary'));
  const singBoxService = $derived(report.checks.find((check) => check.id === 'sing_box_service'));
  const helperRuntime = $derived(report.checks.find((check) => check.id === 'macos_helper_runtime'));
  const regularChecks = $derived(
    report.checks.filter((check) => !['sing_box_binary', 'sing_box_service'].includes(check.id))
  );
  const serviceState = $derived.by(() => {
    const reported = singBoxService?.details.service_state;
    if (
      reported === 'running' ||
      reported === 'not_configured' ||
      reported === 'stopped' ||
      reported === 'failed' ||
      reported === 'outdated'
    ) {
      return reported;
    }
    if (singBoxService?.status === 'ready') return 'running';
    if (singBoxService?.status === 'incompatible') return 'failed';
    return 'not_configured';
  });
  // 'not_configured' is the one state with nothing installed to tear down.
  const helperInstalled = $derived(
    report.platform === 'Darwin' && serviceState !== 'not_configured'
  );
  const installedHelperVersion = $derived(singBoxService?.details.helper_version);
  const expectedHelperVersion = $derived(singBoxService?.details.expected_helper_version);
  const serviceBadgeStatus = $derived(
    serviceState === 'running'
      ? 'ready'
      : serviceState === 'stopped' || serviceState === 'outdated'
        ? 'warning'
        : serviceState === 'failed'
          ? 'failed'
          : 'missing'
  );
  const serviceLabel = $derived(
    serviceState === 'running'
      ? 'Running'
      : serviceState === 'stopped'
        ? 'Stopped'
        : serviceState === 'failed'
          ? 'Failed'
          : serviceState === 'outdated'
            ? 'Update required'
            : 'Not configured'
  );
</script>

<section class="prerequisites" aria-labelledby="prerequisite-title">
  <div class="section-heading">
    <div>
      <p class="eyebrow">Host readiness</p>
      <h2 id="prerequisite-title">Prerequisites</h2>
      <p>{report.platform} · {report.architecture}</p>
    </div>
    <div class="actions">
      <button class="button secondary" disabled={busy} onclick={() => oncheck(false)}>Check again</button>
      <button class="button" disabled={busy} onclick={() => oncheck(true)}>Run deep probe</button>
    </div>
  </div>

  <article class="sing-box-service">
    <div class="service-copy">
      <StatusBadge status={serviceBadgeStatus} label={serviceLabel} />
      <h3>Sing-box Service</h3>
      <p>Native host routing managed by VPN Hub.</p>
    </div>
    <div class="service-facts">
      <div>
        <small>Binary</small>
        <strong>
          {singBoxBinary?.status === 'ready' && singBoxBinary.detected_version
            ? `Version ${singBoxBinary.detected_version} installed`
            : (singBoxBinary?.message ?? 'Not checked')}
        </strong>
      </div>
      <div>
        <small>Native service</small>
        <strong>{singBoxService?.message ?? 'Not checked'}</strong>
      </div>
      {#if serviceState === 'outdated'}
        <div class="outdated-helper">
          <small>Helper version</small>
          <strong>
            {String(installedHelperVersion ?? 'unknown')} installed · {String(
              expectedHelperVersion ?? 'unknown'
            )} required
          </strong>
        </div>
      {/if}
      {#if (serviceState === 'failed' || serviceState === 'stopped') && singBoxService?.details.last_error}
        <div class="last-error">
          <small>Latest error</small>
          <strong>{String(singBoxService.details.last_error)}</strong>
        </div>
      {/if}
      {#if singBoxService?.details.config}
        <div>
          <small>Configuration</small>
          <strong>{String(singBoxService.details.config)}</strong>
        </div>
      {/if}
    </div>
    <div class="service-action">
      {#if singBoxBinary?.status === 'ready'}
        <button class="button secondary logs" disabled={busy} onclick={onlogs}>View service logs</button>
      {/if}
      {#if singBoxBinary && singBoxBinary.status !== 'ready' && singBoxBinary.expected_version}
        <button class="button install" disabled={busy} onclick={() => oninstall(singBoxBinary.expected_version ?? '')}>
          Install sing-box {singBoxBinary.expected_version}
        </button>
      {:else if singBoxBinary?.status === 'ready' && serviceState !== 'running' && report.platform === 'Darwin'}
        <span class="next-step">Next step</span>
        <button
          class="button install"
          disabled={busy || helperRuntime?.status !== 'ready'}
          title={helperRuntime?.status !== 'ready' ? (helperRuntime?.remediation ?? undefined) : undefined}
          onclick={onsetup}
        >
          {serviceState === 'outdated'
            ? 'Update routing helper'
            : serviceState === 'failed'
              ? 'Repair routing helper'
              : 'Set up routing service'}
        </button>
        <small class="helper-explanation">
          {#if serviceState === 'outdated'}
            The installed helper speaks an older protocol than this VPN Hub build, so
            routing stays inactive until it is replaced. Updating reinstalls it after a
            system administrator prompt and keeps your current routes.
          {:else}
            macOS requires elevated permission to create the TUN interface. VPN Hub installs a restricted helper after a system administrator prompt; the web API remains unprivileged and never receives or stores your password.
          {/if}
        </small>
      {:else if singBoxBinary?.status === 'ready' && singBoxService?.remediation && serviceState !== 'running'}
        <span class="next-step">Next step</span>
        <small>{singBoxService.remediation}</small>
      {:else if serviceState === 'running'}
        <small class="active-copy">The native routing service is active.</small>
      {/if}
      {#if helperInstalled}
        <div class="service-teardown">
          {#if serviceState === 'running'}
            <button class="button secondary" disabled={busy} onclick={onstop}>
              Stop routing service
            </button>
          {/if}
          <button class="button danger" disabled={busy} onclick={onuninstall}>
            Remove routing helper
          </button>
          <small class="helper-explanation">
            Stopping keeps the helper installed and leaves routes ready to activate
            again. Removing needs an administrator prompt and deletes the helper, its
            sing-box copy, its logs, and the /etc/resolver entries it created.
          </small>
        </div>
      {/if}
    </div>
  </article>

  <div class="check-grid">
    {#each regularChecks as check (check.id)}
      <article>
        <StatusBadge status={check.status} />
        <h3>{check.id.replaceAll('_', ' ')}</h3>
        <p>{check.message}</p>
        {#if check.remediation && check.status !== 'ready'}
          <small>{check.remediation}</small>
        {/if}
      </article>
    {/each}
  </div>
</section>

<style>
  .prerequisites { display: grid; gap: 1.25rem; }
  .section-heading { display: flex; align-items: end; justify-content: space-between; gap: 1rem; }
  .section-heading p:not(.eyebrow) { margin: 0.4rem 0 0; color: var(--muted); }
  .actions { display: flex; gap: 0.65rem; flex-wrap: wrap; }
  .install { border-color: var(--blue); color: #03101c; background: var(--blue); }
  .sing-box-service { min-height: 0; display: grid; grid-template-columns: 0.8fr 2fr auto; gap: 1.5rem; align-items: center; border: 1px solid var(--line); padding: 1.25rem; background: rgba(11, 19, 27, 0.8); }
  .service-copy h3 { margin-top: 0.75rem; font-size: 1.05rem; text-transform: none; }
  .service-copy p { color: var(--muted); }
  .service-facts { display: grid; gap: 0.75rem; }
  .service-facts div { display: grid; gap: 0.25rem; }
  .service-facts small { margin: 0; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }
  .service-facts strong { font-size: 0.8rem; line-height: 1.4; overflow-wrap: anywhere; }
  .service-action { display: grid; justify-items: end; gap: 0.6rem; max-width: 18rem; }
  .service-action small { margin: 0; text-align: right; }
  .last-error strong { color: var(--coral); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .outdated-helper strong { color: var(--amber); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .logs { min-height: 2rem; padding: 0.35rem 0.65rem; }
  .next-step { color: var(--amber); font-size: 0.62rem; font-weight: 800; letter-spacing: 0.1em; text-transform: uppercase; }
  .active-copy { color: var(--mint); }
  .helper-explanation { max-width: 25rem; }
  .service-teardown {
    display: grid;
    justify-items: end;
    gap: 0.6rem;
    padding-top: 0.6rem;
    border-top: 1px solid var(--line);
    width: 100%;
  }
  .check-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border: 1px solid var(--line); }
  article { min-height: 9.5rem; padding: 1.1rem; border-right: 1px solid var(--line); border-bottom: 1px solid var(--line); background: rgba(11, 19, 27, 0.6); }
  article:nth-child(3n) { border-right: 0; }
  h3 { margin: 1rem 0 0.35rem; font-size: 0.92rem; text-transform: capitalize; }
  article p { margin: 0; color: var(--text); font-size: 0.82rem; line-height: 1.45; }
  small { display: block; margin-top: 0.65rem; color: var(--muted); line-height: 1.4; }
  @media (max-width: 850px) {
    .sing-box-service { grid-template-columns: 1fr; align-items: start; }
    .service-action { justify-items: start; max-width: none; }
    .service-action small { text-align: left; }
    .service-teardown { justify-items: start; }
    .check-grid { grid-template-columns: 1fr; }
    article, article:nth-child(3n) { border-right: 0; }
    .section-heading { align-items: start; flex-direction: column; }
  }
</style>

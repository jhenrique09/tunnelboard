<script lang="ts">
  import { ArrowLeftRight, ChevronRight } from '@lucide/svelte';
  import type { CheckResult, PrerequisiteReport, VpnRouteOverlap } from '$lib/api/types';
  import { helperUpdateCopy } from '$lib/vpnTypes';
  import StatusBadge from './StatusBadge.svelte';

  let {
    report, busy, oncheck, oninstall, onsetup, onstop, onuninstall, onlogs, onoverlaps
  }: {
    report: PrerequisiteReport;
    busy: boolean;
    oncheck: () => void;
    oninstall: (version: string) => void;
    onsetup: () => void;
    onstop: () => void;
    onuninstall: () => void;
    onlogs: () => void;
    onoverlaps: () => void;
  } = $props();

  const hiddenCheckIds = new Set([
    'platform', 'python', 'local_storage', 'disk_space',
    'configuration', 'local_ports', 'sing_box_binary', 'sing_box_service'
  ]);
  const singBoxBinary = $derived(report.checks.find((check) => check.id === 'sing_box_binary'));
  const singBoxService = $derived(report.checks.find((check) => check.id === 'sing_box_service'));
  const helperRuntime = $derived(report.checks.find((check) => check.id === 'macos_helper_runtime'));
  const visibleChecks = $derived(report.checks.filter((check) =>
    !hiddenCheckIds.has(check.id) &&
    (check.id !== 'macos_helper_runtime' ||
      (report.platform === 'Darwin' && check.status !== 'ready')) &&
    (check.id !== 'credential_vault' || check.status !== 'ready')
  ));
  const routeOverlaps = $derived.by(() => {
    const reported = report.checks.find((check) => check.id === 'vpn_route_networks')?.details.overlaps;
    if (!Array.isArray(reported)) return [];
    return reported.filter((item): item is VpnRouteOverlap =>
      typeof item === 'object' && item !== null &&
      typeof item.client === 'string' &&
      typeof item.route === 'string' &&
      typeof item.local_network === 'string'
    );
  });
  const overlappingConnections = $derived([...new Set(routeOverlaps.map((overlap) => overlap.client))]);
  const serviceState = $derived.by(() => {
    const reported = singBoxService?.details.service_state;
    if (reported === 'running' || reported === 'not_configured' || reported === 'stopped' || reported === 'failed' || reported === 'outdated') return reported;
    if (singBoxService?.status === 'ready') return 'running';
    if (singBoxService?.status === 'incompatible') return 'failed';
    return 'not_configured';
  });
  const helperInstalled = $derived(report.platform === 'Darwin' && serviceState !== 'not_configured');
  const installedHelperVersion = $derived(singBoxService?.details.helper_version);
  const expectedHelperVersion = $derived(singBoxService?.details.expected_helper_version);
  const serviceBadgeStatus = $derived(
    serviceState === 'running' ? 'ready' :
    serviceState === 'stopped' || serviceState === 'outdated' ? 'warning' :
    serviceState === 'failed' ? 'failed' : 'missing'
  );
  const serviceLabel = $derived(
    serviceState === 'running' ? 'Running' : serviceState === 'stopped' ? 'Stopped' :
    serviceState === 'failed' ? 'Failed' : serviceState === 'outdated' ? 'Update required' : 'Not configured'
  );

  function checkTitle(check: CheckResult): string {
    const labels: Record<string, string> = {
      container_runtime: 'Container runtime',
      macos_helper_runtime: 'macOS helper runtime',
      tun_network: 'TUN network',
      vpn_route_networks: 'VPN route compatibility'
    };
    return labels[check.id] ?? check.id.replaceAll('_', ' ');
  }
</script>

<section class="system-health" aria-labelledby="system-health-title">
  <div class="section-heading">
    <div>
      <p class="eyebrow">Troubleshooting</p>
      <h2 id="system-health-title">System health</h2>
      <p>Review the local services that TunnelBoard needs to route traffic.</p>
    </div>
    <button class="button secondary" disabled={busy} onclick={oncheck}>Check again</button>
  </div>

  <article class="routing-service">
    <div class="service-overview">
      <div class="service-icon" aria-hidden="true">
        <ArrowLeftRight size={20} />
      </div>
      <div>
        <StatusBadge status={serviceBadgeStatus} label={serviceLabel} />
        <h3>Host routing service</h3>
        <p>Sends each configured destination through its assigned VPN connection.</p>
      </div>
    </div>

    <div class="service-facts">
      <div>
        <small>sing-box</small>
        <strong>{singBoxBinary?.status === 'ready' && singBoxBinary.detected_version ? `Version ${singBoxBinary.detected_version}` : (singBoxBinary?.message ?? 'Not checked')}</strong>
      </div>
      <div>
        <small>Routing status</small>
        <strong>{singBoxService?.message ?? 'Not checked'}</strong>
      </div>
      {#if serviceState === 'outdated'}
        <div class="attention-fact">
          <small>Helper version</small>
          <strong>{helperUpdateCopy(installedHelperVersion, expectedHelperVersion)}</strong>
        </div>
      {/if}
      {#if (serviceState === 'failed' || serviceState === 'stopped') && singBoxService?.details.last_error}
        <div class="error-fact">
          <small>Latest error</small>
          <strong>{String(singBoxService.details.last_error)}</strong>
        </div>
      {/if}
    </div>

    <div class="service-actions">
      <div class="primary-actions">
        {#if singBoxBinary && singBoxBinary.status !== 'ready' && singBoxBinary.expected_version}
          <button class="button" disabled={busy} onclick={() => oninstall(singBoxBinary.expected_version ?? '')}>Install sing-box {singBoxBinary.expected_version}</button>
        {:else if singBoxBinary?.status === 'ready' && serviceState !== 'running' && report.platform === 'Darwin'}
          <button class="button" disabled={busy || helperRuntime?.status !== 'ready'} title={helperRuntime?.status !== 'ready' ? (helperRuntime?.remediation ?? undefined) : undefined} onclick={onsetup}>
            {serviceState === 'outdated' ? 'Update routing helper' : serviceState === 'failed' ? 'Repair routing helper' : 'Set up routing service'}
          </button>
        {:else if singBoxBinary?.status === 'ready' && singBoxService?.remediation && serviceState !== 'running'}
          <p class="remediation">{singBoxService.remediation}</p>
        {:else if serviceState === 'running'}
          <p class="active-copy">Routing is active and ready for your saved destinations.</p>
        {/if}
        {#if singBoxBinary?.status === 'ready'}
          <button class="button secondary compact" disabled={busy} onclick={onlogs}>View logs</button>
        {/if}
      </div>
      {#if helperInstalled}
        <div class="service-management">
          {#if serviceState === 'running'}<button class="text-action" disabled={busy} onclick={onstop}>Stop service</button>{/if}
          <button class="text-action danger" disabled={busy} onclick={onuninstall}>Remove helper</button>
        </div>
      {/if}
    </div>
  </article>

  {#if visibleChecks.length}
    <div class="check-grid">
      {#each visibleChecks as check (check.id)}
        <article class:needs-attention={check.status !== 'ready'}>
          <StatusBadge status={check.status} />
          <h3>{checkTitle(check)}</h3>
          <p>{check.message}</p>
          {#if check.id === 'vpn_route_networks' && routeOverlaps.length}
            <div class="overlap-summary">
              <small>Connections</small>
              <p>{overlappingConnections.map((name) => `“${name}”`).join(', ')}</p>
            </div>
            <button class="review-action" disabled={busy} onclick={onoverlaps}>
              Review overlaps <ChevronRight size={14} />
            </button>
          {:else if check.remediation && check.status !== 'ready'}
            <small>{check.remediation}</small>
          {/if}
        </article>
      {/each}
    </div>
  {/if}
</section>

<style>
  .system-health { display: grid; gap: 1.25rem; }
  .section-heading { display: flex; align-items: end; justify-content: space-between; gap: 1rem; }
  .section-heading p:not(.eyebrow) { max-width: 34rem; margin: 0.45rem 0 0; color: var(--muted); font-size: 0.82rem; }
  .routing-service { display: grid; grid-template-columns: minmax(15rem, .9fr) minmax(16rem, 1.15fr) minmax(14rem, .8fr); gap: 1.5rem; align-items: center; padding: 1.4rem; border: 1px solid rgba(73, 229, 180, .24); background: linear-gradient(135deg, rgba(73, 229, 180, .07), rgba(11, 19, 27, .82) 42%); }
  .service-overview { display: flex; align-items: flex-start; gap: 1rem; }
  .service-icon { display: grid; flex: 0 0 auto; place-items: center; width: 2.8rem; height: 2.8rem; border: 1px solid rgba(73, 229, 180, .35); color: var(--mint); background: rgba(73, 229, 180, .08); }
  .service-overview h3 { margin: .7rem 0 .3rem; font-size: 1.08rem; }
  .service-overview p { margin: 0; color: var(--muted); font-size: .78rem; line-height: 1.5; }
  .service-facts { display: grid; gap: .8rem; padding-inline: 1.5rem; border-inline: 1px solid var(--line); }
  .service-facts div { display: grid; gap: .22rem; }
  .service-facts small { margin: 0; color: var(--muted); font-size: .65rem; text-transform: uppercase; letter-spacing: .08em; }
  .service-facts strong { font-size: .78rem; line-height: 1.45; overflow-wrap: anywhere; }
  .error-fact strong { color: var(--coral); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .attention-fact strong { color: var(--amber); }
  .service-actions { display: grid; gap: .9rem; }
  .primary-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: .55rem; }
  .compact { min-height: 2.35rem; padding: .52rem .75rem; }
  .active-copy, .remediation { width: 100%; margin: 0; color: var(--mint); font-size: .75rem; line-height: 1.45; text-align: right; }
  .remediation { color: var(--amber); }
  .service-management { display: flex; justify-content: flex-end; gap: 1rem; padding-top: .8rem; border-top: 1px solid var(--line); }
  .text-action { padding: 0; border: 0; color: var(--muted); background: transparent; font-size: .7rem; font-weight: 700; }
  .text-action:hover:not(:disabled) { color: var(--text); }
  .text-action.danger { color: var(--coral); }
  .check-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .75rem; }
  .check-grid article { min-height: 9rem; padding: 1.1rem; border: 1px solid var(--line); background: rgba(11, 19, 27, .62); }
  .check-grid article.needs-attention { border-color: rgba(255, 183, 77, .3); }
  .check-grid h3 { margin: .9rem 0 .35rem; font-size: .92rem; }
  .check-grid p { margin: 0; font-size: .8rem; line-height: 1.45; }
  .check-grid small { display: block; margin-top: .65rem; color: var(--muted); font-size: .72rem; line-height: 1.45; }
  .overlap-summary { margin-top: .75rem; padding-top: .7rem; border-top: 1px solid var(--line); }
  .overlap-summary small { margin: 0 0 .25rem; color: var(--amber); font-size: .62rem; font-weight: 750; letter-spacing: .07em; text-transform: uppercase; }
  .overlap-summary p { color: var(--text); font-size: .75rem; overflow-wrap: anywhere; }
  .review-action { display: inline-flex; align-items: center; gap: .25rem; margin-top: .75rem; padding: 0; border: 0; color: var(--mint); background: transparent; font-size: .72rem; font-weight: 750; }
  .review-action:hover:not(:disabled) { color: var(--text); }
  @media (max-width: 980px) {
    .routing-service { grid-template-columns: 1fr 1fr; }
    .service-actions { grid-column: 1 / -1; }
    .primary-actions, .service-management { justify-content: flex-start; }
    .active-copy, .remediation { text-align: left; }
    .service-facts { padding-right: 0; border-right: 0; }
  }
  @media (max-width: 720px) {
    .section-heading { align-items: flex-start; flex-direction: column; }
    .routing-service { grid-template-columns: 1fr; }
    .service-actions { grid-column: auto; }
    .service-facts { padding: 1rem 0; border: 0; border-block: 1px solid var(--line); }
    .check-grid { grid-template-columns: 1fr; }
  }
</style>

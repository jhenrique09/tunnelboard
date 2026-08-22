<script lang="ts">
  import { ArrowLeftRight, ChevronRight } from '@lucide/svelte';
  import type { CheckResult, PrerequisiteReport, VpnRouteOverlap } from '$lib/api/types';
  import { helperUpdateCopy } from '$lib/vpnTypes';
  import StatusBadge from './StatusBadge.svelte';
  import { formatList, formatNumber, t, type MessageId } from '$lib/i18n';

  let {
    report, busy, checking, oncheck, oninstall, onsetup, onstop, onuninstall, onlogs, onoverlaps
  }: {
    report: PrerequisiteReport;
    busy: boolean;
    checking: boolean;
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
  const serviceLabels: Record<string, MessageId> = {
    running: 'prerequisite_running', stopped: 'status_stopped', failed: 'status_failed',
    outdated: 'prerequisite_update_required', not_configured: 'prerequisite_not_configured'
  };
  const serviceLabel = $derived(t(serviceLabels[serviceState] ?? 'status_unknown'));

  function checkTitle(check: CheckResult): string {
    const labels: Record<string, MessageId> = {
      container_runtime: 'prerequisite_container_runtime',
      macos_helper_runtime: 'prerequisite_macos_runtime',
      tun_network: 'prerequisite_tun_network',
      vpn_route_networks: 'prerequisite_route_compatibility'
    };
    return labels[check.id] ? t(labels[check.id]) : check.id.replaceAll('_', ' ');
  }

  function checkMessage(check: CheckResult): string {
    if (check.id === 'container_runtime') {
      return check.status === 'ready'
        ? t('prerequisite_runtime_ready', {
            provider: String(check.details.provider ?? check.details.kind ?? '')
          })
        : t('prerequisite_runtime_unavailable');
    }
    if (check.id === 'macos_helper_runtime') {
      return check.status === 'ready'
        ? t('prerequisite_macos_runtime_ready')
        : t('prerequisite_macos_runtime_missing');
    }
    if (check.id === 'tun_network') {
      return check.status === 'ready'
        ? t('prerequisite_tun_ready')
        : t('prerequisite_tun_conflict');
    }
    if (check.id === 'vpn_route_networks') {
      return routeOverlaps.length
        ? t('prerequisite_routes_overlap', { count: formatNumber(routeOverlaps.length) })
        : t('prerequisite_routes_ready');
    }
    return t('prerequisite_check_state', { state: check.status });
  }

  function checkRemediation(check: CheckResult): string {
    if (check.id === 'container_runtime') return t('prerequisite_runtime_remediation');
    if (check.id === 'macos_helper_runtime') return t('prerequisite_macos_runtime_remediation');
    if (check.id === 'tun_network') return t('prerequisite_tun_remediation');
    if (check.id === 'vpn_route_networks') return t('prerequisite_routes_remediation');
    return t('prerequisite_generic_remediation');
  }

  function singBoxBinaryMessage(): string {
    if (!singBoxBinary) return t('status_not_checked');
    if (singBoxBinary.status === 'ready' && singBoxBinary.detected_version) {
      return t('prerequisite_version', { version: singBoxBinary.detected_version });
    }
    return singBoxBinary.status === 'missing'
      ? t('prerequisite_sing_box_missing')
      : t('prerequisite_sing_box_incompatible');
  }

  function singBoxServiceMessage(): string {
    const messages: Record<string, MessageId> = {
      running: 'prerequisite_service_running',
      stopped: 'prerequisite_service_stopped',
      failed: 'prerequisite_service_failed',
      outdated: 'prerequisite_service_outdated',
      not_configured: 'prerequisite_service_missing'
    };
    return t(messages[serviceState] ?? 'status_not_checked');
  }
</script>

<section class="system-health" aria-labelledby="system-health-title">
  <div class="section-heading">
    <div>
      <p class="eyebrow">{t('page_troubleshooting')}</p>
      <h2 id="system-health-title">{t('page_system_health')}</h2>
      <p>{t('prerequisite_description')}</p>
    </div>
    <button class="button secondary check-again" disabled={busy} aria-busy={checking} onclick={oncheck}>
      {#if checking}<span class="button-spinner" aria-hidden="true"></span>{/if}
      {t('prerequisite_check_again')}
    </button>
  </div>

  <article class="routing-service">
    <div class="service-overview">
      <div class="service-icon" aria-hidden="true">
        <ArrowLeftRight size={20} />
      </div>
      <div>
        <StatusBadge status={serviceBadgeStatus} label={serviceLabel} />
        <h3>{t('prerequisite_routing_service')}</h3>
        <p>{t('prerequisite_routing_description')}</p>
      </div>
    </div>

    <div class="service-facts">
      <div>
        <small>sing-box</small>
        <strong>{singBoxBinaryMessage()}</strong>
      </div>
      <div>
        <small>{t('prerequisite_routing_status')}</small>
        <strong>{singBoxServiceMessage()}</strong>
      </div>
      {#if serviceState === 'outdated'}
        <div class="attention-fact">
          <small>{t('prerequisite_helper_version')}</small>
          <strong>{helperUpdateCopy(installedHelperVersion, expectedHelperVersion)}</strong>
        </div>
      {/if}
      {#if (serviceState === 'failed' || serviceState === 'stopped') && singBoxService?.details.last_error}
        <div class="error-fact">
          <small>{t('prerequisite_latest_error')}</small>
          <strong>{String(singBoxService.details.last_error)}</strong>
        </div>
      {/if}
    </div>

    <div class="service-actions">
      <div class="primary-actions">
        {#if singBoxBinary && singBoxBinary.status !== 'ready' && singBoxBinary.expected_version}
          <button class="button" disabled={busy} onclick={() => oninstall(singBoxBinary.expected_version ?? '')}>{t('prerequisite_install_sing_box', { version: singBoxBinary.expected_version })}</button>
        {:else if singBoxBinary?.status === 'ready' && serviceState !== 'running' && report.platform === 'Darwin'}
          <button class="button" disabled={busy || helperRuntime?.status !== 'ready'} title={helperRuntime && helperRuntime.status !== 'ready' ? checkRemediation(helperRuntime) : undefined} onclick={onsetup}>
            {serviceState === 'outdated' ? t('prerequisite_update_helper') : serviceState === 'failed' ? t('prerequisite_repair_helper') : t('prerequisite_setup_service')}
          </button>
        {:else if singBoxBinary?.status === 'ready' && serviceState !== 'running'}
          <p class="remediation">{t('prerequisite_service_remediation')}</p>
        {:else if serviceState === 'running'}
          <p class="active-copy">{t('prerequisite_routing_active')}</p>
        {/if}
        {#if singBoxBinary?.status === 'ready'}
          <button class="button secondary compact" disabled={busy} onclick={onlogs}>{t('card_view_logs')}</button>
        {/if}
      </div>
      {#if helperInstalled}
        <div class="service-management">
          {#if serviceState === 'running'}<button class="text-action" disabled={busy} onclick={onstop}>{t('page_routing_stop_action')}</button>{/if}
          <button class="text-action danger" disabled={busy} onclick={onuninstall}>{t('page_helper_remove_action')}</button>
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
          <p>{checkMessage(check)}</p>
          {#if check.id === 'vpn_route_networks' && routeOverlaps.length}
            <div class="overlap-summary">
              <small>{t('page_connections')}</small>
              <p>{formatList(overlappingConnections.map((name) => `“${name}”`))}</p>
            </div>
            <button class="review-action" disabled={busy} onclick={onoverlaps}>
              {t('prerequisite_review_overlaps')} <ChevronRight size={14} />
            </button>
          {:else if check.status !== 'ready'}
            <small>{checkRemediation(check)}</small>
          {/if}
        </article>
      {/each}
    </div>
  {/if}
</section>

<style>
  .system-health { display: grid; gap: 1.5rem; }
  .section-heading { display: flex; align-items: end; justify-content: space-between; gap: 1rem; }
  .section-heading h2 { font-size: 1.2rem; font-weight: 400; }
  .section-heading p:not(.eyebrow) { max-width: 40rem; margin: 0.4rem 0 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.5; }
  .check-again { min-width: 10.5rem; }
  .button-spinner { width: .8rem; height: .8rem; flex: 0 0 auto; border: 2px solid var(--line2); border-top-color: var(--acc); border-radius: 50%; animation: spin .8s linear infinite; }
  .routing-service { display: grid; grid-template-columns: minmax(15rem, .9fr) minmax(16rem, 1.15fr) minmax(14rem, .8fr); gap: 1.5rem; align-items: center; padding: 1.25rem; border: 1px solid var(--line); border-radius: 10px; background: var(--card); }
  .service-overview { display: flex; align-items: flex-start; gap: 1rem; }
  .service-icon { display: grid; flex: 0 0 auto; place-items: center; width: 2.8rem; height: 2.8rem; border-radius: 10px; color: var(--acc); background: var(--acc-soft); }
  .service-overview h3 { margin: .65rem 0 .3rem; font-size: 1rem; }
  .service-overview p { margin: 0; color: var(--ink2); font-size: .78rem; line-height: 1.5; }
  .service-facts { display: grid; gap: .8rem; padding-inline: 1.5rem; border-inline: 1px solid var(--line); }
  .service-facts div { display: grid; gap: .22rem; }
  .service-facts small { margin: 0; color: var(--ink3); font-size: .7rem; }
  .service-facts strong { font-size: .78rem; font-weight: 500; line-height: 1.45; overflow-wrap: anywhere; }
  .error-fact strong { color: var(--danger); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .attention-fact strong { color: var(--warn); }
  .service-actions { display: grid; gap: .9rem; }
  .primary-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: .55rem; }
  .compact { min-height: 2.35rem; padding: .52rem .75rem; }
  .active-copy, .remediation { width: 100%; margin: 0; color: var(--ok); font-size: .75rem; line-height: 1.45; text-align: right; }
  .remediation { color: var(--warn); }
  .service-management { display: flex; justify-content: flex-end; gap: 1rem; padding-top: .8rem; border-top: 1px solid var(--line); }
  .text-action { padding: 0; border: 0; color: var(--ink2); background: transparent; font-size: .75rem; font-weight: 500; }
  .text-action:hover:not(:disabled) { color: var(--ink); }
  .text-action.danger { color: var(--danger); }
  .check-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .75rem; }
  .check-grid article { min-height: 9rem; padding: 1.1rem; border: 1px solid var(--line); border-radius: 10px; background: transparent; }
  .check-grid article.needs-attention { border-color: color-mix(in srgb, var(--warn) 35%, var(--line)); background: var(--card); }
  .check-grid h3 { margin: .9rem 0 .35rem; font-size: .92rem; }
  .check-grid p { margin: 0; font-size: .8rem; line-height: 1.45; }
  .check-grid small { display: block; margin-top: .65rem; color: var(--ink3); font-size: .72rem; line-height: 1.45; }
  .overlap-summary { margin-top: .75rem; padding-top: .7rem; border-top: 1px solid var(--line); }
  .overlap-summary small { margin: 0 0 .25rem; color: var(--warn); font-size: .68rem; font-weight: 500; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .button-spinner { animation-duration: 2.4s; } }
  .overlap-summary p { color: var(--ink); font-size: .75rem; overflow-wrap: anywhere; }
  .review-action { display: inline-flex; align-items: center; gap: .25rem; margin-top: .75rem; padding: 0; border: 0; color: var(--acc); background: transparent; font-size: .72rem; font-weight: 500; }
  .review-action:hover:not(:disabled) { color: var(--ink); }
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

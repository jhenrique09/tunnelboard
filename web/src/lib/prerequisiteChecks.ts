// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { CheckResult } from '#lib/api/types.ts';
import { formatNumber, t, type MessageId } from '#lib/i18n.ts';

/** Wording for the system checks the troubleshooting panel lists one by one. */

const titles: Record<string, MessageId> = {
  container_runtime: 'prerequisite_container_runtime',
  routing_service_resources: 'prerequisite_routing_resources',
  tun_network: 'prerequisite_tun_network',
  vpn_route_networks: 'prerequisite_route_compatibility',
  credential_vault: 'prerequisite_credential_vault',
  unavailable_page_port: 'prerequisite_unavailable_page_port'
};

const runtimeRemediations: Record<string, MessageId> = {
  'prerequisite.runtime.podman_socket': 'prerequisite_runtime_podman_socket',
  'prerequisite.runtime.compose_missing': 'prerequisite_runtime_compose_missing',
  'prerequisite.runtime.compose_missing_windows': 'prerequisite_runtime_compose_missing_windows'
};

export function prerequisiteCheckTitle(check: CheckResult): string {
  // A check this build has no name for gets neutral wording, not its raw id.
  return t(titles[check.id] ?? 'prerequisite_other_check');
}

function binding(check: CheckResult): string {
  return typeof check.details.binding === 'string' ? check.details.binding : '';
}

export function prerequisiteCheckMessage(check: CheckResult, routeOverlapCount: number): string {
  if (check.id === 'container_runtime') {
    return check.status === 'ready'
      ? t('prerequisite_runtime_ready', {
          provider: String(check.details.provider ?? check.details.kind ?? '')
        })
      : t('prerequisite_runtime_unavailable');
  }
  if (check.id === 'routing_service_resources') {
    return check.status === 'ready'
      ? t('prerequisite_routing_resources_ready')
      : t('prerequisite_routing_resources_missing');
  }
  if (check.id === 'tun_network') {
    // Windows, or a host without its listing tool, cannot compare networks: that
    // is "not checked", never a conflict.
    if (check.status === 'not_checked') return t('prerequisite_tun_not_checked');
    return check.status === 'ready'
      ? t('prerequisite_tun_ready')
      : t('prerequisite_tun_conflict');
  }
  if (check.id === 'vpn_route_networks') {
    if (check.status === 'not_checked') return t('prerequisite_routes_not_checked');
    return routeOverlapCount
      ? t('prerequisite_routes_overlap', { count: formatNumber(routeOverlapCount) })
      : t('prerequisite_routes_ready');
  }
  if (check.id === 'unavailable_page_port') {
    return check.status === 'ready'
      ? t('prerequisite_unavailable_page_port_ready', { binding: binding(check) })
      : t('prerequisite_unavailable_page_port_in_use', { binding: binding(check) });
  }
  return t('prerequisite_check_state', { state: check.status });
}

/** What to do about an unavailable container engine, from the code its status carries. */
export function runtimeRemediation(code: unknown): string {
  return t(runtimeRemediations[String(code)] ?? 'prerequisite_runtime_remediation');
}

export function prerequisiteCheckRemediation(check: CheckResult): string {
  if (check.id === 'container_runtime') return runtimeRemediation(check.details.remediation_code);
  if (check.id === 'routing_service_resources') return t('prerequisite_routing_resources_remediation');
  if ((check.id === 'tun_network' || check.id === 'vpn_route_networks') && check.status === 'not_checked') {
    return t('prerequisite_networks_not_checked_remediation');
  }
  if (check.id === 'tun_network') return t('prerequisite_tun_remediation');
  if (check.id === 'vpn_route_networks') return t('prerequisite_routes_remediation');
  if (check.id === 'unavailable_page_port') return t('prerequisite_unavailable_page_port_remediation');
  return t('prerequisite_generic_remediation');
}

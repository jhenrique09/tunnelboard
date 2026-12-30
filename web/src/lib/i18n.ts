// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { m } from '#lib/paraglide/messages.js';
import {
  getLocale,
  setLocale,
  type Locale
} from '#lib/paraglide/runtime.js';

export type MessageId = keyof typeof m;
export type MessageArguments = Record<string, string | number | boolean | null>;
export type LocalePreference = 'system' | Locale;

const LOCALE_PREFERENCE_KEY = 'TUNNELBOARD_LOCALE_PREFERENCE';
const EFFECTIVE_LOCALE_KEY = 'TUNNELBOARD_EFFECTIVE_LOCALE';

export function t(id: MessageId, arguments_: MessageArguments = {}): string {
  const formatter = m[id] as (inputs?: MessageArguments) => string;
  return formatter(arguments_);
}

export function isMessageId(id: string): id is MessageId {
  return Object.hasOwn(m, id) && typeof (m as Record<string, unknown>)[id] === 'function';
}

/**
 * Looks up a message whose id is built from a value the backend chose. A value this
 * build does not know (a newer backend, an older history row) must not throw while
 * rendering, so the lookup falls back to neutral wording instead.
 */
export function tDynamic(
  id: string,
  fallback: MessageId,
  arguments_: MessageArguments = {}
): string {
  return t(isMessageId(id) ? id : fallback, arguments_);
}

/**
 * Steps the operator has no decision to make about. The host answering a challenge
 * from the credential vault is internal bookkeeping, not progress: announcing it
 * replaces a meaningful step with a shorter-lived one that says nothing. Callers
 * keep the previous step on screen instead.
 */
const silentOperationCodes = new Set<string>(['operation.auth.stored_credentials']);

export function isSilentOperationStep(code: string | null | undefined): boolean {
  return typeof code === 'string' && silentOperationCodes.has(code);
}

const structuredMessages: Record<string, MessageId> = {
  'operation.queued': 'operation_queued',
  'operation.started': 'operation_started',
  'operation.completed': 'operation_completed',
  'operation.failed': 'operation_failed',
  'operation.interrupted': 'operation_interrupted',
  'operation.connection.validating': 'setup_preparing',
  'operation.connection.importing': 'transfer_importing_connection',
  'operation.credential_vault.waiting': 'operation_credential_vault_waiting',
  'operation.image.importing': 'setup_preparing',
  'operation.image.building': 'setup_preparing',
  'operation.container.starting': 'setup_starting',
  'operation.container.stopping': 'operation_container_stopping',
  'operation.container.restarting': 'operation_container_restarting',
  'operation.container.recreating': 'operation_container_recreating',
  'operation.container.removing': 'operation_container_removing',
  'operation.connection.testing': 'setup_checking',
  'operation.connection.checking': 'setup_checking',
  'operation.certificate.saving': 'operation_certificate_saving',
  'operation.registration.removing': 'operation_registration_removing',
  'operation.service.preparing': 'operation_service_preparing',
  'operation.unavailable_page.trusting': 'operation_unavailable_page_trusting',
  'operation.service.installing': 'operation_service_installing',
  'operation.service.stopping': 'operation_service_stopping',
  'operation.service.removing': 'operation_service_removing',
  'operation.uninstall.disabling_autostart': 'operation_uninstall_disabling_autostart',
  'operation.uninstall.removing_runtime': 'operation_uninstall_removing_runtime',
  'operation.uninstall.removing_service': 'operation_uninstall_removing_service',
  'operation.routes.checking_connections': 'operation_routes_checking_connections',
  'operation.routes.validating': 'operation_routes_validating',
  'operation.routes.installing': 'operation_routes_installing',
  'operation.routes.activating': 'operation_routes_activating',
  'operation.routes.verifying': 'operation_routes_verifying',
  'operation.routes.stopping_connections': 'operation_routes_stopping_connections',
  'operation.routes.waiting_connections': 'operation_routes_waiting_connections',
  'operation.routes.restarting_connections': 'operation_routes_restarting_connections',
  'operation.routes.planning_exclusions': 'operation_routes_planning_exclusions',
  'operation.routes.keeping_connections': 'operation_routes_keeping_connections',
  'operation.routes.verifying_kept_connections': 'operation_routes_verifying_kept_connections',
  'operation.routes.restarting_unhealthy_connections': 'operation_routes_restarting_unhealthy_connections',
  'operation.group.start': 'operation_group_start',
  'operation.group.stop': 'operation_group_stop',
  'operation.group.restart': 'operation_group_restart',
  'operation.auth.certificate_required': 'operation_auth_certificate_required',
  'operation.auth.credential_lookup_failed': 'operation_auth_credential_lookup_failed',
  'operation.auth.credential_not_found': 'operation_auth_credential_not_found',
  'operation.auth.waiting': 'operation_auth_waiting',
  'operation.sing_box.downloading': 'operation_sing_box_downloading',
  'image.trust.unbuilt': 'image_trust_unbuilt',
  'image.trust.absent': 'image_trust_absent',
  'image.trust.replaced': 'image_trust_replaced',
  'image.trust.unknown': 'image_trust_unknown',
  'error.generic': 'error_generic',
  'error.invalid_request': 'error_invalid_request',
  'error.validation': 'error_validation',
  'error.internal': 'error_internal',
  'error.credential_store.dependency_missing': 'error_credential_store_dependency_missing',
  'error.credential_store.service_unavailable': 'error_credential_store_service_unavailable',
  'error.credential_store.locked_or_denied': 'error_credential_store_locked_or_denied',
  'error.credential_store.operation_failed': 'error_credential_store_operation_failed',
  'error.credential_store.not_found': 'error_credential_store_not_found',
  'error.credential_store.corrupt': 'error_credential_store_corrupt',
  'host_tun.unsupported.label': 'host_tun_unsupported_label',
  'host_tun.state.unsupported': 'host_tun_state_unsupported',
  'host_tun.remediation': 'host_tun_remediation',
  'error.service_setup_failed': 'error_service_setup_failed',
  'error.update_check_failed': 'error_update_check_failed',
  'error.archive_key_invalid': 'transfer_key_invalid',
  'error.archive_crypto_unavailable': 'transfer_crypto_unavailable',
  'error.invalid_host': 'error_invalid_host',
  'error.request_too_large': 'error_request_too_large',
  'error.invalid_content_length': 'error_invalid_content_length',
  'error.invalid_origin': 'error_invalid_origin',
  'error.invalid_csrf': 'error_invalid_csrf',
  'error.route_conflict': 'error_route_conflict',
  'error.route_review_stale': 'error_route_review_stale',
  'error.runtime_rootless_machine': 'error_runtime_rootless_machine',
  'error.runtime_rootless_system': 'error_runtime_rootless_system',
  'error.runtime_rootless': 'error_runtime_rootless',
  'error.host_routing_inactive': 'error_host_routing_inactive',
  'error.podman_machine_unavailable': 'error_podman_machine_unavailable',
  'error.podman_rootful_failed': 'error_podman_rootful_failed',
  'error.podman_rootful_declined': 'error_podman_rootful_declined',
  'operation.podman.stopping_connections': 'operation_podman_stopping_connections',
  'operation.podman.switching': 'operation_podman_switching',
  'error.route_restore_connection_unavailable': 'error_route_restore_connection_unavailable',
  'error.route_sync_stale': 'error_route_sync_stale',
  'error.route_sync_rejected': 'error_route_sync_rejected',
  'error.route_sync_not_running': 'error_route_sync_not_running',
  'error.route_sync_fetch_failed': 'error_route_sync_fetch_failed',
  'error.name_lookup_address': 'error_name_lookup_address',
  'error.organization_conflict': 'error_organization_conflict',
  'error.container_inspection_failed': 'error_container_inspection_failed',
  'error.container_exited_before_ready': 'error_container_exited_before_ready',
  'error.container_removed_while_waiting': 'error_container_removed_while_waiting',
  'error.container_restart_loop': 'error_container_restart_loop',
  'error.diagnostics_image_unavailable': 'error_diagnostics_image_unavailable',
  'error.socks_not_ready': 'error_socks_not_ready',
  'error.endpoint_unresolved': 'error_endpoint_unresolved',
  'prerequisite.runtime.unavailable': 'error_runtime_unavailable',
  'driver.unavailable': 'driver_unavailable',
  'driver.state.unknown': 'driver_state_unknown',
  'driver.state.validating': 'driver_state_validating',
  'driver.state.starting': 'driver_state_starting',
  'driver.state.connected': 'driver_state_connected',
  'driver.state.waiting_interface': 'driver_state_waiting_interface',
  'driver.state.reconnecting': 'driver_state_reconnecting',
  'driver.state.negotiating': 'driver_state_negotiating',
  'driver.state.completing_sign_in': 'driver_state_completing_sign_in',
  'driver.state.stopping': 'driver_state_stopping',
  'driver.state.shutting_down': 'driver_state_shutting_down',
  'driver.state.stopped': 'driver_state_stopped',
  'driver.state.terminated': 'driver_state_terminated',
  'driver.auth.waiting': 'driver_auth_waiting',
  'driver.auth.credentials_required': 'driver_auth_credentials_required',
  'driver.auth.otp_required': 'driver_auth_otp_required',
  'driver.auth.certificate_required': 'driver_auth_certificate_required',
  'driver.auth.browser_required': 'driver_auth_browser_required',
  'driver.auth.device_required': 'driver_auth_device_required',
  'driver.auth.device_requesting': 'driver_auth_device_requesting',
  'driver.auth.stale_callback': 'driver_auth_stale_callback',
  'driver.auth.cancelled': 'driver_auth_cancelled',
  'control.auth.already_answered': 'control_auth_already_answered',
  'control.auth.challenge_mismatch': 'control_auth_challenge_mismatch',
  'control.auth.expired': 'control_auth_expired',
  'control.auth.failed': 'control_auth_failed',
  'control.auth.invalid_response': 'control_auth_invalid_response',
  'control.auth.not_pending': 'control_auth_not_pending',
  'control.auth.rejected': 'control_auth_rejected',
  'control.auth.retry_required': 'control_auth_retry_required',
  'driver.error.config_invalid': 'driver_error_config_invalid',
  'driver.error.endpoint_unreachable': 'driver_error_endpoint_unreachable',
  'driver.error.certificate_rejected': 'driver_error_certificate_rejected',
  'driver.error.credentials_rejected': 'driver_error_credentials_rejected',
  'driver.error.auth_timeout': 'driver_error_auth_timeout',
  'driver.error.auth_cancelled': 'driver_error_auth_cancelled',
  'driver.error.tunnel_setup_failed': 'driver_error_tunnel_setup_failed',
  'driver.error.tunnel_lost': 'driver_error_tunnel_lost',
  'driver.error.killswitch_failed': 'driver_error_killswitch_failed',
  'driver.error.proxy_failed': 'driver_error_proxy_failed',
  'driver.error.vendor_process_failed': 'driver_error_vendor_process_failed',
  'driver.error.unsupported_profile': 'driver_error_unsupported_profile',
  'driver.error.internal': 'driver_error_internal',
  'driver.error.internal_probe_unreachable': 'driver_error_internal_probe_unreachable',
  'driver.pangolin.bootstrap_approving': 'driver_pangolin_bootstrap_approving',
  'driver.pangolin.status_waiting': 'driver_pangolin_status_waiting',
  'driver.pangolin.dns_waiting': 'driver_pangolin_dns_waiting',
  'driver.pangolin.dns_failed': 'driver_pangolin_dns_failed',
  'driver.pangolin.peer_waiting': 'driver_pangolin_peer_waiting',
  'driver.pangolin.peer_connecting': 'driver_pangolin_peer_connecting',
  'diagnostics.stage.input.valid': 'diagnostics_stage_input_valid',
  'diagnostics.stage.ownership.direct': 'diagnostics_stage_ownership_direct',
  'diagnostics.stage.ownership.vpn': 'diagnostics_stage_ownership_vpn',
  'diagnostics.stage.ownership.mismatch': 'diagnostics_stage_ownership_mismatch',
  'diagnostics.stage.installed.missing': 'diagnostics_stage_installed_missing',
  'diagnostics.stage.installed.drifted': 'diagnostics_stage_installed_drifted',
  'diagnostics.stage.installed.current': 'diagnostics_stage_installed_current',
  'diagnostics.stage.provider.not_ready': 'diagnostics_stage_provider_not_ready',
  'diagnostics.stage.provider.ready': 'diagnostics_stage_provider_ready',
  'diagnostics.stage.connection.not_ready': 'diagnostics_stage_connection_not_ready',
  'diagnostics.stage.connection.ready': 'diagnostics_stage_connection_ready',
  'diagnostics.stage.container_dns.failed': 'diagnostics_stage_container_dns_failed',
  'diagnostics.stage.container_dns.empty': 'diagnostics_stage_container_dns_empty',
  'diagnostics.stage.container_dns.ready': 'diagnostics_stage_container_dns_ready',
  'diagnostics.stage.container_dns.not_configured': 'diagnostics_stage_container_dns_not_configured',
  'diagnostics.stage.dns.not_needed': 'diagnostics_stage_dns_not_needed',
  'diagnostics.stage.tcp.port_needed': 'diagnostics_stage_tcp_port_needed',
  'diagnostics.stage.container_tcp.failed': 'diagnostics_stage_container_tcp_failed',
  'diagnostics.stage.container_tcp.ready': 'diagnostics_stage_container_tcp_ready',
  'diagnostics.stage.host_dns.failed': 'diagnostics_stage_host_dns_failed',
  'diagnostics.stage.host_dns.ready': 'diagnostics_stage_host_dns_ready',
  'diagnostics.stage.host_tcp.failed_after_container': 'diagnostics_stage_host_tcp_failed_after_container',
  'diagnostics.stage.host_tcp.ready': 'diagnostics_stage_host_tcp_ready',
  'diagnostics.stage.host.not_run': 'diagnostics_stage_host_not_run',
  'diagnostics.stage.observed.not_run': 'diagnostics_stage_observed_not_run',
  'diagnostics.stage.observed.confirmed': 'diagnostics_stage_observed_confirmed',
  'diagnostics.stage.observed.wrong': 'diagnostics_stage_observed_wrong',
  'diagnostics.stage.observed.ambiguous': 'diagnostics_stage_observed_ambiguous',
  'diagnostics.stage.observed.unverified': 'diagnostics_stage_observed_unverified'
};

/** Structured messages worded differently for one item, and the argument that counts it. */
const singularMessages: Record<string, { count: string; one: MessageId }> = {
  'operation.podman.stopping_connections': { count: 'count', one: 'operation_podman_stopping_connections_one' },
  'operation.routes.stopping_connections': { count: 'count', one: 'operation_routes_stopping_connections_one' },
  'operation.routes.restarting_connections': { count: 'count', one: 'operation_routes_restarting_connections_one' },
  'operation.routes.keeping_connections': { count: 'kept', one: 'operation_routes_keeping_connections_one' },
  'operation.routes.verifying_kept_connections': { count: 'count', one: 'operation_routes_verifying_kept_connections_one' },
  'operation.routes.restarting_unhealthy_connections': { count: 'count', one: 'operation_routes_restarting_unhealthy_connections_one' }
};

/** Whether the SPA has its own wording for a structured message code. */
export function hasStructuredMessage(code: string | null | undefined): boolean {
  return typeof code === 'string' && Object.hasOwn(structuredMessages, code);
}

export function formatMessage(
  code: string | null | undefined,
  arguments_: MessageArguments | null | undefined = {}
): string {
  // A suppressed step has no wording on purpose; it must not fall through to the
  // generic error text that an unknown code produces.
  if (isSilentOperationStep(code)) return '';
  const singular = code ? singularMessages[code] : undefined;
  const id = singular && Number(arguments_?.[singular.count]) === 1
    ? singular.one
    : code ? structuredMessages[code] : undefined;
  return id ? t(id, arguments_ ?? {}) : t('error_generic');
}

export function formatNumber(value: number): string {
  return new Intl.NumberFormat(getLocale()).format(value);
}

export type PluralMessages = {
  /** Optional dedicated wording for an empty result. */
  zero?: MessageId;
  one: MessageId;
  other: MessageId;
};

export function formatPlural(
  count: number,
  messages: PluralMessages,
  arguments_: MessageArguments = {}
): string {
  // Neither locale has a CLDR "zero" category, and pt-BR selects "one" for zero
  // (its rule is i = 0..1). An empty result must be resolved before Intl.
  const formatted = formatNumber(count);
  if (count === 0 && messages.zero) {
    return t(messages.zero, { ...arguments_, count: formatted });
  }
  const category = new Intl.PluralRules(getLocale()).select(count);
  return t(category === 'one' ? messages.one : messages.other, { ...arguments_, count: formatted });
}

export function formatDate(value: string | Date): string {
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.valueOf())
    ? ''
    : new Intl.DateTimeFormat(getLocale(), { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

export function formatTime(value: string | Date): string {
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.valueOf())
    ? ''
    : new Intl.DateTimeFormat(getLocale(), { hour: '2-digit', minute: '2-digit' }).format(date);
}

export function formatList(values: string[]): string {
  return new Intl.ListFormat(getLocale(), { style: 'long', type: 'conjunction' }).format(values);
}

export function formatRelativeDuration(seconds: number): string {
  const formatter = new Intl.RelativeTimeFormat(getLocale(), { numeric: 'always', style: 'short' });
  const absolute = Math.max(0, Math.floor(seconds));
  if (absolute >= 86400) return formatter.format(-Math.floor(absolute / 86400), 'day');
  if (absolute >= 3600) return formatter.format(-Math.floor(absolute / 3600), 'hour');
  if (absolute >= 60) return formatter.format(-Math.floor(absolute / 60), 'minute');
  return formatter.format(-absolute, 'second');
}

export function formatClockDuration(seconds: number): string {
  const absolute = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(absolute / 3600);
  const minutes = Math.floor((absolute % 3600) / 60);
  const remainingSeconds = absolute % 60;
  return [hours, minutes, remainingSeconds]
    .map((value) => String(value).padStart(2, '0'))
    .join(':');
}

export function applyLocale(
  preference: LocalePreference,
  effective?: Locale
): Locale {
  const savedEffective = localStorage.getItem(EFFECTIVE_LOCALE_KEY);
  const locale = preference === 'system'
    ? effective ?? (savedEffective === 'en' || savedEffective === 'pt-BR'
      ? savedEffective
      : navigator.languages.some((item) => item.toLowerCase() === 'pt-br') ? 'pt-BR' : 'en')
    : preference;
  setLocale(locale, { reload: false });
  document.documentElement.lang = locale;
  document.documentElement.dir = 'ltr';
  localStorage.setItem(LOCALE_PREFERENCE_KEY, preference);
  localStorage.setItem(EFFECTIVE_LOCALE_KEY, locale);
  return locale;
}

export function initializeLocale(): Locale {
  const saved = localStorage.getItem(LOCALE_PREFERENCE_KEY);
  const preference: LocalePreference = saved === 'en' || saved === 'pt-BR' || saved === 'system'
    ? saved
    : 'system';
  return applyLocale(preference);
}

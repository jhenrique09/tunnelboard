// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { ApiErrorBody, SystemInfo } from './types';
import {
  ApiError,
  type ApplicationTransport,
  type LegacyTransport,
  type OperationName,
  type OperationPayload,
  type SavedFileContent
} from './transport';

type HttpRequest = { path: string; init?: RequestInit };

function json(method: string, body?: unknown): RequestInit {
  return { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) };
}

function form(payload: OperationPayload, update: boolean): FormData {
  const value = new FormData();
  const fields = update
    ? ['name', 'authentication', 'credentials', 'username', 'password']
    : ['name', 'username', 'password', 'driver', 'authentication'];
  for (const field of fields) {
    if (payload[field] !== undefined) value.set(field, String(payload[field] ?? ''));
  }
  value.set('driver_config', JSON.stringify(payload.driver_config ?? {}));
  if (payload.profile instanceof File) value.set('profile', payload.profile);
  for (const file of (payload.support_files as File[] | undefined) ?? []) {
    value.append('support_files', file);
  }
  return value;
}

function archiveForm(payload: OperationPayload, inspect: boolean): FormData {
  const value = new FormData();
  if (payload.archive instanceof File) value.set('archive', payload.archive);
  if (!inspect) {
    value.set('connections', JSON.stringify(payload.connections ?? []));
    value.set('secret_key', String(payload.secret_key ?? ''));
    value.set('restore_credentials', String(payload.restore_credentials ?? true));
  }
  return value;
}

export function httpRequest(
  operation: OperationName,
  payload: OperationPayload = {}
): HttpRequest {
  const client = encodeURIComponent(String(payload.client ?? ''));
  const challenge = encodeURIComponent(String(payload.challenge ?? ''));
  switch (operation) {
    case 'system': return { path: '/api/v1/system' };
    case 'window_action': throw new Error('window_action_unavailable');
    case 'application_preferences': return { path: '/api/v1/preferences' };
    case 'update_application_preferences': return { path: '/api/v1/preferences', init: json('PUT', payload) };
    case 'drivers': return { path: '/api/v1/drivers' };
    case 'driver_capabilities': return { path: `/api/v1/drivers/${encodeURIComponent(String(payload.kind))}/capabilities` };
    case 'host_tun_provider': return { path: '/api/v1/host-tun-provider' };
    case 'prerequisites': return { path: '/api/v1/prerequisites' };
    case 'check_prerequisites': return { path: '/api/v1/prerequisites/check', init: json('POST', payload) };
    case 'vpn_snapshot': return { path: '/api/v1/vpns' };
    case 'organization_snapshot': return { path: '/api/v1/connection-organization' };
    case 'set_connection_favorite': return { path: `/api/v1/vpns/${client}/favorite`, init: json('PUT', { favorite: payload.favorite, revision: payload.revision }) };
    case 'assign_connection_group': return { path: `/api/v1/vpns/${client}/group`, init: json('PUT', { group: payload.group, revision: payload.revision }) };
    case 'rename_connection_group': return { path: `/api/v1/connection-groups/${encodeURIComponent(String(payload.group))}`, init: json('PUT', { name: payload.name, revision: payload.revision }) };
    case 'remove_connection_group': return { path: `/api/v1/connection-groups/${encodeURIComponent(String(payload.group))}`, init: json('DELETE', { revision: payload.revision }) };
    case 'group_lifecycle': return { path: `/api/v1/connection-groups/${encodeURIComponent(String(payload.group))}/${encodeURIComponent(String(payload.action))}`, init: { method: 'POST' } };
    case 'wait_vpn_status': return { path: `/api/v1/vpns/events?after=${encodeURIComponent(String(payload.after ?? 0))}` };
    case 'compose_logs': return { path: `/api/v1/vpns/${client}/logs?tail=${encodeURIComponent(String(payload.tail ?? 500))}` };
    case 'diagnostic': return { path: `/api/v1/vpns/${client}/diagnostics`, init: json('POST', { tool: payload.tool, target: payload.target }) };
    case 'destination_diagnostic': return { path: `/api/v1/vpns/${client}/destination-diagnostics`, init: json('POST', { destination: payload.destination, port: payload.port ?? null }) };
    case 'cancel_destination_diagnostic': return { path: `/api/v1/vpns/${client}/destination-diagnostics`, init: { method: 'DELETE' } };
    case 'preview_favorite_service': return { path: `/api/v1/vpns/${client}/services/preview`, init: json('POST', withoutClient(payload)) };
    case 'add_favorite_service': return { path: `/api/v1/vpns/${client}/services`, init: json('POST', withoutClient(payload)) };
    case 'edit_favorite_service': return { path: `/api/v1/vpns/${client}/services/${encodeURIComponent(String(payload.service_id))}`, init: json('PUT', withoutServiceReference(payload)) };
    case 'reorder_favorite_services': return { path: `/api/v1/vpns/${client}/services/order`, init: json('PUT', { service_ids: payload.service_ids }) };
    case 'remove_favorite_service': return { path: `/api/v1/vpns/${client}/services/${encodeURIComponent(String(payload.service_id))}`, init: { method: 'DELETE' } };
    case 'test_favorite_service': return { path: `/api/v1/vpns/${client}/services/${encodeURIComponent(String(payload.service_id))}/test`, init: { method: 'POST' } };
    case 'cancel_favorite_service_test': return { path: `/api/v1/vpns/${client}/services/${encodeURIComponent(String(payload.service_id))}/test`, init: { method: 'DELETE' } };
    case 'favorite_service_action': return { path: `/api/v1/vpns/${client}/services/${encodeURIComponent(String(payload.service_id))}/action?action=${encodeURIComponent(String(payload.action))}` };
    case 'preview_legacy_service_conversion': return { path: `/api/v1/vpns/${client}/services/legacy-conversion` };
    case 'convert_legacy_services': return { path: `/api/v1/vpns/${client}/services/legacy-conversion`, init: { method: 'POST' } };
    case 'preview_first_resource': return { path: `/api/v1/vpns/${client}/resource-setup/preview`, init: json('POST', withoutClient(payload)) };
    case 'save_first_resource': return { path: `/api/v1/vpns/${client}/resource-setup`, init: json('POST', withoutClient(payload)) };
    case 'test_first_resource': return { path: `/api/v1/vpns/${client}/resource-setup/test`, init: json('POST', { destination: payload.destination, port: payload.port }) };
    case 'service_logs': return { path: `/api/v1/routing-service/logs?tail=${encodeURIComponent(String(payload.tail ?? 500))}` };
    case 'create_vpn': return { path: '/api/v1/vpns', init: { method: 'POST', body: form(payload, false) } };
    case 'update_vpn': return { path: `/api/v1/vpns/${client}/configuration`, init: { method: 'PUT', body: form(payload, true) } };
    case 'operation': return { path: `/api/v1/operations/${encodeURIComponent(String(payload.id))}` };
    case 'lifecycle': {
      const action = String(payload.action);
      return action === 'remove-container'
        ? { path: `/api/v1/vpns/${client}/container`, init: { method: 'DELETE' } }
        : { path: `/api/v1/vpns/${client}/${action}`, init: { method: 'POST' } };
    }
    case 'remove_vpn': return { path: `/api/v1/vpns/${client}`, init: json('DELETE', { confirm_name: payload.confirm_name }) };
    case 'export_connections': return { path: '/api/v1/connections/export', init: json('POST', payload) };
    case 'inspect_connection_archive': return { path: '/api/v1/connections/import/inspect', init: { method: 'POST', body: archiveForm(payload, true) } };
    case 'import_connections': return { path: '/api/v1/connections/import', init: { method: 'POST', body: archiveForm(payload, false) } };
    case 'submit_auth': return { path: `/api/v1/vpns/${client}/auth/${challenge}/submit`, init: json('POST', { fields: payload.fields, remember: payload.remember === true }) };
    case 'cancel_auth': return { path: `/api/v1/vpns/${client}/auth/${challenge}/cancel`, init: { method: 'POST' } };
    case 'confirm_gateway_certificate': return { path: `/api/v1/vpns/${client}/gateway-certificate/${challenge}/confirm`, init: json('POST', { gateway_certificate_sha256: payload.digest }) };
    case 'list_routes': return { path: `/api/v1/vpns/${client}/routes` };
    case 'add_route': return { path: `/api/v1/vpns/${client}/routes`, init: json('POST', withoutClient(payload)) };
    case 'update_route': return { path: `/api/v1/vpns/${client}/routes`, init: json('PUT', withoutClient(payload)) };
    case 'remove_route': {
      const params = new URLSearchParams({ kind: String(payload.kind), value: String(payload.value) });
      return { path: `/api/v1/vpns/${client}/routes?${params}`, init: { method: 'DELETE' } };
    }
    case 'route_apply_status': return { path: '/api/v1/routes/apply-status' };
    case 'transport_exclusion_report': return { path: '/api/v1/routes/transport-exclusion' };
    case 'route_change_review': return { path: '/api/v1/routes/review' };
    case 'routing_history': return { path: `/api/v1/routes/history?limit=${encodeURIComponent(String(payload.limit ?? 20))}&offset=${encodeURIComponent(String(payload.offset ?? 0))}` };
    case 'routing_revision_diff': return { path: `/api/v1/routes/history/${encodeURIComponent(String(payload.revision_id))}/diff` };
    case 'restore_routing_revision_preview': return { path: `/api/v1/routes/history/${encodeURIComponent(String(payload.revision_id))}/restore-preview` };
    case 'restore_routing_revision': return { path: `/api/v1/routes/history/${encodeURIComponent(String(payload.revision_id))}/restore`, init: json('POST', { expected_current_revision_id: payload.expected_current_revision_id }) };
    case 'apply_routes': return {
      path: `/api/v1/routes/apply${payload.force ? '?force=true' : ''}`,
      init: json('POST', { expected_revision_id: payload.expected_revision_id, acknowledged_connections: payload.acknowledged_connections ?? [] })
    };
    case 'setup_routing_service': return { path: '/api/v1/routing-service/setup', init: { method: 'POST' } };
    case 'stop_routing_service': return { path: '/api/v1/routing-service/stop', init: { method: 'POST' } };
    case 'uninstall_routing_service': return { path: '/api/v1/routing-service/uninstall', init: { method: 'POST' } };
    case 'prepare_uninstall': return { path: '/api/v1/application/uninstall-preparation', init: { method: 'POST' } };
    case 'unavailable_page': return { path: '/api/v1/unavailable-page' };
    case 'install_unavailable_page_certificate': return { path: '/api/v1/unavailable-page/certificate', init: { method: 'POST' } };
    case 'remove_unavailable_page_certificate': return { path: '/api/v1/unavailable-page/certificate', init: { method: 'DELETE' } };
    case 'route_sync_status': return { path: `/api/v1/vpns/${client}/route-sync` };
    case 'route_sync_review': return { path: `/api/v1/vpns/${client}/route-sync/review` };
    case 'route_sync_check': return { path: `/api/v1/vpns/${client}/route-sync/check`, init: { method: 'POST' } };
    case 'route_sync_save': return {
      path: `/api/v1/vpns/${client}/route-sync/save`,
      init: json('POST', {
        expected_fingerprint: payload.expected_fingerprint,
        expected_revision: payload.expected_revision,
        add: payload.add ?? [],
        remove: payload.remove ?? [],
        ignore: payload.ignore ?? []
      })
    };
    case 'route_sync_mark_reviewed': return { path: `/api/v1/vpns/${client}/route-sync/mark-reviewed`, init: json('POST', { expected_fingerprint: payload.expected_fingerprint }) };
    case 'route_sync_settings': return { path: `/api/v1/vpns/${client}/route-sync/settings`, init: json('PUT', { mode: payload.mode }) };
    case 'route_sync_restore_ignored': return { path: `/api/v1/vpns/${client}/route-sync/ignored/restore`, init: json('POST', { networks: payload.networks ?? null }) };
    case 'route_origin_set': return {
      path: `/api/v1/vpns/${client}/routes/origin`,
      init: json('POST', { value: payload.value, origin: payload.origin, expected_revision: payload.expected_revision })
    };
    case 'route_origin_clear_all': return { path: '/api/v1/routes/origins/clear', init: json('POST', { expected_revision: payload.expected_revision ?? null }) };
    case 'take_ui_actions': return { path: '/api/v1/ui-actions/take', init: { method: 'POST' } };
  }
}

export async function saveBrowserFile(
  filename: string,
  content: SavedFileContent,
  contentType = 'application/json'
): Promise<boolean> {
  if (typeof document === 'undefined') return false;
  const part = typeof content === 'string' ? content : content.slice().buffer;
  const url = URL.createObjectURL(new Blob([part], { type: contentType }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  globalThis.setTimeout(() => URL.revokeObjectURL(url), 0);
  return true;
}

/** The parsed body, or undefined when it is not JSON; never throws on the body. */
async function readJson(response: Response): Promise<unknown> {
  try {
    return JSON.parse(await response.text());
  } catch {
    return undefined;
  }
}

function isErrorBody(value: unknown): value is ApiErrorBody {
  return typeof value === 'object' && value !== null && typeof (value as { code?: unknown }).code === 'string';
}

function withoutClient(payload: OperationPayload): OperationPayload {
  const { client: _client, ...body } = payload;
  return body;
}

function withoutServiceReference(payload: OperationPayload): OperationPayload {
  const { client: _client, service_id: _service, ...body } = payload;
  return body;
}

/** Clipboard and link handling shared by the browser transports. */
export function writeBrowserClipboard(text: string): Promise<void> {
  return navigator.clipboard.writeText(text);
}

export async function openBrowserLink(url: string): Promise<void> {
  window.open(url, '_blank', 'noopener,noreferrer');
}

export class HttpTransport implements ApplicationTransport, LegacyTransport {
  private csrfToken: string | null = null;

  readClipboardText(): Promise<string> {
    return navigator.clipboard.readText();
  }

  writeClipboardText(text: string): Promise<void> {
    return writeBrowserClipboard(text);
  }

  openExternal(url: string): Promise<void> {
    return openBrowserLink(url);
  }

  async request<T>(operation: OperationName, payload: OperationPayload = {}): Promise<T> {
    const request = httpRequest(operation, payload);
    const result = await this.send<T>(request.path, request.init);
    if (operation === 'system') this.csrfToken = (result as SystemInfo).csrf_token;
    return result;
  }

  async send<T>(path: string, init: RequestInit = {}, csrfRetry = true): Promise<T> {
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = new Headers(init.headers);
    const isFormData = typeof FormData !== 'undefined' && init.body instanceof FormData;
    if (init.body && !isFormData && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    const mutation = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    if (mutation) {
      if (!this.csrfToken) await this.request<SystemInfo>('system');
      headers.set('X-TunnelBoard-CSRF', this.csrfToken ?? '');
    }
    const response = await fetch(path, { ...init, method, headers });
    const body = await readJson(response);
    if (!response.ok) {
      const error = isErrorBody(body) ? body : { code: 'error.internal' };
      // A restarted backend issues a new token; the rejected request was not
      // processed, so fetch the new token and send it once more.
      if (mutation && csrfRetry && response.status === 403 && error.code === 'error.invalid_csrf') {
        this.csrfToken = null;
        return this.send<T>(path, init, false);
      }
      throw new ApiError(response.status, error);
    }
    // A success status whose body is not JSON (a proxy page, a truncated reply).
    if (body === undefined) throw new ApiError(response.status, { code: 'error.internal' });
    return body as T;
  }

  saveFile(filename: string, content: SavedFileContent, contentType?: string): Promise<boolean> {
    return saveBrowserFile(filename, content, contentType);
  }
}

export class LegacyTransportAdapter implements ApplicationTransport {
  constructor(private readonly legacy: LegacyTransport) {}

  readClipboardText(): Promise<string> {
    return navigator.clipboard.readText();
  }

  writeClipboardText(text: string): Promise<void> {
    return writeBrowserClipboard(text);
  }

  openExternal(url: string): Promise<void> {
    return openBrowserLink(url);
  }

  request<T>(operation: OperationName, payload: OperationPayload = {}): Promise<T> {
    const request = httpRequest(operation, payload);
    return this.legacy.send<T>(request.path, request.init);
  }

  saveFile(filename: string, content: SavedFileContent, contentType?: string): Promise<boolean> {
    return saveBrowserFile(filename, content, contentType);
  }
}

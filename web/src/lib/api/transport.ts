// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { ApiErrorBody } from './types';
import { formatMessage } from '#lib/i18n.ts';

export type OperationName =
  | 'system'
  | 'window_action'
  | 'application_preferences'
  | 'update_application_preferences'
  | 'drivers'
  | 'driver_capabilities'
  | 'host_tun_provider'
  | 'prerequisites'
  | 'check_prerequisites'
  | 'vpn_snapshot'
  | 'organization_snapshot'
  | 'set_connection_favorite'
  | 'assign_connection_group'
  | 'rename_connection_group'
  | 'remove_connection_group'
  | 'group_lifecycle'
  | 'wait_vpn_status'
  | 'compose_logs'
  | 'diagnostic'
  | 'destination_diagnostic'
  | 'cancel_destination_diagnostic'
  | 'preview_favorite_service'
  | 'add_favorite_service'
  | 'edit_favorite_service'
  | 'reorder_favorite_services'
  | 'remove_favorite_service'
  | 'test_favorite_service'
  | 'cancel_favorite_service_test'
  | 'favorite_service_action'
  | 'preview_legacy_service_conversion'
  | 'convert_legacy_services'
  | 'preview_first_resource'
  | 'save_first_resource'
  | 'test_first_resource'
  | 'service_logs'
  | 'create_vpn'
  | 'update_vpn'
  | 'operation'
  | 'lifecycle'
  | 'remove_vpn'
  | 'export_connections'
  | 'inspect_connection_archive'
  | 'import_connections'
  | 'submit_auth'
  | 'cancel_auth'
  | 'confirm_gateway_certificate'
  | 'list_routes'
  | 'add_route'
  | 'update_route'
  | 'remove_route'
  | 'route_apply_status'
  | 'transport_exclusion_report'
  | 'route_change_review'
  | 'routing_history'
  | 'routing_revision_diff'
  | 'restore_routing_revision_preview'
  | 'restore_routing_revision'
  | 'apply_routes'
  | 'setup_routing_service'
  | 'stop_routing_service'
  | 'uninstall_routing_service'
  | 'prepare_uninstall'
  | 'unavailable_page'
  | 'install_unavailable_page_certificate'
  | 'remove_unavailable_page_certificate'
  | 'route_sync_status'
  | 'route_sync_review'
  | 'route_sync_check'
  | 'route_sync_save'
  | 'route_sync_mark_reviewed'
  | 'route_sync_settings'
  | 'route_sync_restore_ignored'
  | 'route_origin_set'
  | 'route_origin_clear_all'
  | 'take_ui_actions';

export type OperationPayload = Record<string, unknown>;

/** File content to save: text, or raw bytes such as a downloaded response body. */
export type SavedFileContent = string | Uint8Array;

/**
 * Everything the SPA asks of its host. Presentation code reaches the clipboard,
 * external links and file saves only through here, so it never needs to know
 * whether it runs in a browser or in the desktop window.
 */
export interface ApplicationTransport {
  request<T>(operation: OperationName, payload?: OperationPayload): Promise<T>;
  /** Resolves to false when the operator cancelled the save. */
  saveFile(filename: string, content: SavedFileContent, contentType?: string): Promise<boolean>;
  readClipboardText(): Promise<string>;
  writeClipboardText(text: string): Promise<void>;
  /** Opens an HTTP or HTTPS link outside the application window. */
  openExternal(url: string): Promise<void>;
}

/** Compatibility boundary for callers that supplied the original HTTP transport. */
export interface LegacyTransport {
  send<T>(path: string, init?: RequestInit): Promise<T>;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: ApiErrorBody
  ) {
    super(formatMessage(body.code, body.arguments));
  }
}

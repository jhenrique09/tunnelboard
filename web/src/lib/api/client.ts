// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type {
  AuthMethod,
  ApplicationPreferences,
  UnavailablePageInfo,
  ComposeLogs,
  ConnectionArchiveExport,
  ConnectionArchiveInspection,
  ConnectionOrganization,
  CredentialUpdate,
  DriverInfo,
  DiagnosticResult,
  DiagnosticTool,
  DestinationDiagnosis,
  FavoriteService,
  FavoriteServiceInput,
  DesktopWindowAction,
  DesktopWindowActionResult,
  HostTunProvider,
  NativeServiceLogs,
  PrerequisiteReport,
  OperationRecord,
  RouteInput,
  RouteApplyStatus,
  TransportExclusionReport,
  RouteChangeReview,
  ResourceSetupPreview,
  ResourceSetupRequest,
  ResourceSetupSaveResult,
  ResourceTestResult,
  RoutingHistoryPage,
  RoutingRevisionDiff,
  RouteOrigin,
  RouteSyncMode,
  RouteSyncReview,
  RouteSyncSaveRequest,
  RouteSyncSaveResult,
  RouteSyncSummary,
  RouteValue,
  SystemInfo,
  UiAction,
  VpnSnapshot,
  VpnStatusEvent,
  VpnSummary
} from './types';
import { HttpTransport, LegacyTransportAdapter } from './httpTransport';
import {
  PyWebViewTransport,
  desktopTransportRequested,
  rememberDesktopWindowPlatform,
  rememberedDesktopWindowControls,
  resolveDesktopBootstrap
} from './pywebviewTransport';
import {
  ShellBridgeTransport,
  ShellWebSocketTransport,
  type ShellConnection,
  type ShellTransport
} from './shellTransport';
import type {
  ApplicationTransport,
  LegacyTransport,
  OperationName,
  OperationPayload,
  SavedFileContent
} from './transport';

export { ApiError } from './transport';
export { HttpTransport } from './httpTransport';
export type Transport = LegacyTransport;

function isApplicationTransport(
  transport: ApplicationTransport | LegacyTransport
): transport is ApplicationTransport {
  return 'request' in transport && typeof transport.request === 'function';
}

class DefaultApplicationTransport implements ApplicationTransport {
  private selected: Promise<ApplicationTransport> | null = null;

  private select(): Promise<ApplicationTransport> {
    this.selected ??= resolveDesktopBootstrap()
      .then((desktop) => desktop ? new PyWebViewTransport(desktop) : new HttpTransport())
      .catch((error) => {
        this.selected = null;
        throw error;
      });
    return this.selected;
  }

  request<T>(operation: OperationName, payload: OperationPayload = {}): Promise<T> {
    return this.select().then((transport) => transport.request<T>(operation, payload));
  }

  saveFile(filename: string, content: SavedFileContent, contentType?: string): Promise<boolean> {
    return this.select().then((transport) => transport.saveFile(filename, content, contentType));
  }

  readClipboardText(): Promise<string> {
    return this.select().then((transport) => transport.readClipboardText());
  }

  writeClipboardText(text: string): Promise<void> {
    return this.select().then((transport) => transport.writeClipboardText(text));
  }

  openExternal(url: string): Promise<void> {
    return this.select().then((transport) => transport.openExternal(url));
  }
}

export class TunnelBoardClient {
  private readonly transport: ApplicationTransport;
  private readonly shells: ShellTransport | null;

  constructor(
    transport?: ApplicationTransport | LegacyTransport,
    shellTransport?: ShellTransport
  ) {
    this.transport = transport
      ? isApplicationTransport(transport)
        ? transport
        : new LegacyTransportAdapter(transport)
      : new DefaultApplicationTransport();
    this.shells = shellTransport ?? null;
  }

  private request<T>(operation: OperationName, payload: OperationPayload = {}): Promise<T> {
    return this.transport.request<T>(operation, payload);
  }

  system(): Promise<SystemInfo> {
    return this.request('system');
  }

  readClipboardText(): Promise<string> {
    return this.transport.readClipboardText();
  }

  writeClipboardText(text: string): Promise<void> {
    return this.transport.writeClipboardText(text);
  }

  openExternal(url: string): Promise<void> {
    return this.transport.openExternal(url);
  }

  saveFile(filename: string, content: SavedFileContent, contentType?: string): Promise<boolean> {
    return this.transport.saveFile(filename, content, contentType);
  }

  /**
   * Whether links meant for a new tab must be opened outside the application window
   * (the desktop shell), decided synchronously so a click handler can act on it.
   */
  opensLinksExternally(): boolean {
    return desktopTransportRequested();
  }

  /** Window controls known before system information arrives, if any. */
  rememberedWindowControls(): SystemInfo['window_controls'] | null {
    return rememberedDesktopWindowControls();
  }

  rememberWindowControls(controls: SystemInfo['window_controls']) {
    if (controls.enabled && controls.platform) rememberDesktopWindowPlatform(controls.platform);
  }

  windowAction(action: DesktopWindowAction): Promise<DesktopWindowActionResult> {
    return this.request('window_action', { action });
  }

  applicationPreferences(): Promise<ApplicationPreferences> {
    return this.request('application_preferences');
  }

  updateApplicationPreferences(
    preferences: ApplicationPreferences
  ): Promise<ApplicationPreferences> {
    return this.request('update_application_preferences', { ...preferences });
  }

  prerequisites(): Promise<PrerequisiteReport> {
    return this.request('prerequisites');
  }

  async drivers(): Promise<DriverInfo[]> {
    return (await this.request<{ items: DriverInfo[] }>('drivers')).items;
  }

  hostTunProvider(): Promise<HostTunProvider> {
    return this.request('host_tun_provider');
  }

  submitAuth(
    client: string,
    challenge: string,
    fields: Record<string, string>,
    remember = false
  ) {
    return this.request<{ accepted: boolean; client: string; remember_pending?: boolean }>('submit_auth', {
      client,
      challenge,
      fields,
      remember
    });
  }

  cancelAuth(client: string, challenge: string) {
    return this.request<{ cancelled: boolean; client: string }>('cancel_auth', {
      client,
      challenge
    });
  }

  confirmGatewayCertificate(client: string, challenge: string, digest: string) {
    return this.request<{
      accepted: boolean;
      client: string;
      gateway_certificate_sha256: string;
    }>('confirm_gateway_certificate', { client, challenge, digest });
  }

  checkPrerequisites(): Promise<PrerequisiteReport> {
    return this.request('check_prerequisites', {
      runtime: 'auto'
    });
  }

  routeApplyStatus(): Promise<RouteApplyStatus> {
    return this.request('route_apply_status');
  }

  /** Experimental: which running connections can stay up during route activation. */
  transportExclusionReport(): Promise<TransportExclusionReport> {
    return this.request('transport_exclusion_report');
  }

  routeChangeReview(): Promise<RouteChangeReview> {
    return this.request('route_change_review');
  }

  routingHistory(limit = 20, offset = 0): Promise<RoutingHistoryPage> {
    return this.request('routing_history', { limit, offset });
  }

  routingRevisionDiff(revisionId: string): Promise<RoutingRevisionDiff> {
    return this.request('routing_revision_diff', { revision_id: revisionId });
  }

  restoreRoutingRevisionPreview(revisionId: string): Promise<RoutingRevisionDiff> {
    return this.request('restore_routing_revision_preview', { revision_id: revisionId });
  }

  restoreRoutingRevision(revisionId: string, expectedCurrentRevisionId: string): Promise<RouteChangeReview> {
    return this.request('restore_routing_revision', {
      revision_id: revisionId,
      expected_current_revision_id: expectedCurrentRevisionId
    });
  }

  async applyRoutes(
    review: Pick<RouteChangeReview, 'saved_revision_id' | 'interruption_names'>,
    force = false
  ): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('apply_routes', {
        force,
        expected_revision_id: review.saved_revision_id,
        acknowledged_connections: review.interruption_names
      })
    ).operation;
  }

  async setupRoutingService(): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('setup_routing_service')
    ).operation;
  }

  async stopRoutingService(): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('stop_routing_service')
    ).operation;
  }

  async uninstallRoutingService(): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('uninstall_routing_service')
    ).operation;
  }

  unavailablePage(): Promise<UnavailablePageInfo> {
    return this.request('unavailable_page');
  }

  async installUnavailablePageCertificate(): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('install_unavailable_page_certificate')
    ).operation;
  }

  async removeUnavailablePageCertificate(): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('remove_unavailable_page_certificate')
    ).operation;
  }

  async prepareUninstall(): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('prepare_uninstall')
    ).operation;
  }

  vpnSnapshot(): Promise<VpnSnapshot> {
    return this.request('vpn_snapshot');
  }

  organization(): Promise<ConnectionOrganization> {
    return this.request('organization_snapshot');
  }

  setFavorite(client: string, favorite: boolean, revision?: string): Promise<ConnectionOrganization> {
    return this.request('set_connection_favorite', { client, favorite, revision });
  }

  assignGroup(client: string, group: string | null, revision?: string): Promise<ConnectionOrganization> {
    return this.request('assign_connection_group', { client, group, revision });
  }

  renameGroup(group: string, name: string, revision: string): Promise<ConnectionOrganization> {
    return this.request('rename_connection_group', { group, name, revision });
  }

  removeGroup(group: string, revision: string): Promise<ConnectionOrganization> {
    return this.request('remove_connection_group', { group, revision });
  }

  async groupLifecycle(group: string, action: 'start' | 'stop' | 'restart'): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('group_lifecycle', { group, action })
    ).operation;
  }

  waitForVpnStatus(after: number): Promise<VpnStatusEvent> {
    return this.request('wait_vpn_status', { after });
  }

  async vpns(): Promise<VpnSummary[]> {
    return (await this.vpnSnapshot()).items;
  }

  logs(client: string, tail = 500): Promise<ComposeLogs> {
    return this.request('compose_logs', { client, tail });
  }

  diagnostic(client: string, tool: DiagnosticTool, target: string): Promise<DiagnosticResult> {
    return this.request('diagnostic', { client, tool, target });
  }

  diagnoseDestination(
    client: string,
    destination: string,
    port: number | null = null
  ): Promise<DestinationDiagnosis> {
    return this.request('destination_diagnostic', { client, destination, port });
  }

  cancelDestinationDiagnostic(client: string): Promise<{ cancelled: boolean }> {
    return this.request('cancel_destination_diagnostic', { client });
  }

  previewFavoriteService(client: string, input: FavoriteServiceInput): Promise<FavoriteService> {
    return this.request('preview_favorite_service', { client, ...input });
  }

  addFavoriteService(client: string, input: FavoriteServiceInput): Promise<FavoriteService> {
    return this.request('add_favorite_service', { client, ...input });
  }

  editFavoriteService(client: string, serviceId: string, input: FavoriteServiceInput): Promise<FavoriteService> {
    return this.request('edit_favorite_service', { client, service_id: serviceId, ...input });
  }

  reorderFavoriteServices(client: string, serviceIds: string[]): Promise<{ items: FavoriteService[] }> {
    return this.request('reorder_favorite_services', { client, service_ids: serviceIds });
  }

  removeFavoriteService(client: string, serviceId: string): Promise<{ id: string; removed: boolean }> {
    return this.request('remove_favorite_service', { client, service_id: serviceId });
  }

  async testFavoriteService(client: string, serviceId: string): Promise<OperationRecord> {
    return (await this.request<{ operation: OperationRecord }>('test_favorite_service', {
      client, service_id: serviceId
    })).operation;
  }

  cancelFavoriteServiceTest(client: string, serviceId: string): Promise<{ cancelled: boolean }> {
    return this.request('cancel_favorite_service_test', { client, service_id: serviceId });
  }

  favoriteServiceAction(client: string, serviceId: string, action: 'open' | 'copy'): Promise<{ action: 'open' | 'copy'; value: string }> {
    return this.request('favorite_service_action', { client, service_id: serviceId, action });
  }

  previewLegacyServiceConversion(client: string): Promise<Record<string, unknown>> {
    return this.request('preview_legacy_service_conversion', { client });
  }

  convertLegacyServices(client: string): Promise<{ items: FavoriteService[] }> {
    return this.request('convert_legacy_services', { client });
  }

  previewFirstResource(client: string, input: ResourceSetupRequest): Promise<ResourceSetupPreview> {
    return this.request('preview_first_resource', { client, ...input });
  }

  saveFirstResource(client: string, input: ResourceSetupRequest): Promise<ResourceSetupSaveResult> {
    return this.request('save_first_resource', { client, ...input });
  }

  testFirstResource(client: string, destination: string, port: number): Promise<ResourceTestResult> {
    return this.request('test_first_resource', { client, destination, port });
  }

  async openShell(client: string): Promise<ShellConnection> {
    if (this.shells) return this.shells.open(client);
    const desktop = await resolveDesktopBootstrap();
    const selected: ShellTransport = desktop
      ? new ShellBridgeTransport(desktop)
      : new ShellWebSocketTransport(async () => (await this.system()).csrf_token ?? '');
    return selected.open(client);
  }

  serviceLogs(tail = 500): Promise<NativeServiceLogs> {
    return this.request('service_logs', { tail });
  }

  async createVpn(input: {
    name: string;
    profile?: File | null;
    supportFiles?: File[];
    username?: string;
    password?: string;
    driver?: string;
    authentication?: string;
    driverConfig?: Record<string, string | number | boolean | null>;
  }): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('create_vpn', {
        name: input.name,
        profile: input.profile,
        support_files: input.supportFiles ?? [],
        username: input.username ?? '',
        password: input.password ?? '',
        driver: input.driver ?? 'openvpn',
        authentication: input.authentication ?? '',
        driver_config: input.driverConfig ?? {}
      })
    ).operation;
  }

  updateVpnConfiguration(
    client: string,
    input: {
      name: string;
      authentication: AuthMethod;
      driverConfig: Record<string, string | number | boolean | null>;
      credentials: CredentialUpdate;
      username?: string;
      password?: string;
      profile?: File | null;
      supportFiles?: File[];
    }
  ): Promise<{
    previous_client: string;
    client: string;
    authentication: AuthMethod;
    driver_config: Record<string, string | number | boolean | null>;
    profile_name: string | null;
    warnings: string[];
  }> {
    return this.request('update_vpn', {
      client,
      name: input.name,
      authentication: input.authentication,
      driver_config: input.driverConfig,
      credentials: input.credentials,
      username: input.username ?? '',
      password: input.password ?? '',
      profile: input.profile,
      support_files: input.supportFiles ?? []
    });
  }

  operation(id: string): Promise<OperationRecord> {
    return this.request('operation', { id });
  }

  async lifecycle(
    client: string,
    action: 'start' | 'stop' | 'restart' | 'test' | 'remove-container'
  ): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('lifecycle', { client, action })
    ).operation;
  }

  async removeVpn(client: string, confirmName: string): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('remove_vpn', {
        client,
        confirm_name: confirmName
      })
    ).operation;
  }

  async exportConnections(
    connections: string[],
    includeCredentials: boolean
  ): Promise<ConnectionArchiveExport | null> {
    const archive = await this.request<ConnectionArchiveExport>('export_connections', {
      connections,
      include_credentials: includeCredentials
    });
    return await this.transport.saveFile(archive.filename, archive.content)
      ? archive
      : null;
  }

  inspectConnectionArchive(archive: File): Promise<ConnectionArchiveInspection> {
    return this.request('inspect_connection_archive', { archive });
  }

  async importConnections(
    archive: File,
    connections: string[],
    secretKey: string,
    restoreCredentials: boolean
  ): Promise<OperationRecord> {
    return (
      await this.request<{ operation: OperationRecord }>('import_connections', {
        archive,
        connections,
        secret_key: secretKey,
        restore_credentials: restoreCredentials
      })
    ).operation;
  }

  addRoute(client: string, route: RouteInput) {
    return this.request<{ routes: RouteValue[]; pending_apply: boolean }>('add_route', {
      client,
      ...route
    });
  }

  updateRoute(client: string, original: RouteValue, route: RouteInput) {
    return this.request<{ routes: RouteValue[]; pending_apply: boolean }>('update_route', {
      client,
      ...route,
      original_kind: original.kind,
      original_value: original.value
    });
  }

  /** `ignored` is true when a VPN route was deleted, so the VPN no longer suggests it. */
  removeRoute(client: string, route: RouteValue) {
    return this.request<{ route: RouteValue; pending_apply: boolean; ignored?: boolean }>('remove_route', {
      client,
      kind: route.kind,
      value: route.value
    });
  }

  routeSyncStatus(client: string): Promise<RouteSyncSummary> {
    return this.request('route_sync_status', { client });
  }

  routeSyncReview(client: string): Promise<RouteSyncReview> {
    return this.request('route_sync_review', { client });
  }

  /** The explicit "Check now"; refused while the connection is not running. */
  routeSyncCheck(client: string): Promise<RouteSyncReview> {
    return this.request('route_sync_check', { client });
  }

  routeSyncSave(client: string, request: RouteSyncSaveRequest): Promise<RouteSyncSaveResult> {
    return this.request('route_sync_save', {
      client,
      expected_fingerprint: request.expected_fingerprint,
      expected_revision: request.expected_revision,
      add: request.add,
      remove: request.remove,
      ignore: request.ignore
    });
  }

  routeSyncMarkReviewed(client: string, expectedFingerprint: string): Promise<RouteSyncReview> {
    return this.request('route_sync_mark_reviewed', { client, expected_fingerprint: expectedFingerprint });
  }

  routeSyncSettings(client: string, mode: RouteSyncMode): Promise<RouteSyncSummary> {
    return this.request('route_sync_settings', { client, mode });
  }

  /** Allow ignored networks to be suggested again; null restores every one. */
  routeSyncRestoreIgnored(client: string, networks: string[] | null): Promise<RouteSyncReview> {
    return this.request('route_sync_restore_ignored', { client, networks });
  }

  /** "Keep this route" (manual) or "Let the VPN manage it" (vpn); changes origin only. */
  setRouteOrigin(
    client: string,
    value: string,
    origin: RouteOrigin,
    expectedRevision: string
  ): Promise<RouteSyncReview> {
    return this.request('route_origin_set', {
      client,
      value,
      origin,
      expected_revision: expectedRevision
    });
  }

  /** Make every route manual in one revision; needs no activation. */
  clearRouteOrigins(expectedRevision: string | null = null): Promise<{ cleared: number }> {
    return this.request('route_origin_clear_all', { expected_revision: expectedRevision });
  }

  /** In-application navigation a notification asked for, consumed once. */
  async takeUiActions(): Promise<UiAction[]> {
    return (await this.request<{ items: UiAction[] }>('take_ui_actions')).items;
  }
}

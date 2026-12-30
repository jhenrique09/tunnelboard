// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

export type CheckStatus =
  | 'ready'
  | 'stopped'
  | 'warning'
  | 'missing'
  | 'incompatible'
  | 'not_checked';
export type RouteKind = 'domain' | 'ip' | 'network';

export type AuthMethod = 'password' | 'certificate' | 'otp' | 'saml' | 'oidc' | 'device';

export type ContainerIdentity =
  | 'ours'
  | 'missing'
  | 'foreign_image'
  | 'foreign_project'
  | 'unknown';

export type VpnStatus =
  | 'connected'
  | 'connecting'
  | 'auth_required'
  | 'untrusted'
  | 'degraded'
  | 'failed'
  | 'stopped'
  | 'unknown';

export type DesktopWindowAction = 'minimize' | 'toggle_maximize' | 'start_drag' | 'close';
export type DesktopWindowPlatform = 'macos' | 'windows' | 'linux';

export interface DesktopWindowActionResult {
  action: DesktopWindowAction;
  maximized: boolean;
}

export interface SystemInfo {
  api_version: string;
  application_version: string;
  build_channel: 'development' | 'release';
  source_commit: string | null;
  build_target: string | null;
  package_format: 'checkout' | 'portable' | 'msi' | 'deb' | 'rpm';
  authentication: 'none' | 'session';
  bind_address: string | null;
  csrf_token: string | null;
  transport: 'http' | 'pywebview';
  window_controls: {
    enabled: boolean;
    platform: DesktopWindowPlatform | null;
  };
  locale_preference: 'system' | 'en' | 'pt-BR';
  effective_locale: 'en' | 'pt-BR';
}

export interface UpdateCheck {
  /** `development` is a build without a release version to compare. */
  status: 'available' | 'current' | 'development';
  current_version: string;
  latest_version: string | null;
  published_at: string | null;
  release_url: string;
  /** The package matching this installation, when a newer release carries one. */
  download_url: string | null;
}

export interface ApplicationPreferences {
  show_in_tray: boolean;
  start_at_login: boolean;
  locale: 'system' | 'en' | 'pt-BR';
}

export interface ConnectionArchiveExport {
  filename: string;
  content: string;
  secret_key: string | null;
  /** Connections whose saved credential was not found and so is not in the file. */
  omitted_credentials?: string[];
}

export interface ConnectionArchiveEntry {
  name: string;
  conflict: boolean;
  credentials_encrypted: boolean;
}

export interface ConnectionArchiveInspection {
  connections: ConnectionArchiveEntry[];
  requires_key: boolean;
}

/**
 * One entry of GET /api/v1/drivers. `available` is computed from the prerequisite
 * probe, so an unavailable driver is rendered disabled with its reason rather than
 * hidden: the operator should learn why a type cannot be used.
 */
export interface DriverInfo {
  kind: string;
  label: string;
  description_code: string;
  profile_suffix: string | null;
  /** "openvpn" or "azure" for an imported profile; null when described by fields. */
  profile_format: string | null;
  needs_profile: boolean;
  auth_methods: AuthMethod[];
  default_auth: AuthMethod;
  required_options: string[];
  /** Device access a rootless container engine cannot grant. */
  device_cgroup_rules?: string[];
  publishable: boolean;
  contract_version: string;
  available: boolean;
  unavailable_reason_code: string | null;
  unavailable_reason_arguments: Record<string, string | number | boolean>;
  unavailable_fallback: string | null;
  image: string | null;
  /**
   * Image trust. `trusted` means the image present is the one this machine built,
   * compared by content id — a tag alone proves nothing, since anything that can
   * reach the container daemon can attach one. Anything else is rebuilt on start.
   */
  state: 'trusted' | 'unbuilt' | 'absent' | 'replaced';
  trusted: boolean;
  needs_build: boolean;
  reason_code: string | null;
  reason_arguments: Record<string, string | number | boolean>;
  fallback: string | null;
  image_id: string | null;
  built_at: string | null;
}

/**
 * The host side of the seam. `intercepts_host_applications` and
 * `manages_system_resolver` both change what the product actually guarantees, so
 * the dashboard surfaces them rather than treating them as diagnostics.
 */
export interface HostTunProvider {
  kind: string;
  label_code: string;
  state: 'ready' | 'missing' | 'stopped' | 'failed' | 'outdated' | 'unsupported';
  message_code: string;
  message_arguments: Record<string, string | number | boolean>;
  fallback: string | null;
  remediation_code: string | null;
  remediation_fallback: string | null;
  ready: boolean;
  intercepts_host_applications: boolean;
  capabilities: {
    manages_system_resolver: boolean;
    can_install: boolean;
    can_update: boolean;
    can_uninstall: boolean;
    requires_elevation: boolean;
    resolver_mode: string;
  };
  details: Record<string, unknown>;
}

/** A pending sign-in. Never carries the answer, only what to ask for. */
export interface AuthChallenge {
  id: string;
  method: AuthMethod;
  prompt_code: string;
  prompt_arguments: Record<string, string | number | boolean>;
  expires_in: number;
  client: string;
  interactive: boolean;
  fields: string[];
  sign_in_url: string | null;
  callback_port: number | null;
  gateway_certificate_sha256: string | null;
}

export interface CheckResult {
  id: string;
  status: CheckStatus;
  required: boolean;
  message_code: string;
  message_arguments: Record<string, string | number | boolean>;
  fallback: string | null;
  remediation_code: string | null;
  remediation_fallback: string | null;
  detected_version: string | null;
  expected_version: string | null;
  details: Record<string, unknown>;
}

export interface PrerequisiteReport {
  platform: string;
  architecture: string;
  ready: boolean;
  runtime: Record<string, unknown> | null;
  checks: CheckResult[];
}

export interface ContainerRuntimeStatus {
  state: 'ready' | 'stopped' | 'missing' | 'incompatible';
  kind: 'docker' | 'podman' | null;
  provider: string | null;
  message_code: string;
  message_arguments: Record<string, string | number | boolean>;
  fallback: string | null;
  remediation_code: string | null;
  remediation_fallback: string | null;
  ready: boolean;
  /** Containers run without root, which some drivers cannot work with. */
  rootless?: boolean;
  /** Rootless in a machine Podman manages, whose mode TunnelBoard can change. */
  machine?: boolean;
  /** Rootless on a Linux host, where TunnelBoard can set up a rootful Podman service. */
  system_service?: boolean;
}

/** Who owns a route: the operator, or synchronization with the VPN's offered networks. */
export type RouteOrigin = 'vpn' | 'manual';

export interface RouteValue {
  kind: RouteKind;
  value: string;
  alias?: string;
  /** Absent in older responses, which means manual. */
  origin?: RouteOrigin;
}

export type RouteSyncStatus =
  | 'unavailable'
  | 'settling'
  | 'first_sync'
  | 'changes_available'
  | 'in_sync'
  | 'full_tunnel';

export type RouteSyncMode = 'off' | 'notify' | 'sync_automatically';

export type RouteSyncRowType =
  | 'withdrawn'
  | 'new'
  | 'new_conflict'
  | 'vpn_current'
  | 'covered_by_manual'
  | 'manual_unoffered'
  | 'ignored';

export type RouteSyncCounts = Partial<Record<RouteSyncRowType | 'declined', number>>;

/** The aggregate state of one connection's offered networks; counts only, no values. */
export interface RouteSyncSummary {
  status: RouteSyncStatus;
  severity: 'info' | 'warning';
  mode: RouteSyncMode;
  live: boolean;
  image_supported: boolean;
  checked_at: string | null;
  reviewed_at: string | null;
  changing: boolean;
  full_tunnel: boolean;
  empty_offer: boolean;
  truncated: boolean;
  offer_count: number;
  /** Domains the VPN resolves, offered beside its networks. */
  domain_count: number;
  new_count: number;
  withdrawn_count: number;
  counts: RouteSyncCounts;
  connected_to_ready_seconds: number | null;
  largest_offer: number;
}

export interface RouteSyncRow {
  /** A network, or a domain as `*.corp.example.com`. */
  network: string;
  kind: 'network' | 'domain';
  type: RouteSyncRowType;
  /** The default selection the host proposes. */
  selected: boolean;
  conflict: { owner: string; existing: string } | null;
  host_overlap: string | null;
  declined: boolean;
  /** An exact manual match that the VPN may manage on request. */
  manageable: boolean;
  covered_by: string | null;
}

export interface RouteSyncOffer {
  observed_at: string | null;
  live: boolean;
  full_tunnel: boolean;
  truncated: boolean;
  count: number;
  covered: string[];
  pool_count: number;
  infrastructure_count: number;
}

export interface RouteSyncReview {
  connection: string;
  available: boolean;
  summary: RouteSyncSummary;
  /** In impact order. */
  rows: RouteSyncRow[];
  manual_routes: RouteValue[];
  manual_count?: number;
  vpn_count?: number;
  proposed?: { add: number; remove: number };
  expected_fingerprint: string | null;
  expected_revision: string | null;
  offer: RouteSyncOffer | null;
  ignored: string[];
}

export interface NameLookupMatch {
  connection: string;
  /** `unavailable`: the connection did not answer, which is not the same as "no". */
  state: 'found' | 'unknown' | 'unavailable';
  /** Automatic lookup already uses this answer; no route is needed. */
  routed: boolean;
}

/** Which connections know a name; see `POST /api/v1/name-lookup`. */
export interface NameLookup {
  host: string;
  /** The connection a saved domain route already sends the name to. */
  owner: string | null;
  resolves_here: boolean;
  /** `*.corp.example.com`, or null when that would cover far too much. */
  suffix: string | null;
  results: NameLookupMatch[];
}

export interface RouteSyncSaveRequest {
  expected_fingerprint: string;
  expected_revision: string;
  add: string[];
  remove: string[];
  ignore: string[];
}

export interface RouteSyncSaveResult {
  added: number;
  removed: number;
  ignored: number;
  declined: number;
  activation_needed: boolean;
  review: RouteSyncReview;
  pending_apply: boolean;
}

export interface UiAction {
  kind: 'route_review';
  connection: string;
}

export interface RouteOriginChange {
  connection: string;
  route: RouteValue;
  before: RouteOrigin;
  after: RouteOrigin;
}

export interface RouteApplyStatus {
  pending: boolean;
  source_current: boolean;
  generated_sha256: string | null;
  installed_sha256: string | null;
  route_changes_pending: boolean;
}

export type TransportExclusionReason =
  | 'runtime_endpoint'
  | 'invalid_endpoint'
  | 'unresolved'
  | 'no_runtime_record'
  | 'not_global_unicast'
  | 'route_overlap'
  | 'routed_domain'
  | 'limit_exceeded'
  | 'not_active'
  | 'configuration_changed';

export interface TransportExclusionCoverage {
  name: string;
  driver: string;
  running: boolean;
  covered: boolean;
  reason: TransportExclusionReason | null;
  addresses: string[];
}

export interface TransportExclusionReport {
  enabled: boolean;
  configured: boolean | null;
  platform: string;
  platform_default: boolean;
  limit: number;
  addresses: string[];
  connections: TransportExclusionCoverage[];
}

export interface RoutingHistoryRevision {
  id: string;
  created_at: string;
  action: string;
  action_reference: string | null;
  connection_count: number;
  route_count: number;
  internal_dns_count: number;
  service_count: number;
  activation_state: 'pending' | 'activated' | 'failed' | 'partial' | 'unknown';
  activated_at: string | null;
}

export interface RouteChangeSet {
  previous_unknown: boolean;
  added: Array<{ connection: string; route: RouteValue }>;
  removed: Array<{ connection: string; route: RouteValue }>;
  transfers: Array<{ route: RouteValue; from_connection: string; to_connection: string }>;
  internal_dns_changes: Array<{ connection: string; before: string | null; after: string | null }>;
  service_changes: Array<{ connection: string; before: unknown[]; after: unknown[] }>;
  /** Absent before route origins existed. */
  origin_changes?: RouteOriginChange[];
}

export interface RouteChangeReview {
  saved_revision_id: string;
  activated_revision_id: string | null;
  saved_revision_unknown: boolean;
  activated_revision_unknown: boolean;
  changes: RouteChangeSet;
  interruptions: Array<{
    connection: string;
    authentication: AuthMethod;
    risk: 'automatic' | 'may_need_sign_in';
  }>;
  interruption_names: string[];
  provider: HostTunProvider;
  provider_ready: boolean;
  drift: RouteApplyStatus;
  recent_revisions: RoutingHistoryRevision[];
}

export interface RoutingHistoryPage {
  items: RoutingHistoryRevision[];
  total: number;
  limit: number;
  offset: number;
}

export interface RoutingRevisionDiff {
  revision: RoutingHistoryRevision;
  current_revision_id: string;
  changes: RouteChangeSet;
  /**
   * Restore preview only: connections created after the revision, whose routes,
   * internal DNS and services a restore clears (owner decision D4).
   */
  cleared_connections?: string[];
}

export interface RouteConflict {
  code: 'error.route_conflict';
  requested: string;
  owner: string;
  existing: string;
}

export interface VpnRouteOverlap {
  client: string;
  route: string;
  local_network: string;
}

export interface VpnSummary {
  id: string;
  name: string;
  driver: string;
  driver_label: string;
  authentication: AuthMethod;
  driver_config: Record<string, string | number | boolean | null>;
  /** Managed primary profile filename, or null for field-configured drivers. */
  profile_name: string | null;
  driver_state: string | null;
  driver_message_code: string | null;
  driver_message_arguments: Record<string, string | number | boolean> | null;
  error_code: string | null;
  tunnel_interface: string | null;
  killswitch_active: boolean | null;
  /** Whether the container answering to this name is the one TunnelBoard started. */
  container_identity: ContainerIdentity | null;
  container_identity_reason: string | null;
  container_running: boolean;
  // The same shape an operation record carries, so a sign-in left pending by an
  // operation that ended is still answerable from the connection itself.
  challenge: AuthChallenge | null;
  socks_port: number;
  credentials_configured: boolean;
  credential_store: 'available' | 'dependency_missing' | 'service_unavailable' | 'locked_or_denied' | 'operation_failed';
  automatic_credential_lookup_pending: boolean;
  automatic_credential_lookup_error: 'dependency_missing' | 'service_unavailable' | 'locked_or_denied' | 'not_found' | 'corrupt' | 'operation_failed' | 'rejected' | 'unattended' | null;
  /** A sign-in the operator asked to keep, saved only once its connection came up. */
  credential_save: { outcome: 'pending' | 'saved' | 'failed' | 'discarded'; sequence: number } | null;
  status: VpnStatus;
  health: string | null;
  socks_reachable: boolean;
  container_started_at: string | null;
  connected_since: string | null;
  last_healthy_at: string | null;
  last_disconnected_at: string | null;
  consecutive_failures: number;
  restart_count: number;
  operator_error_code: string | null;
  operator_error_arguments: Record<string, string | number | boolean> | null;
  updated_at: string;
  routes: RouteValue[];
  /**
   * The saved internal DNS server, or null when none is configured. Optional so the
   * SPA keeps working against a backend that does not report it yet.
   */
  internal_dns?: string | null;
  routes_pending_apply: boolean;
  /** Offered-network synchronization; null or absent when nothing is known yet. */
  route_sync?: RouteSyncSummary | null;
  favorite: boolean;
  group: string | null;
  services: FavoriteService[];
  legacy_checks: {
    test_hosts: string[];
    databases: Array<{ name: string; type: string; host: string; port: number }>;
  };
  resource_setup: {
    state: ResourceSetupState;
    destination: DestinationSpec | null;
    last_test: {
      revision_id: string;
      destination: DestinationSpec;
      outcome: DestinationDiagnosticOutcome;
      tested_at: string;
    } | null;
    last_test_current: boolean;
  };
}

export type FavoriteServiceProtocol = 'http' | 'https' | 'ssh' | 'tcp';
export type FavoriteServiceAction = 'open' | 'copy';
export type ServiceAvailability = 'available' | 'unavailable' | 'blocked' | 'not_tested';

export interface ServiceProbeResult {
  status: ServiceAvailability;
  category: string | null;
  started_at: string;
  completed_at: string;
  elapsed_ms: number;
  route_revision: string;
  expected_outbound_observed: boolean | null;
  stale: boolean;
}

export interface FavoriteServiceInput {
  name: string;
  protocol: FavoriteServiceProtocol;
  host: string;
  port: number;
  path: string | null;
  action: FavoriteServiceAction;
  probe_interval_seconds: 60 | 300 | 900 | 1800 | null;
  routing_pending: boolean;
}

export interface FavoriteService extends FavoriteServiceInput {
  id: string;
  address: string;
  routing_complete: boolean;
  url: string | null;
  probe: ServiceProbeResult | null;
}

export interface VpnSnapshot {
  runtime: ContainerRuntimeStatus;
  items: VpnSummary[];
  organization_revision: string;
  /**
   * False when the routing history could not be read: connections are still
   * listed, but revision-bound details are degraded. Absent from older backends.
   */
  routing_history_available?: boolean;
}

export interface ConnectionGroup {
  name: string;
  count: number;
}

export interface ConnectionOrganization {
  revision: string;
  groups: ConnectionGroup[];
  connection?: {
    name: string;
    favorite: boolean;
    group: string | null;
  };
}

export interface VpnStatusEvent {
  revision: number;
}

export interface ComposeLogs {
  client: string;
  tail: number;
  output: string;
}

export type DiagnosticTool = 'ping' | 'traceroute' | 'curl';

export interface DiagnosticResult {
  tool: DiagnosticTool;
  exit_code: number;
  output: string;
  body: string | null;
  body_bytes: number;
  body_truncated: boolean;
  content_type: string | null;
  status_code: number | null;
  download_name: string | null;
  download_base64: string | null;
}

export type DestinationInputKind = 'domain' | 'ip' | 'url';
export type DestinationDiagnosticOutcome = 'reachable' | 'degraded' | 'unreachable' | 'inconclusive';
export type DestinationStageStatus = 'passed' | 'failed' | 'blocked' | 'warning' | 'not_run';
export type DestinationEvidence = 'configured' | 'installed' | 'observed';
export type DestinationDiagnosticActionKind =
  | 'open_route_editor'
  | 'apply_routes'
  | 'open_connection'
  | 'open_routing_setup'
  | 'retry'
  | 'open_advanced_diagnostics';

export interface DestinationSpec {
  input_kind: DestinationInputKind;
  host: string;
  port: number | null;
  scheme: 'http' | 'https' | null;
  display_target: string;
}

export interface DestinationDiagnosticAction {
  kind: DestinationDiagnosticActionKind;
  client?: string;
  route_kind?: RouteKind;
  route_value?: string;
}

export interface DestinationDiagnosticStage {
  id: string;
  status: DestinationStageStatus;
  message_code: string;
  message_arguments: Record<string, string | number | boolean>;
  evidence: DestinationEvidence;
  next_action: DestinationDiagnosticAction | null;
  elapsed_ms: number | null;
}

export interface DestinationDiagnosis {
  destination: DestinationSpec;
  selected_client: string;
  owner_client: string | null;
  outcome: DestinationDiagnosticOutcome;
  stages: DestinationDiagnosticStage[];
  primary_action: DestinationDiagnosticAction | null;
}

export interface NativeServiceLogs {
  tail: number;
  output: string;
  last_error: string | null;
}

export interface RouteInput {
  kind: RouteKind;
  value: string;
  end?: string;
  alias?: string;
  transfer?: boolean;
}

export type ResourceSetupState =
  | 'needs_destination'
  | 'routes_pending'
  | 'ready_to_test'
  | 'verified'
  | 'configured_unverified';

export interface ResourceSetupRequest {
  route: RouteInput;
  destination?: string | null;
  destination_port?: number | null;
  internal_dns?: string | null;
  service?: FavoriteServiceInput | null;
}

export interface ResourceSetupPreview {
  client: string;
  routes: RouteValue[];
  conflicts: Array<{ code: string; requested: string; owner: string; existing: string }>;
  local_overlaps: Array<{ route: string; local_network: string }>;
  destination: DestinationSpec | null;
  internal_dns: string | null;
  changed_fields: string[];
  testable: boolean;
}

export interface ResourceSetupSaveResult {
  client: string;
  revision_id: string;
  added: Array<{ connection: string; route: RouteValue }>;
  removed: Array<{ connection: string; route: RouteValue }>;
  transfers: Array<{ route: RouteValue; from_connection: string; to_connection: string }>;
  destination: DestinationSpec | null;
  internal_dns: string | null;
  service: FavoriteService | null;
  activation_pending: boolean;
}

export interface ResourceTestResult {
  diagnosis: DestinationDiagnosis;
  verification: {
    revision_id: string;
    destination: DestinationSpec;
    outcome: DestinationDiagnosticOutcome;
    tested_at: string;
  } | null;
  current_revision: boolean;
}

export type CredentialUpdate = 'keep' | 'replace' | 'remove';

export interface ApiErrorBody {
  code: string;
  arguments?: Record<string, string | number | boolean>;
  owner?: string;
  existing?: string;
  requested?: string;
}

export type ConnectionGroupOutcomeStatus =
  | 'succeeded'
  | 'failed'
  | 'skipped'
  | 'authentication_cancelled';

export interface ConnectionGroupOperationResult {
  action: 'start' | 'stop' | 'restart';
  outcomes: Array<{ connection: string; status: ConnectionGroupOutcomeStatus }>;
  counts: Record<ConnectionGroupOutcomeStatus, number>;
  total: number;
  truncated: number;
  partial_failure: boolean;
}

export interface OperationRecord {
  id: string;
  kind: string;
  status: 'queued' | 'running' | 'succeeded' | 'failed';
  step: string;
  message_code: string;
  message_arguments: Record<string, string | number | boolean>;
  result: Record<string, unknown> | null;
  error_code: string | null;
  error_arguments: Record<string, string | number | boolean> | null;
  created_at: string;
  updated_at: string;
  /**
   * Present while the operation is paused for a sign-in. An interactive login is
   * a long operation with a pause in the middle, which this record already
   * expresses, so no separate transport is involved.
   */
  challenge: AuthChallenge | null;
}

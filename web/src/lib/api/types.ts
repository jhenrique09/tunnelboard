export type CheckStatus = 'ready' | 'warning' | 'missing' | 'incompatible' | 'not_checked';
export type RouteKind = 'domain' | 'ip' | 'network';

export interface SystemInfo {
  api_version: string;
  authentication: 'none';
  bind_address: string;
  csrf_token: string;
  supported_vpn_types: string[];
}

export interface CheckResult {
  id: string;
  status: CheckStatus;
  required: boolean;
  message: string;
  remediation: string | null;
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

export interface RouteValue {
  kind: RouteKind;
  value: string;
  alias?: string;
}

export interface RouteConflict {
  code: 'route_conflict';
  requested: string;
  owner: string;
  existing: string;
}

export interface VpnSummary {
  id: string;
  name: string;
  type: 'openvpn';
  socks_port: number;
  credentials_configured: boolean;
  status: 'connected' | 'connecting' | 'degraded' | 'failed' | 'stopped' | 'unknown';
  health: string | null;
  socks_reachable: boolean;
  container_started_at: string | null;
  connected_since: string | null;
  last_healthy_at: string | null;
  last_disconnected_at: string | null;
  consecutive_failures: number;
  restart_count: number;
  error: string | null;
  updated_at: string;
  routes: RouteValue[];
  routes_pending_apply: boolean;
}

export interface ComposeLogs {
  client: string;
  tail: number;
  output: string;
}

export interface NativeServiceLogs {
  tail: number;
  stdout: string;
  stderr: string;
  last_error: string | null;
}

export interface RouteInput {
  kind: RouteKind;
  value: string;
  end?: string;
  alias?: string;
  transfer?: boolean;
}

export interface ApiErrorBody {
  code: string;
  message?: string;
  owner?: string;
  existing?: string;
  requested?: string;
}

export interface OperationRecord {
  id: string;
  kind: string;
  status: 'queued' | 'running' | 'succeeded' | 'failed';
  step: string;
  message: string;
  result: Record<string, unknown> | null;
  error: string | null;
  created_at: string;
  updated_at: string;
}

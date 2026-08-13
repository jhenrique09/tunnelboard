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
  routes: RouteValue[];
}

export interface RouteInput {
  kind: RouteKind;
  value: string;
  end?: string;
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

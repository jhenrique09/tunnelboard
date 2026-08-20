import type {
  AuthMethod,
  ApiErrorBody,
  ComposeLogs,
  CredentialUpdate,
  DriverInfo,
  DiagnosticResult,
  DiagnosticTool,
  HostTunProvider,
  NativeServiceLogs,
  PrerequisiteReport,
  OperationRecord,
  RouteInput,
  RouteApplyStatus,
  RouteValue,
  SystemInfo,
  VpnSnapshot,
  VpnSummary
} from './types';

export interface Transport {
  send<T>(path: string, init?: RequestInit): Promise<T>;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: ApiErrorBody
  ) {
    super(body.message ?? body.code);
  }
}

export class HttpTransport implements Transport {
  private csrfToken: string | null = null;

  async send<T>(path: string, init: RequestInit = {}): Promise<T> {
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = new Headers(init.headers);
    const isFormData = typeof FormData !== 'undefined' && init.body instanceof FormData;
    if (init.body && !isFormData && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      if (!this.csrfToken) {
        await this.system();
      }
      headers.set('X-VPNHub-CSRF', this.csrfToken ?? '');
    }
    const response = await fetch(path, { ...init, method, headers });
    const body = (await response.json()) as T | ApiErrorBody;
    if (!response.ok) {
      throw new ApiError(response.status, body as ApiErrorBody);
    }
    return body as T;
  }

  async system(): Promise<SystemInfo> {
    const system = await this.send<SystemInfo>('/api/v1/system');
    this.csrfToken = system.csrf_token;
    return system;
  }
}

export class VpnHubClient {
  constructor(private readonly transport: Transport = new HttpTransport()) {}

  system(): Promise<SystemInfo> {
    if (this.transport instanceof HttpTransport) return this.transport.system();
    return this.transport.send('/api/v1/system');
  }

  prerequisites(): Promise<PrerequisiteReport> {
    return this.transport.send('/api/v1/prerequisites');
  }

  async drivers(): Promise<DriverInfo[]> {
    const result = await this.transport.send<{ items: DriverInfo[] }>('/api/v1/drivers');
    return result.items;
  }

  hostTunProvider(): Promise<HostTunProvider> {
    return this.transport.send('/api/v1/host-tun-provider');
  }

  /**
   * Deliver one answer, keyed by challenge id. Single use, expiry and the ban on
   * automatic retry after a rejection are enforced by the driver, not here.
   */
  submitAuth(client: string, challenge: string, fields: Record<string, string>) {
    return this.transport.send<{ accepted: boolean; client: string }>(
      `/api/v1/vpns/${encodeURIComponent(client)}/auth/${encodeURIComponent(challenge)}/submit`,
      { method: 'POST', body: JSON.stringify({ fields }) }
    );
  }

  cancelAuth(client: string, challenge: string) {
    return this.transport.send<{ cancelled: boolean; client: string }>(
      `/api/v1/vpns/${encodeURIComponent(client)}/auth/${encodeURIComponent(challenge)}/cancel`,
      { method: 'POST' }
    );
  }

  confirmGatewayCertificate(client: string, challenge: string, digest: string) {
    return this.transport.send<{
      accepted: boolean;
      client: string;
      gateway_certificate_sha256: string;
    }>(
      `/api/v1/vpns/${encodeURIComponent(client)}/gateway-certificate/${encodeURIComponent(challenge)}/confirm`,
      {
        method: 'POST',
        body: JSON.stringify({ gateway_certificate_sha256: digest })
      }
    );
  }

  checkPrerequisites(deep = false): Promise<PrerequisiteReport> {
    return this.transport.send('/api/v1/prerequisites/check', {
      method: 'POST',
      body: JSON.stringify({ deep, confirm_ephemeral_container: deep })
    });
  }

  async installSingBox(version: string): Promise<OperationRecord> {
    const result = await this.transport.send<{ operation: OperationRecord }>(
      '/api/v1/prerequisites/install-sing-box',
      { method: 'POST', body: JSON.stringify({ confirm_version: version }) }
    );
    return result.operation;
  }

  routeApplyStatus(): Promise<RouteApplyStatus> {
    return this.transport.send('/api/v1/routes/apply-status');
  }

  async applyRoutes(force = false): Promise<OperationRecord> {
    const params = force ? '?force=true' : '';
    const result = await this.transport.send<{ operation: OperationRecord }>(
      `/api/v1/routes/apply${params}`,
      { method: 'POST' }
    );
    return result.operation;
  }

  async setupRoutingService(): Promise<OperationRecord> {
    const result = await this.transport.send<{ operation: OperationRecord }>(
      '/api/v1/routing-service/setup',
      { method: 'POST' }
    );
    return result.operation;
  }

  async stopRoutingService(): Promise<OperationRecord> {
    const result = await this.transport.send<{ operation: OperationRecord }>(
      '/api/v1/routing-service/stop',
      { method: 'POST' }
    );
    return result.operation;
  }

  async uninstallRoutingService(): Promise<OperationRecord> {
    const result = await this.transport.send<{ operation: OperationRecord }>(
      '/api/v1/routing-service/uninstall',
      { method: 'POST' }
    );
    return result.operation;
  }

  vpnSnapshot(): Promise<VpnSnapshot> {
    return this.transport.send('/api/v1/vpns');
  }

  async vpns(): Promise<VpnSummary[]> {
    const result = await this.vpnSnapshot();
    return result.items;
  }

  logs(client: string, tail = 500): Promise<ComposeLogs> {
    const params = new URLSearchParams({ tail: String(tail) });
    return this.transport.send(
      `/api/v1/vpns/${encodeURIComponent(client)}/logs?${params}`
    );
  }

  diagnostic(
    client: string,
    tool: DiagnosticTool,
    target: string
  ): Promise<DiagnosticResult> {
    return this.transport.send(`/api/v1/vpns/${encodeURIComponent(client)}/diagnostics`, {
      method: 'POST',
      body: JSON.stringify({ tool, target })
    });
  }

  async shellConnection(client: string): Promise<{ url: string; protocols: string[] }> {
    const system = await this.system();
    const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return {
      url: `${scheme}//${window.location.host}/api/v1/vpns/${encodeURIComponent(client)}/shell`,
      protocols: ['vpnhub', system.csrf_token]
    };
  }

  serviceLogs(tail = 500): Promise<NativeServiceLogs> {
    const params = new URLSearchParams({ tail: String(tail) });
    return this.transport.send(`/api/v1/routing-service/logs?${params}`);
  }

  async createVpn(input: {
    name: string;
    /** Absent for a driver configured by fields rather than an imported file. */
    profile?: File | null;
    supportFiles?: File[];
    username?: string;
    password?: string;
    driver?: string;
    authentication?: string;
    driverConfig?: Record<string, string | number | boolean | null>;
  }): Promise<OperationRecord> {
    const form = new FormData();
    form.set('name', input.name);
    if (input.profile) form.set('profile', input.profile);
    for (const file of input.supportFiles ?? []) {
      form.append('support_files', file);
    }
    form.set('username', input.username ?? '');
    form.set('password', input.password ?? '');
    if (input.driver) form.set('driver', input.driver);
    if (input.authentication) form.set('authentication', input.authentication);
    form.set('driver_config', JSON.stringify(input.driverConfig ?? {}));
    const result = await this.transport.send<{ operation: OperationRecord }>('/api/v1/vpns', {
      method: 'POST',
      body: form
    });
    return result.operation;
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
    const form = new FormData();
    form.set('name', input.name);
    form.set('authentication', input.authentication);
    form.set('driver_config', JSON.stringify(input.driverConfig));
    form.set('credentials', input.credentials);
    form.set('username', input.username ?? '');
    form.set('password', input.password ?? '');
    if (input.profile) form.set('profile', input.profile);
    for (const file of input.supportFiles ?? []) form.append('support_files', file);
    return this.transport.send(
      `/api/v1/vpns/${encodeURIComponent(client)}/configuration`,
      {
        method: 'PUT',
        body: form
      }
    );
  }

  operation(id: string): Promise<OperationRecord> {
    return this.transport.send(`/api/v1/operations/${encodeURIComponent(id)}`);
  }

  async lifecycle(
    client: string,
    action: 'start' | 'stop' | 'restart' | 'test' | 'remove-container'
  ): Promise<OperationRecord> {
    const path =
      action === 'remove-container'
        ? `/api/v1/vpns/${encodeURIComponent(client)}/container`
        : `/api/v1/vpns/${encodeURIComponent(client)}/${action}`;
    const result = await this.transport.send<{ operation: OperationRecord }>(path, {
      method: action === 'remove-container' ? 'DELETE' : 'POST'
    });
    return result.operation;
  }

  async removeVpn(client: string, confirmName: string): Promise<OperationRecord> {
    const result = await this.transport.send<{ operation: OperationRecord }>(
      `/api/v1/vpns/${encodeURIComponent(client)}`,
      { method: 'DELETE', body: JSON.stringify({ confirm_name: confirmName }) }
    );
    return result.operation;
  }

  addRoute(client: string, route: RouteInput) {
    return this.transport.send<{ routes: RouteValue[]; pending_apply: boolean }>(
      `/api/v1/vpns/${encodeURIComponent(client)}/routes`,
      { method: 'POST', body: JSON.stringify(route) }
    );
  }

  updateRoute(client: string, original: RouteValue, route: RouteInput) {
    return this.transport.send<{ routes: RouteValue[]; pending_apply: boolean }>(
      `/api/v1/vpns/${encodeURIComponent(client)}/routes`,
      {
        method: 'PUT',
        body: JSON.stringify({
          ...route,
          original_kind: original.kind,
          original_value: original.value
        })
      }
    );
  }

  removeRoute(client: string, route: RouteValue) {
    const params = new URLSearchParams({ kind: route.kind, value: route.value });
    return this.transport.send<{ route: RouteValue; pending_apply: boolean }>(
      `/api/v1/vpns/${encodeURIComponent(client)}/routes?${params}`,
      { method: 'DELETE' }
    );
  }
}

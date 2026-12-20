// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { TunnelBoardClient, type Transport } from './client';
import type { ApplicationTransport, OperationName, OperationPayload } from './transport';

class RecordingTransport implements Transport {
  calls: Array<{ path: string; init?: RequestInit }> = [];

  async send<T>(path: string, init?: RequestInit): Promise<T> {
    this.calls.push({ path, init });
    if (path === '/api/v1/vpns' && init?.method === 'POST') {
      return { operation: { id: 'operation-1' } } as T;
    }
    if (path === '/api/v1/vpns' && !init) {
      return {
        runtime: {
          state: 'stopped',
          kind: 'docker',
          provider: 'orbstack',
          message: 'OrbStack is installed but not running.',
          remediation: 'Start OrbStack, then check again.',
          ready: false
        },
        items: []
      } as T;
    }
    if (path.startsWith('/api/v1/vpns/events?')) {
      return { revision: 4 } as T;
    }
    if (path.endsWith('/restart')) {
      return { operation: { id: 'restart-1' } } as T;
    }
    if (path === '/api/v1/vpns/alpha' && init?.method === 'DELETE') {
      return { operation: { id: 'remove-1' } } as T;
    }
    if (path === '/api/v1/connections/import' && init?.method === 'POST') {
      return { operation: { id: 'import-1' } } as T;
    }
    if (path.startsWith('/api/v1/routes/apply')) {
      return { operation: { id: 'apply-1' } } as T;
    }
    if (path === '/api/v1/routing-service/setup') {
      return { operation: { id: 'setup-1' } } as T;
    }
    if (path === '/api/v1/routing-service/stop') {
      return { operation: { id: 'stop-1' } } as T;
    }
    if (path === '/api/v1/routing-service/uninstall') {
      return { operation: { id: 'uninstall-1' } } as T;
    }
    if (path === '/api/v1/application/uninstall-preparation') {
      return { operation: { id: 'prepare-uninstall-1' } } as T;
    }
    if (path.startsWith('/api/v1/routing-service/logs?')) {
      return { tail: 500, stdout: '', stderr: '', last_error: null } as T;
    }
    return { items: [] } as T;
  }
}

const reviewedRoutes = {
  saved_revision_id: 'revision-123',
  interruption_names: []
};

describe('TunnelBoardClient', () => {
  it('saves exports through the selected transport and preserves cancellation', async () => {
    const archive = {
      filename: 'tunnelboard-connections.json',
      content: '{}\n',
      secret_key: null
    };
    const saves: Array<[string, string]> = [];
    let allowSave = true;
    const transport: ApplicationTransport = {
      readClipboardText: async () => '',
      writeClipboardText: async () => undefined,
      openExternal: async () => undefined,
      request: async <T>(_operation: OperationName, _payload?: OperationPayload) => archive as T,
      saveFile: async (filename, content) => {
        saves.push([filename, String(content)]);
        return allowSave;
      }
    };
    const client = new TunnelBoardClient(transport);

    await expect(client.exportConnections(['alpha'], false)).resolves.toEqual(archive);
    allowSave = false;
    await expect(client.exportConnections(['alpha'], false)).resolves.toBeNull();
    expect(saves).toEqual([
      ['tunnelboard-connections.json', '{}\n'],
      ['tunnelboard-connections.json', '{}\n']
    ]);
  });

  it('retains container runtime availability with the connection snapshot', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    const snapshot = await client.vpnSnapshot();

    expect(snapshot.runtime).toMatchObject({ state: 'stopped', ready: false });
    expect(snapshot.items).toEqual([]);
  });

  it('waits for status revisions through the selected application transport', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    await expect(client.waitForVpnStatus(3)).resolves.toEqual({ revision: 4 });
    expect(transport.calls[0].path).toBe('/api/v1/vpns/events?after=3');
  });

  it('keeps guided diagnostics and cancellation behind the typed transport', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    await client.diagnoseDestination('client one', 'service.example.com', 443);
    await client.cancelDestinationDiagnostic('client one');

    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/vpns/client%20one/destination-diagnostics',
      init: { method: 'POST', body: JSON.stringify({ destination: 'service.example.com', port: 443 }) }
    });
    expect(transport.calls[1]).toMatchObject({
      path: '/api/v1/vpns/client%20one/destination-diagnostics',
      init: { method: 'DELETE' }
    });
  });

  it('keeps route mutations behind the transport abstraction', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.addRoute('client one', {
      kind: 'ip',
      value: '10.0.0.1',
      alias: 'servicename.internal'
    });
    expect(transport.calls[0].path).toBe('/api/v1/vpns/client%20one/routes');
    expect(transport.calls[0].init?.method).toBe('POST');
    expect(transport.calls[0].init?.body).toBe(
      JSON.stringify({ kind: 'ip', value: '10.0.0.1', alias: 'servicename.internal' })
    );
  });

  it('encodes route values in delete query parameters', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.removeRoute('alpha', { kind: 'network', value: '10.0.0.0/24' });
    expect(transport.calls[0].path).toContain('value=10.0.0.0%2F24');
  });

  it('sends OpenVPN onboarding as local multipart data', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const operation = await client.createVpn({
      name: 'alpha',
      profile: new File(['client\nremote 203.0.113.10 1194\n'], 'alpha.ovpn'),
      supportFiles: [new File(['certificate'], 'ca.pem')],
      username: 'alice',
      password: 'secret'
    });
    expect(operation.id).toBe('operation-1');
    expect(transport.calls[0].init?.body).toBeInstanceOf(FormData);
    expect((transport.calls[0].init?.body as FormData).getAll('support_files')).toHaveLength(1);
  });

  it('uses typed JSON export and multipart archive import operations', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.exportConnections(['alpha'], true);
    const archive = new File(['{}'], 'connections.json', { type: 'application/json' });
    await client.inspectConnectionArchive(archive);
    const operation = await client.importConnections(archive, ['alpha'], 'secret-key', true);

    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/connections/export',
      init: {
        method: 'POST',
        body: JSON.stringify({ connections: ['alpha'], include_credentials: true })
      }
    });
    expect(transport.calls[1].path).toBe('/api/v1/connections/import/inspect');
    expect(transport.calls[1].init?.body).toBeInstanceOf(FormData);
    const imported = transport.calls[2].init?.body as FormData;
    expect(imported.get('connections')).toBe('["alpha"]');
    expect(imported.get('secret_key')).toBe('secret-key');
    expect(operation.id).toBe('import-1');
  });

  it('maps lifecycle actions to explicit API operations', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const operation = await client.lifecycle('alpha', 'restart');
    expect(operation.id).toBe('restart-1');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/vpns/alpha/restart',
      init: { method: 'POST' }
    });
  });

  it('reads bounded logs for the complete Compose project', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.logs('client one', 250);
    expect(transport.calls[0].path).toBe('/api/v1/vpns/client%20one/logs?tail=250');
    expect(transport.calls[0].init).toBeUndefined();
  });

  it('runs an explicit container diagnostic', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.diagnostic('alpha', 'curl', 'https://example.com/');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/vpns/alpha/diagnostics',
      init: {
        method: 'POST',
        body: JSON.stringify({
          tool: 'curl',
          target: 'https://example.com/'
        })
      }
    });
  });

  it('requires the client name in the full removal request', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const operation = await client.removeVpn('alpha', 'alpha');
    expect(operation.id).toBe('remove-1');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/vpns/alpha',
      init: { method: 'DELETE', body: JSON.stringify({ confirm_name: 'alpha' }) }
    });
  });

  it('runs prerequisite checks without the removed deep probe fields', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    await client.checkPrerequisites();

    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/prerequisites/check',
      init: { method: 'POST', body: JSON.stringify({ runtime: 'auto' }) }
    });
  });

  it('reads and updates application preferences through the typed transport', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    await client.applicationPreferences();
    await client.updateApplicationPreferences({
      show_in_tray: false,
      start_at_login: true,
      locale: 'pt-BR',
      unavailable_page: false
    });

    expect(transport.calls).toEqual([
      { path: '/api/v1/preferences', init: undefined },
      {
        path: '/api/v1/preferences',
        init: {
          method: 'PUT',
          body: JSON.stringify({ show_in_tray: false, start_at_login: true, locale: 'pt-BR', unavailable_page: false })
        }
      }
    ]);
  });

  it('reads the unavailable page and changes its certificate as operations', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    await client.unavailablePage();
    await client.installUnavailablePageCertificate();
    await client.removeUnavailablePageCertificate();

    expect(transport.calls).toEqual([
      { path: '/api/v1/unavailable-page', init: undefined },
      { path: '/api/v1/unavailable-page/certificate', init: { method: 'POST' } },
      { path: '/api/v1/unavailable-page/certificate', init: { method: 'DELETE' } }
    ]);
  });

  it('starts route activation as an explicit operation', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const operation = await client.applyRoutes(reviewedRoutes);
    expect(operation.id).toBe('apply-1');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/routes/apply',
      init: {
        method: 'POST',
        body: JSON.stringify({
          expected_revision_id: 'revision-123',
          acknowledged_connections: []
        })
      }
    });
  });

  it('reads the global pending route state independently of connection cards', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.routeApplyStatus();
    expect(transport.calls[0].path).toBe('/api/v1/routes/apply-status');
    expect(transport.calls[0].init).toBeUndefined();
  });

  it('reads the experimental transport exclusion coverage without side effects', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.transportExclusionReport();
    expect(transport.calls[0].path).toBe('/api/v1/routes/transport-exclusion');
    expect(transport.calls[0].init).toBeUndefined();
  });

  it('marks a full route reapply explicitly while using the same endpoint', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const operation = await client.applyRoutes(reviewedRoutes, true);
    expect(operation.id).toBe('apply-1');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/routes/apply?force=true',
      init: {
        method: 'POST',
        body: JSON.stringify({
          expected_revision_id: 'revision-123',
          acknowledged_connections: []
        })
      }
    });
  });

  it('applies exactly the reviewed revision and acknowledged interruption set', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const review = {
      saved_revision_id: 'revision-123',
      interruption_names: ['alpha', 'beta']
    };

    await client.applyRoutes(review);

    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/routes/apply',
      init: {
        method: 'POST',
        body: JSON.stringify({
          expected_revision_id: 'revision-123',
          acknowledged_connections: ['alpha', 'beta']
        })
      }
    });
  });

  it('bounds route history pagination in the typed HTTP operation', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    await client.routingHistory(50, 100);

    expect(transport.calls[0].path).toBe('/api/v1/routes/history?limit=50&offset=100');
  });

  it('keeps routing service setup separate from route activation', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const operation = await client.setupRoutingService();
    expect(operation.id).toBe('setup-1');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/routing-service/setup',
      init: { method: 'POST' }
    });
  });

  it('keeps stopping routing separate from removing the service', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const stopped = await client.stopRoutingService();
    const removed = await client.uninstallRoutingService();
    expect(stopped.id).toBe('stop-1');
    expect(removed.id).toBe('uninstall-1');
    expect(transport.calls.map((call) => call.path)).toEqual([
      '/api/v1/routing-service/stop',
      '/api/v1/routing-service/uninstall'
    ]);
    expect(transport.calls.every((call) => call.init?.method === 'POST')).toBe(true);
  });

  it('prepares native application uninstall through one operation', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);

    const operation = await client.prepareUninstall();

    expect(operation.id).toBe('prepare-uninstall-1');
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/application/uninstall-preparation',
      init: { method: 'POST' }
    });
  });

  it('reads bounded native service logs', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.serviceLogs(250);
    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/routing-service/logs?tail=250'
    });
  });

  it('saves route edits with the original identity', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const original = { kind: 'ip' as const, value: '10.0.0.7/32', alias: 'old.internal' };
    const replacement = { kind: 'ip' as const, value: '10.0.0.8', alias: 'new.internal' };

    await client.updateRoute('alpha', original, replacement);

    expect(transport.calls[0]).toMatchObject({
      path: '/api/v1/vpns/alpha/routes',
      init: {
        method: 'PUT',
        body: JSON.stringify({
          ...replacement,
          original_kind: 'ip',
          original_value: '10.0.0.7/32'
        })
      }
    });
  });
});

describe('VPN route synchronization', () => {
  const fingerprint = 'a'.repeat(64);

  async function exercise(client: TunnelBoardClient) {
    await client.routeSyncStatus('customer a');
    await client.routeSyncReview('customer a');
    await client.routeSyncCheck('customer a');
    await client.routeSyncSave('customer a', {
      expected_fingerprint: fingerprint,
      expected_revision: 'revision-7',
      add: ['10.20.0.0/16'],
      remove: ['10.30.0.0/16'],
      ignore: ['10.40.0.0/16']
    });
    await client.routeSyncMarkReviewed('customer a', fingerprint);
    await client.routeSyncSettings('customer a', 'notify');
    await client.routeSyncRestoreIgnored('customer a', ['10.40.0.0/16']);
    await client.routeSyncRestoreIgnored('customer a', null);
    await client.setRouteOrigin('customer a', '10.20.0.0/16', 'manual', 'revision-7');
    await client.clearRouteOrigins('revision-7');
    await client.clearRouteOrigins();
    await client.takeUiActions();
  }

  it('maps every operation to its HTTP path, method, and body', async () => {
    const transport = new RecordingTransport();
    await exercise(new TunnelBoardClient(transport));
    const calls = transport.calls.map(({ path, init }) => ({
      path,
      method: init?.method ?? 'GET',
      body: init?.body === undefined ? undefined : JSON.parse(String(init.body))
    }));

    expect(calls).toEqual([
      { path: '/api/v1/vpns/customer%20a/route-sync', method: 'GET', body: undefined },
      { path: '/api/v1/vpns/customer%20a/route-sync/review', method: 'GET', body: undefined },
      { path: '/api/v1/vpns/customer%20a/route-sync/check', method: 'POST', body: undefined },
      {
        path: '/api/v1/vpns/customer%20a/route-sync/save',
        method: 'POST',
        body: {
          expected_fingerprint: fingerprint,
          expected_revision: 'revision-7',
          add: ['10.20.0.0/16'],
          remove: ['10.30.0.0/16'],
          ignore: ['10.40.0.0/16']
        }
      },
      { path: '/api/v1/vpns/customer%20a/route-sync/mark-reviewed', method: 'POST', body: { expected_fingerprint: fingerprint } },
      { path: '/api/v1/vpns/customer%20a/route-sync/settings', method: 'PUT', body: { mode: 'notify' } },
      { path: '/api/v1/vpns/customer%20a/route-sync/ignored/restore', method: 'POST', body: { networks: ['10.40.0.0/16'] } },
      { path: '/api/v1/vpns/customer%20a/route-sync/ignored/restore', method: 'POST', body: { networks: null } },
      {
        path: '/api/v1/vpns/customer%20a/routes/origin',
        method: 'POST',
        body: { value: '10.20.0.0/16', origin: 'manual', expected_revision: 'revision-7' }
      },
      { path: '/api/v1/routes/origins/clear', method: 'POST', body: { expected_revision: 'revision-7' } },
      { path: '/api/v1/routes/origins/clear', method: 'POST', body: { expected_revision: null } },
      { path: '/api/v1/ui-actions/take', method: 'POST', body: undefined }
    ]);
  });

  it('sends the desktop bridge the operation name and a client-addressed payload', async () => {
    const requests: Array<{ operation: OperationName; payload?: OperationPayload }> = [];
    const transport: ApplicationTransport = {
      readClipboardText: async () => '',
      writeClipboardText: async () => undefined,
      openExternal: async () => undefined,
      saveFile: async () => true,
      request: async <T>(operation: OperationName, payload?: OperationPayload) => {
        requests.push({ operation, payload });
        return { items: [{ kind: 'route_review', connection: 'customer-a' }] } as T;
      }
    };
    const client = new TunnelBoardClient(transport);
    await exercise(client);

    expect(requests).toEqual([
      { operation: 'route_sync_status', payload: { client: 'customer a' } },
      { operation: 'route_sync_review', payload: { client: 'customer a' } },
      { operation: 'route_sync_check', payload: { client: 'customer a' } },
      {
        operation: 'route_sync_save',
        payload: {
          client: 'customer a',
          expected_fingerprint: fingerprint,
          expected_revision: 'revision-7',
          add: ['10.20.0.0/16'],
          remove: ['10.30.0.0/16'],
          ignore: ['10.40.0.0/16']
        }
      },
      { operation: 'route_sync_mark_reviewed', payload: { client: 'customer a', expected_fingerprint: fingerprint } },
      { operation: 'route_sync_settings', payload: { client: 'customer a', mode: 'notify' } },
      { operation: 'route_sync_restore_ignored', payload: { client: 'customer a', networks: ['10.40.0.0/16'] } },
      { operation: 'route_sync_restore_ignored', payload: { client: 'customer a', networks: null } },
      {
        operation: 'route_origin_set',
        payload: { client: 'customer a', value: '10.20.0.0/16', origin: 'manual', expected_revision: 'revision-7' }
      },
      { operation: 'route_origin_clear_all', payload: { expected_revision: 'revision-7' } },
      { operation: 'route_origin_clear_all', payload: { expected_revision: null } },
      { operation: 'take_ui_actions', payload: {} }
    ]);
    await expect(client.takeUiActions()).resolves.toEqual([{ kind: 'route_review', connection: 'customer-a' }]);
  });
});

describe('driver and sign-in endpoints', () => {
  it('reads the driver catalogue as items', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.drivers();
    expect(transport.calls[0].path).toBe('/api/v1/drivers');
    expect(transport.calls[0].init).toBeUndefined();
  });

  it('reads the host TUN provider without mutating anything', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.hostTunProvider();
    expect(transport.calls[0].path).toBe('/api/v1/host-tun-provider');
  });

  it('addresses a sign-in answer by client and challenge, both encoded', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.submitAuth('client one', 'ch/1', { password: 'hunter2' });
    expect(transport.calls[0].path).toBe('/api/v1/vpns/client%20one/auth/ch%2F1/submit');
    expect(transport.calls[0].init?.method).toBe('POST');
    expect(transport.calls[0].init?.body).toBe(
      JSON.stringify({ fields: { password: 'hunter2' }, remember: false })
    );
  });

  it('sends the explicit choice to save a sign-in for the next connection', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.submitAuth('alpha', 'challenge-1', { username: 'ana', password: 'hunter2' }, true);
    expect(JSON.parse(String(transport.calls[0].init?.body)).remember).toBe(true);
  });

  it('never puts the answer in the request path', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.submitAuth('alpha', 'challenge-1', { password: 'hunter2' });
    expect(transport.calls[0].path).not.toContain('hunter2');
  });

  it('cancels a sign-in explicitly', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.cancelAuth('alpha', 'challenge-1');
    expect(transport.calls[0].path).toBe('/api/v1/vpns/alpha/auth/challenge-1/cancel');
    expect(transport.calls[0].init?.method).toBe('POST');
  });

  it('creates a gateway connection with typed options and no profile part', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.createVpn({
      name: 'customer-a',
      driver: 'fortinet',
      authentication: 'saml',
      driverConfig: { gateway: 'vpn.example', sso_port: 8020 }
    });
    const body = transport.calls[0].init?.body as FormData;
    expect(body.get('driver')).toBe('fortinet');
    expect(body.get('authentication')).toBe('saml');
    expect(body.get('driver_config')).toBe(
      JSON.stringify({ gateway: 'vpn.example', sso_port: 8020 })
    );
    expect(body.has('profile')).toBe(false);
  });

  it('updates an existing gateway connection without putting options in the path', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.updateVpnConfiguration('customer a', {
      name: 'department-vpn',
      authentication: 'saml',
      credentials: 'replace',
      username: 'alice',
      password: 'secret',
      driverConfig: {
        gateway: 'vpn.department.example',
        port: 443,
        sso_port: 8020
      }
    });

    expect(transport.calls[0].path).toBe('/api/v1/vpns/customer%20a/configuration');
    expect(transport.calls[0].init?.method).toBe('PUT');
    const body = transport.calls[0].init?.body as FormData;
    expect(body.get('name')).toBe('department-vpn');
    expect(body.get('authentication')).toBe('saml');
    expect(body.get('driver_config')).toBe(
      JSON.stringify({
        gateway: 'vpn.department.example',
        port: 443,
        sso_port: 8020
      })
    );
    expect(body.get('credentials')).toBe('replace');
    expect(body.get('username')).toBe('alice');
    expect(body.get('password')).toBe('secret');
  });

  it('replaces an imported profile and its support bundle in one edit request', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    const profile = new File(['client'], 'replacement.ovpn');
    const support = new File(['ca'], 'ca.pem');
    await client.updateVpnConfiguration('alpha', {
      name: 'alpha',
      authentication: 'password',
      credentials: 'keep',
      driverConfig: {},
      profile,
      supportFiles: [support]
    });

    const body = transport.calls[0].init?.body as FormData;
    expect(body.get('profile')).toBe(profile);
    expect(body.getAll('support_files')).toEqual([support]);
  });

  it('still sends the profile for a driver that imports one', async () => {
    const transport = new RecordingTransport();
    const client = new TunnelBoardClient(transport);
    await client.createVpn({
      name: 'alpha',
      driver: 'openvpn',
      profile: new File(['client'], 'alpha.ovpn')
    });
    const body = transport.calls[0].init?.body as FormData;
    expect(body.has('profile')).toBe(true);
    expect(body.get('driver_config')).toBe('{}');
  });
});

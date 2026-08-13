import { describe, expect, it } from 'vitest';
import { VpnHubClient, type Transport } from './client';

class RecordingTransport implements Transport {
  calls: Array<{ path: string; init?: RequestInit }> = [];

  async send<T>(path: string, init?: RequestInit): Promise<T> {
    this.calls.push({ path, init });
    if (path.endsWith('/routes/preview')) {
      return { routes: [], conflicts: [] } as T;
    }
    return { items: [] } as T;
  }
}

describe('VpnHubClient', () => {
  it('keeps route mutations behind the transport abstraction', async () => {
    const transport = new RecordingTransport();
    const client = new VpnHubClient(transport);
    await client.previewRoute('client one', { kind: 'ip', value: '10.0.0.1' });
    expect(transport.calls[0].path).toBe('/api/v1/vpns/client%20one/routes/preview');
    expect(transport.calls[0].init?.method).toBe('POST');
  });

  it('encodes route values in delete query parameters', async () => {
    const transport = new RecordingTransport();
    const client = new VpnHubClient(transport);
    await client.removeRoute('alpha', { kind: 'network', value: '10.0.0.0/24' });
    expect(transport.calls[0].path).toContain('value=10.0.0.0%2F24');
  });
});

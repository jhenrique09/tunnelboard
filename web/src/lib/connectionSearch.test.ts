import { describe, expect, it } from 'vitest';
import { organizedConnections, searchConnections, searchTokens } from './connectionSearch';
import type { VpnSummary } from './api/types';

function vpn(overrides: Partial<VpnSummary> = {}): VpnSummary {
  return {
    id: 'customer-a', name: 'customer-a', driver: 'openvpn', driver_label: 'OpenVPN',
    authentication: 'password', driver_config: {}, profile_name: null, driver_state: null,
    driver_message_code: null, driver_message_arguments: null, error_code: null,
    tunnel_interface: null, killswitch_active: null, container_identity: null,
    container_identity_reason: null, container_running: false, challenge: null, socks_port: 1081,
    credentials_configured: false, credential_store: 'available', automatic_credential_lookup_pending: false,
    automatic_credential_lookup_error: null, status: 'stopped', health: null, socks_reachable: false,
    credential_save: null,
    container_started_at: null, connected_since: null, last_healthy_at: null,
    last_disconnected_at: null, consecutive_failures: 0, restart_count: 0,
    operator_error_code: null, operator_error_arguments: null, updated_at: '',
    routes: [], routes_pending_apply: false, favorite: false, group: null,
    services: [], legacy_checks: { test_hosts: [], databases: [] },
    resource_setup: {
      state: 'needs_destination', destination: null, last_test: null, last_test_current: false
    },
    ...overrides
  };
}

describe('connection search', () => {
  it('normalizes accents and requires every token', () => {
    expect(searchTokens('  Dév   VPN ')).toEqual(['dev', 'vpn']);
    const match = vpn({ group: 'Dévelopment', routes: [{ kind: 'domain', value: 'api.example.com' }] });
    expect(searchConnections([match], 'dev api')).toHaveLength(1);
    expect(searchConnections([match], 'dev missing')).toEqual([]);
  });

  it('finds route aliases and available service fields without indexing secrets', () => {
    const match = vpn({
      routes: [{ kind: 'ip', value: '192.0.2.20', alias: 'database.example.com' }],
      driver_config: { gateway: 'secret-gateway.example.net', tenant: 'private-tenant' }
    });
    Object.assign(match, { services: [{ name: 'Issue tracker', host: 'tracker.example.com', port: 8443 }] });
    expect(searchConnections([match], 'database')[0]?.matchedBy).toBe('database.example.com');
    expect(searchConnections([match], 'tracker 8443')).toHaveLength(1);
    expect(searchConnections([match], 'secret-gateway')).toEqual([]);
    expect(searchConnections([match], 'private-tenant')).toEqual([]);
  });

  it('omits match context when the connection name itself satisfies the query', () => {
    const match = vpn({ name: 'Development VPN', group: 'Development' });
    expect(searchConnections([match], 'development')[0]?.matchedBy).toBeNull();
  });

  it('ranks exact names, prefixes, favorites, services, then stable names', () => {
    const items = [
      vpn({ id: 'zeta', name: 'zeta', routes: [{ kind: 'domain', value: 'alpha.example.com' }] }),
      vpn({ id: 'favorite', name: 'favorite', favorite: true, routes: [{ kind: 'domain', value: 'alpha.example.net' }] }),
      vpn({ id: 'prefix', name: 'alpha-prefix' }),
      vpn({ id: 'exact', name: 'alpha' })
    ];
    expect(searchConnections(items, 'alpha').map((item) => item.vpn.name)).toEqual([
      'alpha', 'alpha-prefix', 'favorite', 'zeta'
    ]);
  });

  it('builds favorites, alphabetic groups, and ungrouped sections with status filters', () => {
    const items = [
      vpn({ id: 'one', name: 'one', favorite: true, group: 'Support' }),
      vpn({ id: 'two', name: 'two', group: 'Development' }),
      vpn({ id: 'three', name: 'three' })
    ];
    expect(organizedConnections(items, 'all', new Set(), new Set()).map((group) => group.key)).toEqual([
      'favorites', 'group:development', 'group:support', 'ungrouped'
    ]);
    const visibleIds = organizedConnections(items, 'all', new Set(), new Set())
      .flatMap((group) => group.items.map((item) => item.id));
    expect(visibleIds).toEqual(['one', 'two', 'one', 'three']);
    expect(organizedConnections(items, 'attention', new Set(['two']), new Set()).flatMap((group) => group.items).map((item) => item.id)).toEqual(['two']);
  });

  it('filters to connections that need a route review, keeping full group membership', () => {
    const items = [
      vpn({ id: 'one', name: 'one', group: 'Support' }),
      vpn({ id: 'two', name: 'two', group: 'Support' }),
      vpn({ id: 'three', name: 'three' })
    ];
    const sections = organizedConnections(items, 'route_review', new Set(), new Set(), new Set(['two']));

    expect(sections.flatMap((group) => group.items).map((item) => item.id)).toEqual(['two']);
    expect(sections.find((group) => group.key === 'group:support')?.members.map((item) => item.id)).toEqual(['one', 'two']);
    expect(organizedConnections(items, 'route_review', new Set(), new Set()).flatMap((group) => group.items)).toEqual([]);
  });

  it('keeps groups that differ only by accents apart, as the backend does', () => {
    const items = [
      vpn({ id: 'one', name: 'one', group: 'Café' }),
      vpn({ id: 'two', name: 'two', group: 'Cafe' }),
      vpn({ id: 'three', name: 'three', group: 'CAFE' })
    ];
    const sections = organizedConnections(items, 'all', new Set(), new Set());

    expect(sections.map((section) => section.members.map((item) => item.id))).toEqual([['two', 'three'], ['one']]);
    expect(new Set(sections.map((section) => section.key)).size).toBe(2);
  });

  it('lists a favorite in Favorites and in its group, with full membership', () => {
    const items = [
      vpn({ id: 'one', name: 'one', favorite: true, group: 'Support' }),
      vpn({ id: 'two', name: 'two', group: 'Support' })
    ];
    const sections = organizedConnections(items, 'all', new Set(), new Set());
    const support = sections.find((section) => section.key === 'group:support');
    expect(sections.find((section) => section.key === 'favorites')?.items.map((item) => item.id)).toEqual(['one']);
    expect(support?.items.map((item) => item.id)).toEqual(['one', 'two']);
    expect(support?.members.map((item) => item.id)).toEqual(['one', 'two']);
  });

  it('keeps a group whose members are all favorites', () => {
    const items = [
      vpn({ id: 'one', name: 'one', favorite: true, group: 'Support' }),
      vpn({ id: 'two', name: 'two', favorite: true, group: 'Support' })
    ];
    const sections = organizedConnections(items, 'all', new Set(), new Set());
    expect(sections.map((section) => section.key)).toEqual(['favorites', 'group:support']);
    expect(sections[1]?.members.map((item) => item.id)).toEqual(['one', 'two']);
  });

  it('filters rows by status but never a group\'s membership', () => {
    const items = [
      vpn({ id: 'failing', name: 'failing', group: 'Support', status: 'failed' }),
      vpn({ id: 'running', name: 'running', group: 'Support', favorite: true, status: 'connected', container_running: true }),
      vpn({ id: 'idle', name: 'idle', group: 'Support' })
    ];
    const attention = new Set(['failing']);
    const active = new Set(['running']);
    const expected: Record<'all' | 'attention' | 'active' | 'idle', string[]> = {
      all: ['failing', 'running', 'idle'],
      attention: ['failing'],
      active: ['running'],
      idle: ['idle']
    };
    for (const filter of ['all', 'attention', 'active', 'idle'] as const) {
      const support = organizedConnections(items, filter, attention, active)
        .find((section) => section.key === 'group:support');
      expect(support?.items.map((item) => item.id)).toEqual(expected[filter]);
      expect(support?.members.map((item) => item.id)).toEqual(['failing', 'running', 'idle']);
    }
  });

  it('keeps a group section when the filter hides all of its rows', () => {
    const items = [vpn({ id: 'idle', name: 'idle', group: 'Support' })];
    const sections = organizedConnections(items, 'attention', new Set(), new Set());
    expect(sections.map((section) => section.key)).toEqual(['group:support']);
    expect(sections[0]?.items).toEqual([]);
    expect(sections[0]?.members.map((item) => item.id)).toEqual(['idle']);
  });
});

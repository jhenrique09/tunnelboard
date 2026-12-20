// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { RouteValue, VpnSummary } from '#lib/api/types.ts';
import { validateRouteOwnership } from '#lib/routeValidation.ts';

function vpn(name: string, routes: RouteValue[] = []): VpnSummary {
  return { id: name, name, routes } as VpnSummary;
}

describe('route validation', () => {
  it('normalizes domains, individual addresses, and IPv4 ranges locally', () => {
    const owner = vpn('beta');
    expect(
      validateRouteOwnership(owner, [owner], {
        kind: 'domain',
        value: 'Portal.Department.Example.'
      }).routes
    ).toEqual([{ kind: 'domain', value: 'portal.department.example' }]);
    expect(
      validateRouteOwnership(owner, [owner], {
        kind: 'ip',
        value: '2001:0db8::1'
      }).routes
    ).toEqual([{ kind: 'ip', value: '2001:db8::1/128' }]);
    expect(
      validateRouteOwnership(owner, [owner], {
        kind: 'network',
        value: '10.0.0.1',
        end: '10.0.0.6'
      }).routes.map((route) => route.value)
    ).toEqual(['10.0.0.1/32', '10.0.0.2/31', '10.0.0.4/31', '10.0.0.6/32']);
    expect(
      validateRouteOwnership(owner, [owner], {
        kind: 'network',
        value: '10.0.0.7'
      }).routes
    ).toEqual([{ kind: 'network', value: '10.0.0.7/32' }]);
  });

  it('detects wildcard domain, alias, and CIDR ownership conflicts', () => {
    const alpha = vpn('alpha', [
      { kind: 'domain', value: '*.corp.internal' },
      { kind: 'ip', value: '10.0.0.8/32', alias: 'database.internal' },
      { kind: 'network', value: '10.1.0.0/24' }
    ]);
    const beta = vpn('beta');

    expect(
      validateRouteOwnership(beta, [alpha, beta], {
        kind: 'domain',
        value: 'apps.corp.internal'
      }).conflicts[0]
    ).toMatchObject({ owner: 'alpha', existing: '*.corp.internal' });
    expect(
      validateRouteOwnership(beta, [alpha, beta], {
        kind: 'domain',
        value: 'database.internal'
      }).conflicts[0]
    ).toMatchObject({ owner: 'alpha', existing: 'database.internal' });
    expect(
      validateRouteOwnership(beta, [alpha, beta], {
        kind: 'ip',
        value: '10.1.0.9'
      }).conflicts[0]
    ).toMatchObject({ owner: 'alpha', existing: '10.1.0.0/24' });
  });

  it('removes the edited route from same-owner alias validation', () => {
    const original: RouteValue = {
      kind: 'ip',
      value: '10.0.0.7/32',
      alias: 'old.internal'
    };
    const owner = vpn('alpha', [original]);
    const result = validateRouteOwnership(
      owner,
      [owner],
      { kind: 'ip', value: '10.0.0.7', alias: 'new.internal' },
      original
    );
    expect(result.error).toBe('');
    expect(result.routes[0]).toEqual({
      kind: 'ip',
      value: '10.0.0.7/32',
      alias: 'new.internal'
    });
  });

  it('rejects host bits and invalid aliases before save', () => {
    const owner = vpn('alpha');
    expect(
      validateRouteOwnership(owner, [owner], {
        kind: 'network',
        value: '10.0.0.1/24'
      }).error
    ).toContain('host bits');
    expect(
      validateRouteOwnership(owner, [owner], {
        kind: 'ip',
        value: '10.0.0.1',
        alias: '*.internal'
      }).error
    ).toContain('valid domain');
  });

  it('warns for both fixed addresses and ranges overlapping a host network', () => {
    const owner = vpn('alpha');
    const localNetworks = ['192.168.50.0/24', '2001:db8:1::/64'];

    expect(
      validateRouteOwnership(
        owner,
        [owner],
        { kind: 'ip', value: '192.168.50.210' },
        undefined,
        localNetworks
      ).localOverlaps
    ).toEqual(['192.168.50.0/24']);
    expect(
      validateRouteOwnership(
        owner,
        [owner],
        { kind: 'network', value: '192.168.50.128/25' },
        undefined,
        localNetworks
      ).localOverlaps
    ).toEqual(['192.168.50.0/24']);
  });
});

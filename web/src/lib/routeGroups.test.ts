// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { RouteSyncReview, RouteSyncRow, RouteValue } from '#lib/api/types.ts';
import {
  groupRoutes,
  isVpnRoute,
  manageableNetworks,
  routeFilterAvailable,
  routeOrigin,
  routesAreGrouped,
  visibleRouteGroups
} from './routeGroups';

const manualDomain: RouteValue = { kind: 'domain', value: 'intranet.example.com', origin: 'manual' };
const legacyNetwork: RouteValue = { kind: 'network', value: '10.10.0.0/16' };
const vpnFirst: RouteValue = { kind: 'network', value: '10.20.0.0/16', origin: 'vpn' };
const manualHost: RouteValue = { kind: 'ip', value: '10.30.0.8/32', alias: 'db.internal', origin: 'manual' };
const vpnSecond: RouteValue = { kind: 'network', value: '10.40.0.0/24', origin: 'vpn' };

function row(overrides: Partial<RouteSyncRow>): RouteSyncRow {
  return {
    network: '10.0.0.0/8', kind: 'network', type: 'new', selected: true, conflict: null, host_overlap: null,
    declined: false, manageable: false, covered_by: null, ...overrides
  };
}

describe('route groups', () => {
  it('treats a route without an origin as added by you', () => {
    expect(routeOrigin(legacyNetwork)).toBe('manual');
    expect(isVpnRoute(vpnFirst)).toBe(true);
    expect(isVpnRoute(manualHost)).toBe(false);
  });

  it('keeps manual routes in their stored order when VPN routes are interleaved', () => {
    const routes = [manualDomain, vpnFirst, legacyNetwork, vpnSecond, manualHost];

    expect(groupRoutes(routes)).toEqual({
      manual: [manualDomain, legacyNetwork, manualHost],
      vpn: [vpnFirst, vpnSecond]
    });
  });

  it('shows one ungrouped list until a connection has a route from the VPN', () => {
    const routes = [manualDomain, legacyNetwork];

    expect(routesAreGrouped(routes)).toBe(false);
    expect(routeFilterAvailable(routes)).toBe(false);
    expect(visibleRouteGroups(routes, 'vpn')).toEqual([{ key: 'manual', routes }]);
  });

  it('shows both groups with their routes and filters to one group at a time', () => {
    const routes = [manualDomain, vpnFirst, manualHost];

    expect(routeFilterAvailable(routes)).toBe(true);
    expect(visibleRouteGroups(routes, 'all').map((group) => [group.key, group.routes.length])).toEqual([
      ['manual', 2],
      ['vpn', 1]
    ]);
    expect(visibleRouteGroups(routes, 'vpn')).toEqual([{ key: 'vpn', routes: [vpnFirst] }]);
    expect(visibleRouteGroups(routes, 'manual')).toEqual([{ key: 'manual', routes: [manualDomain, manualHost] }]);
  });

  it('never leaves a list blank when only VPN routes exist', () => {
    const routes = [vpnFirst, vpnSecond];

    expect(routeFilterAvailable(routes)).toBe(false);
    expect(visibleRouteGroups(routes, 'manual')).toEqual([{ key: 'vpn', routes }]);
  });

  it('offers to hand a manual route to the VPN only where the review marks it manageable', () => {
    const review = {
      rows: [
        row({ network: '10.10.0.0/16', type: 'covered_by_manual', manageable: true, covered_by: '10.10.0.0/16' }),
        row({ network: '10.30.1.0/24', type: 'covered_by_manual', manageable: false, covered_by: '10.30.0.0/16' }),
        row({ network: '10.50.0.0/16', type: 'new', manageable: false })
      ]
    } as RouteSyncReview;

    expect([...manageableNetworks(review)]).toEqual(['10.10.0.0/16']);
    expect(manageableNetworks(null).size).toBe(0);
  });
});

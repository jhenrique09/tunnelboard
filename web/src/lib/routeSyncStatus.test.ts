// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { RouteSyncSummary } from '#lib/api/types.ts';
import { applyLocale } from '#lib/i18n.ts';
import {
  needsRouteReview,
  routeReviewConnections,
  routeSyncCheckedLine,
  routeSyncCountRows,
  routeSyncInstrumentation,
  routeSyncStatusLine,
  routeUpdateMark,
  routeUpdatesMenuText
} from './routeSyncStatus';

function summary(overrides: Partial<RouteSyncSummary> = {}): RouteSyncSummary {
  return {
    status: 'changes_available', severity: 'info', mode: 'notify', live: true, image_supported: true,
    checked_at: '2026-12-20T12:00:00Z', reviewed_at: null, changing: false, full_tunnel: false,
    empty_offer: false, truncated: false, offer_count: 4, domain_count: 0, new_count: 3, withdrawn_count: 0,
    counts: { new: 3, vpn_current: 1 }, connected_to_ready_seconds: 4.4, largest_offer: 12, ...overrides
  };
}

function locale(value: 'en' | 'pt-BR') {
  const values = new Map<string, string>();
  vi.stubGlobal('navigator', { languages: ['en-US'] });
  vi.stubGlobal('document', { documentElement: { lang: '', dir: '' } });
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, item: string) => values.set(key, item)
  });
  applyLocale(value);
}

afterEach(() => vi.unstubAllGlobals());

describe('route update indicators', () => {
  it('marks only connections with changes or a first offer to review', () => {
    expect(needsRouteReview({ route_sync: summary() })).toBe(true);
    expect(needsRouteReview({ route_sync: summary({ status: 'first_sync' }) })).toBe(true);
    for (const status of ['unavailable', 'settling', 'in_sync', 'full_tunnel'] as const) {
      expect(needsRouteReview({ route_sync: summary({ status }) })).toBe(false);
    }
    expect(needsRouteReview({ route_sync: null })).toBe(false);
    expect(needsRouteReview({})).toBe(false);
  });

  it('lists the connections behind the neutral workspace item', () => {
    const vpns = [
      { id: 'customer-a', route_sync: summary() },
      { id: 'customer-b', route_sync: summary({ status: 'in_sync' }) },
      { id: 'customer-c', route_sync: summary({ status: 'first_sync' }) }
    ];
    expect(routeReviewConnections(vpns).map((vpn) => vpn.id)).toEqual(['customer-a', 'customer-c']);
  });

  it('puts the counts in the card mark label and warns when VPN routes were withdrawn', () => {
    locale('en');
    expect(routeUpdateMark({ route_sync: summary() })).toEqual({ tone: 'info', label: 'Route updates: 3 new routes' });
    expect(routeUpdateMark({ route_sync: summary({ new_count: 1, withdrawn_count: 2, severity: 'warning' }) })).toEqual({
      tone: 'warning',
      label: 'Route updates: 1 new route and 2 routes no longer offered'
    });
    expect(routeUpdateMark({ route_sync: summary({ status: 'in_sync' }) })).toBeNull();

    locale('pt-BR');
    expect(routeUpdateMark({ route_sync: summary({ withdrawn_count: 1 }) })?.label).toBe(
      'Atualizações de rotas: 3 rotas novas e 1 rota não oferecida mais'
    );
    applyLocale('en');
  });

  it('describes the details status for each state', () => {
    locale('en');
    expect(routeSyncStatusLine(null)).toContain('Not checked yet');
    expect(routeSyncStatusLine(summary({ status: 'settling' }))).toBe('Waiting for the VPN to finish setting up its networks');
    expect(routeSyncStatusLine(summary({ status: 'full_tunnel', full_tunnel: true }))).toBe('The VPN sends all traffic through the tunnel');
    expect(routeSyncStatusLine(summary({ status: 'in_sync', empty_offer: true }))).toBe('The VPN currently offers no networks');
    expect(routeSyncStatusLine(summary({ status: 'in_sync' }))).toBe('Up to date with the networks the VPN offers');
    expect(routeSyncStatusLine(summary({ status: 'unavailable', image_supported: false }))).toBe(
      "Update this connection's image to check VPN networks."
    );
  });

  it('says "as of" when the offer shown is not live', () => {
    locale('en');
    expect(routeSyncCheckedLine(summary())).toMatch(/^Checked at /);
    expect(routeSyncCheckedLine(summary({ live: false }))).toMatch(/^As of /);
    expect(routeSyncCheckedLine(summary({ checked_at: null }))).toBeNull();
  });

  it('shows non-zero counts per row type and the recorded limits', () => {
    locale('en');
    expect(routeSyncCountRows(summary({ counts: { withdrawn: 1, new: 2, ignored: 0, declined: 3 } }))).toEqual([
      { key: 'withdrawn', label: 'No longer offered', count: 1 },
      { key: 'new', label: 'New', count: 2 },
      { key: 'declined', label: 'Offered but not routed', count: 3 }
    ]);
    expect(routeSyncInstrumentation(summary())).toEqual([
      { key: 'ready', label: 'Time from connected to ready', value: '4 s' },
      { key: 'largest', label: 'Largest offer', value: '12 networks' }
    ]);
    expect(routeSyncInstrumentation(summary({ connected_to_ready_seconds: null, largest_offer: 0 }))).toEqual([]);
  });
});

describe('route updates menu', () => {
  it('names the menu with the visible count, formatted for the locale', () => {
    locale('en');
    expect(routeUpdatesMenuText(2)).toEqual({
      text: 'Route updates (2)', label: 'Connections with route updates (2)'
    });
    expect(routeUpdatesMenuText(1200).text).toBe('Route updates (1,200)');

    locale('pt-BR');
    expect(routeUpdatesMenuText(1200).label).toBe('Conexões com atualizações de rotas (1.200)');
  });
});

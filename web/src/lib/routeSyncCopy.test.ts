// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import english from '../../messages/en.json';
import portuguese from '../../messages/pt-BR.json';

// Route update copy speaks of networks offered by the VPN, routes "From VPN" and
// "Added by you", and route updates; never of the mechanism behind them.
const prefixes = ['route_sync_', 'route_update_', 'route_group_', 'route_origin', 'route_keep_', 'route_manage_', 'route_vpn_', 'route_review_now_', 'route_review_origin', 'workspace_route_updates', 'palette_update_vpn', 'wizard_networks_', 'error_route_sync_'];
const forbidden = /pushed routes|kernel|origin|driver|fingerprint|rotas empurradas|origem/i;

function routeUpdateKeys(catalogue: Record<string, string>): string[] {
  return Object.keys(catalogue).filter((key) => prefixes.some((prefix) => key.startsWith(prefix)));
}

describe('route update copy', () => {
  it('exists in English and Brazilian Portuguese with the same keys', () => {
    const englishKeys = routeUpdateKeys(english);
    expect(englishKeys.length).toBeGreaterThan(100);
    expect(routeUpdateKeys(portuguese)).toEqual(englishKeys);
    expect(Object.keys(portuguese).sort()).toEqual(Object.keys(english).sort());
  });

  it('never names implementation terms to the operator', () => {
    for (const catalogue of [english, portuguese] as Array<Record<string, string>>) {
      for (const key of routeUpdateKeys(catalogue)) {
        expect(`${key}: ${catalogue[key]}`).not.toMatch(new RegExp(`: .*(${forbidden.source})`, 'i'));
      }
    }
  });
});

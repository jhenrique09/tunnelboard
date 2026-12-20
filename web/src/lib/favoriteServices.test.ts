// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { FavoriteService } from '#lib/api/types.ts';
import {
  canCopyService,
  canOpenService,
  diagnosticServiceTarget,
  recurringProbeEnabled,
  serviceAvailabilityMessage
} from './favoriteServices';

function service(overrides: Partial<FavoriteService> = {}): FavoriteService {
  return {
    id: 'svc_abcdefghijklmnop', name: 'Portal', protocol: 'https',
    host: 'portal.example.com', port: 443, path: '/', action: 'open',
    probe_interval_seconds: null, routing_pending: false, address: 'portal.example.com:443',
    routing_complete: true, url: 'https://portal.example.com/', probe: null,
    ...overrides
  };
}

describe('favorite services', () => {
  it('keeps routing, staleness, and availability separate from VPN health', () => {
    expect(serviceAvailabilityMessage(service({ routing_complete: false }))).toBe('services_routing_incomplete');
    expect(serviceAvailabilityMessage(service())).toBe('services_not_tested');
    expect(serviceAvailabilityMessage(service({ probe: {
      status: 'available', category: null, started_at: '', completed_at: '', elapsed_ms: 12,
      route_revision: 'old', expected_outbound_observed: true, stale: true
    } }))).toBe('services_result_stale');
  });

  it('always exposes copy and opens only a routed constructed URL', () => {
    expect(canOpenService(service({ routing_complete: false }))).toBe(false);
    expect(canOpenService(service({ url: null }))).toBe(false);
    expect(canOpenService(service())).toBe(true);
    expect(canCopyService(service({ action: 'copy', url: null, routing_complete: false }))).toBe(true);
  });

  it('exposes recurring consent and a typed diagnostics handoff', () => {
    expect(recurringProbeEnabled(service())).toBe(false);
    expect(recurringProbeEnabled(service({ probe_interval_seconds: 300 }))).toBe(true);
    expect(diagnosticServiceTarget(service())).toEqual({ destination: 'portal.example.com', port: 443 });
  });
});

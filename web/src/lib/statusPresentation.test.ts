// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import type { AuthChallenge, VpnStatus, VpnSummary } from './api/types';
import { STATUS_PRESENTATIONS, statusPresentation, type StatusKind } from './statusPresentation';

const vpn = (status: VpnStatus, options: Partial<VpnSummary> = {}) => ({
  id: 'alpha',
  name: 'alpha',
  status,
  challenge: null,
  credentials_configured: false,
  automatic_credential_lookup_error: null,
  container_identity: 'ours',
  driver_message_code: null,
  operator_error_code: null,
  ...options
}) as VpnSummary;

describe('connection status presentation', () => {
  it('gives every state its own shape, so none is told apart by colour alone', () => {
    const shapes = Object.values(STATUS_PRESENTATIONS).map((item) => item.shape);
    expect(new Set(shapes).size).toBe(shapes.length);
  });

  it('follows the design system status table', () => {
    const tones: Record<StatusKind, string> = Object.fromEntries(
      Object.values(STATUS_PRESENTATIONS).map((item) => [item.kind, item.tone])
    ) as Record<StatusKind, string>;
    expect(tones.disconnected).toBe('muted');
    expect(tones.connecting).toBe('info');
    expect(tones.authentication_required).toBe('warning');
    expect(tones.connected).toBe('success');
    expect(tones.degraded).toBe('warning');
    expect(tones.error).toBe('danger');
  });

  it('animates only the states that are still in progress', () => {
    const animated = Object.values(STATUS_PRESENTATIONS)
      .filter((item) => item.animated)
      .map((item) => item.kind)
      .sort();
    expect(animated).toEqual(['connecting', 'reconnecting']);
  });

  it('maps each connection status to an indicator', () => {
    const expected: Record<VpnStatus, StatusKind> = {
      connected: 'connected',
      connecting: 'connecting',
      auth_required: 'authentication_required',
      untrusted: 'untrusted',
      degraded: 'degraded',
      failed: 'error',
      stopped: 'disconnected',
      unknown: 'unknown'
    };
    for (const [status, kind] of Object.entries(expected)) {
      expect(statusPresentation(vpn(status as VpnStatus), true).kind).toBe(kind);
    }
  });

  it('shows a stopped connection as muted and present, not absent', () => {
    const stopped = statusPresentation(vpn('stopped'), true);
    expect(stopped.tone).toBe('muted');
    expect(stopped.shape).toBe('circle');
  });

  it('uses the same precedence as the status text', () => {
    const challenge = { id: 'c1', client: 'alpha', method: 'browser' } as unknown as AuthChallenge;
    expect(statusPresentation(vpn('connected'), false).kind).toBe('runtime_unavailable');
    expect(statusPresentation(vpn('connecting', { challenge }), true).kind).toBe('authentication_required');
    expect(statusPresentation(vpn('connected', { container_identity: 'foreign_image' }), true).kind).toBe('connected');
    expect(statusPresentation(vpn('stopped', { container_identity: 'foreign_image' }), true).kind).toBe('untrusted');
    expect(statusPresentation(vpn('degraded', { driver_message_code: 'driver.state.reconnecting' }), true).kind)
      .toBe('reconnecting');
    expect(statusPresentation(vpn('stopped', { operator_error_code: 'driver.error.example' }), true).kind).toBe('error');
  });
});

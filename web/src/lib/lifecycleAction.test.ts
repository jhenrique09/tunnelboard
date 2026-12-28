// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import type { AuthChallenge, VpnStatus, VpnSummary } from './api/types';
import { currentLifecycleAction, lifecycleActionEnabled, type LifecycleChoice } from './lifecycleAction';

const vpn = (status: VpnStatus, options: Partial<VpnSummary> = {}) => ({
  id: 'alpha',
  name: 'alpha',
  status,
  challenge: null,
  credentials_configured: false,
  automatic_credential_lookup_error: null,
  container_identity: 'ours',
  container_running: false,
  ...options
}) as VpnSummary;

const challenge = { method: 'browser' } as unknown as AuthChallenge;

describe('current lifecycle action', () => {
  it('starts a stopped connection', () => {
    expect(currentLifecycleAction(vpn('stopped')).kind).toBe('start');
  });

  it('stops a running connection', () => {
    expect(currentLifecycleAction(vpn('connected', { container_running: true })).kind).toBe('stop');
    expect(currentLifecycleAction(vpn('failed', { container_running: true })).kind).toBe('stop');
  });

  it('cancels a start that is still connecting', () => {
    expect(currentLifecycleAction(vpn('connecting', { container_running: true })).kind).toBe('cancel');
  });

  it('asks for the sign-in before anything else', () => {
    const choice = currentLifecycleAction(vpn('auth_required', { container_running: true, challenge }));
    expect(choice).toEqual({ kind: 'sign-in', challenge });
  });

  it('recreates a container built from another image', () => {
    expect(
      currentLifecycleAction(vpn('degraded', { container_running: true, container_identity: 'foreign_image' })).kind
    ).toBe('recreate');
  });

  it('offers nothing for an untrusted container', () => {
    expect(currentLifecycleAction(vpn('untrusted', { container_running: true, container_identity: 'foreign_project' })).kind).toBe('none');
  });
});

describe('lifecycle action availability', () => {
  const ready = { runtimeAvailable: true, routingAvailable: true, busy: false, cancelling: false };
  const kinds: LifecycleChoice[] = [
    { kind: 'start' },
    { kind: 'stop' },
    { kind: 'recreate' },
    { kind: 'cancel' },
    { kind: 'sign-in', challenge }
  ];

  it('starts nothing while host routing is not active, but still ends what runs', () => {
    const enabled = kinds
      .filter((choice) => lifecycleActionEnabled(choice, { ...ready, routingAvailable: false }))
      .map((choice) => choice.kind);
    expect(enabled).toEqual(['stop', 'cancel', 'sign-in']);
  });

  it('needs the container runtime for every action', () => {
    for (const choice of kinds) {
      expect(lifecycleActionEnabled(choice, { ...ready, runtimeAvailable: false })).toBe(false);
      expect(lifecycleActionEnabled(choice, ready)).toBe(true);
    }
    expect(lifecycleActionEnabled({ kind: 'none' }, ready)).toBe(false);
  });

  it('keeps sign-in and cancel available while the connection is busy, but not while cancelling', () => {
    const busy = { ...ready, busy: true };
    expect(lifecycleActionEnabled({ kind: 'start' }, busy)).toBe(false);
    expect(lifecycleActionEnabled({ kind: 'stop' }, busy)).toBe(false);
    expect(lifecycleActionEnabled({ kind: 'recreate' }, busy)).toBe(false);
    expect(lifecycleActionEnabled({ kind: 'cancel' }, busy)).toBe(true);
    expect(lifecycleActionEnabled({ kind: 'sign-in', challenge }, busy)).toBe(true);
    expect(lifecycleActionEnabled({ kind: 'cancel' }, { ...ready, cancelling: true })).toBe(false);
    expect(lifecycleActionEnabled({ kind: 'sign-in', challenge }, { ...ready, cancelling: true })).toBe(false);
  });
});

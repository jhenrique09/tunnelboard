// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';

import type { AuthChallenge, VpnStatus, VpnSummary } from './api/types';
import type { ConnectionActions } from './connectionActions';
import { connectionCommands, type ConnectionCommandSection } from './connectionCommands';

const vpn = (status: VpnStatus, options: Partial<VpnSummary> = {}) => ({
  id: 'alpha',
  name: 'alpha',
  status,
  favorite: false,
  challenge: null,
  credentials_configured: false,
  automatic_credential_lookup_error: null,
  container_identity: 'missing',
  container_running: false,
  resource_setup: { state: 'verified' },
  ...options
}) as unknown as VpnSummary;

const ready = { runtimeAvailable: true, routingAvailable: true, busy: false, cancelling: false };
const ids = (target: VpnSummary, availability = ready) => connectionCommands(target, availability).map((command) => command.id);

describe('connection commands', () => {
  it('follow the design system order', () => {
    const order: ConnectionCommandSection[] = ['lifecycle', 'configuration', 'inspection', 'container-removal', 'connection-removal'];
    const sections = connectionCommands(vpn('connected', { container_identity: 'ours', container_running: true }), ready).map(
      (command) => order.indexOf(command.section)
    );
    expect(sections).toEqual([...sections].sort((left, right) => left - right));
    expect(ids(vpn('stopped'))).toEqual([
      'start', 'restart', 'edit', 'favorite', 'group', 'logs', 'debug', 'remove-container', 'remove-connection'
    ]);
  });

  it('put the current lifecycle action first, the same one the row shows', () => {
    expect(ids(vpn('connected', { container_identity: 'ours', container_running: true }))[0]).toBe('stop');
    expect(ids(vpn('connecting', { container_identity: 'ours', container_running: true }))[0]).toBe('cancel');
    const challenge = { method: 'browser' } as unknown as AuthChallenge;
    expect(ids(vpn('auth_required', { container_identity: 'ours', container_running: true, challenge })).slice(0, 2)).toEqual([
      'sign-in',
      'cancel-sign-in'
    ]);
  });

  it('list a recreate once, not as a recreate and a restart', () => {
    const list = ids(vpn('degraded', { container_identity: 'foreign_image', container_running: true }));
    expect(list[0]).toBe('recreate');
    expect(list).not.toContain('restart');
  });

  it('keep organization after configuration and finishing setup with configuration', () => {
    const list = ids(vpn('stopped', { resource_setup: { state: 'needs_destination' } } as Partial<VpnSummary>));
    expect(list.slice(2, 6)).toEqual(['finish-setup', 'edit', 'favorite', 'group']);
  });

  it('explain why edit, debug, and restart are unavailable', () => {
    const commands = connectionCommands(vpn('connected', { container_identity: 'ours', container_running: true }), ready);
    expect(commands.find((command) => command.id === 'edit')).toMatchObject({ enabled: false, disabledReason: expect.any(String) });
    const stopped = connectionCommands(vpn('stopped'), ready);
    expect(stopped.find((command) => command.id === 'debug')).toMatchObject({ enabled: false, disabledReason: expect.any(String) });
    expect(stopped.find((command) => command.id === 'restart')).toMatchObject({ enabled: false, disabledReason: expect.any(String) });
  });

  it('mark only the two removals as destructive', () => {
    const danger = connectionCommands(vpn('stopped', { container_identity: 'ours' }), ready)
      .filter((command) => command.danger)
      .map((command) => command.id);
    expect(danger).toEqual(['remove-container', 'remove-connection']);
  });

  it('say what each removal keeps', () => {
    const commands = connectionCommands(vpn('stopped', { container_identity: 'ours' }), ready);
    const container = commands.find((command) => command.id === 'remove-container');
    const connection = commands.find((command) => command.id === 'remove-connection');
    expect(container?.hint).toBeTruthy();
    expect(connection?.hint).toBeTruthy();
    expect(container?.hint).not.toBe(connection?.hint);
  });

  it('disable runtime commands without a container runtime and everything while busy', () => {
    const target = vpn('stopped', { container_identity: 'ours' });
    const offline = connectionCommands(target, { ...ready, runtimeAvailable: false });
    expect(offline.filter((command) => command.enabled).map((command) => command.id)).toEqual(['favorite', 'group']);
    expect(connectionCommands(target, { ...ready, busy: true }).some((command) => command.enabled)).toBe(false);
  });

  it('explain why a connection cannot start while host routing is not active', () => {
    const unrouted = { ...ready, routingAvailable: false };
    const start = connectionCommands(vpn('stopped', { container_identity: 'ours' }), unrouted)
      .find((command) => command.id === 'start');
    expect(start?.enabled).toBe(false);
    expect(start?.disabledReason).toBeTruthy();
    const running = connectionCommands(
      vpn('connected', { container_identity: 'ours', container_running: true }), unrouted
    );
    expect(running.find((command) => command.id === 'restart')?.enabled).toBe(false);
    expect(running.find((command) => command.id === 'stop')?.enabled).toBe(true);
  });

  it('run through the typed connection actions', () => {
    const actions = { lifecycle: vi.fn(), remove: vi.fn() } as unknown as ConnectionActions;
    const target = vpn('stopped', { container_identity: 'ours' });
    const commands = connectionCommands(target, ready);
    commands.find((command) => command.id === 'start')?.run(actions, target);
    commands.find((command) => command.id === 'remove-container')?.run(actions, target);
    commands.find((command) => command.id === 'remove-connection')?.run(actions, target);
    expect(actions.lifecycle).toHaveBeenNthCalledWith(1, target, 'start');
    expect(actions.lifecycle).toHaveBeenNthCalledWith(2, target, 'remove-container');
    expect(actions.remove).toHaveBeenCalledWith(target);
  });
});

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';

import type { VpnStatus, VpnSummary } from './api/types';
import type { ConnectionActions } from './connectionActions';
import { connectionCommands } from './connectionCommands';
import { searchConnections } from './connectionSearch';
import { isPaletteShortcut, paletteSections, paletteStep, type PaletteInput } from './commandPalette';
import type { LifecycleAvailability } from './lifecycleAction';

const vpn = (name: string, status: VpnStatus, options: Partial<VpnSummary> = {}) => ({
  id: name,
  name,
  status,
  group: null,
  driver_label: 'OpenVPN',
  routes: [],
  favorite: false,
  challenge: null,
  credentials_configured: false,
  automatic_credential_lookup_error: null,
  container_identity: 'missing',
  container_running: false,
  resource_setup: { state: 'verified' },
  ...options
}) as unknown as VpnSummary;

const ready: LifecycleAvailability = { runtimeAvailable: true, routingAvailable: true, busy: false, cancelling: false };

function input(overrides: Partial<PaletteInput> = {}): PaletteInput {
  return {
    query: '',
    vpns: [
      vpn('customer-b', 'stopped', { group: 'group-a' }),
      vpn('customer-a', 'connected', { container_identity: 'ours', container_running: true }),
      vpn('example-c', 'stopped', { routes: [{ kind: 'network', value: '10.0.0.0/24' }] } as Partial<VpnSummary>)
    ],
    navigation: [
      { id: 'nav:connections', label: 'Connections', run: vi.fn() },
      { id: 'nav:search', label: 'Search connections', shortcut: ['/'], run: vi.fn() }
    ],
    navigationLabel: 'Go to',
    detailsLabel: 'Show details',
    availability: () => ready,
    actions: { lifecycle: vi.fn(), remove: vi.fn(), select: vi.fn() } as unknown as ConnectionActions,
    showDetails: vi.fn(),
    ...overrides
  };
}

describe('command palette', () => {
  it('offers "Update VPN networks" for connections that report their networks', () => {
    const run = vi.fn();
    const sections = paletteSections(input({
      vpns: [
        vpn('customer-a', 'connected', { route_sync: null }),
        vpn('customer-b', 'connected')
      ],
      routeUpdates: { label: (item) => `Update VPN networks for ${item.name}`, run }
    }));
    const entries = sections.flatMap((section) => section.entries).filter((entry) => entry.command === 'route-updates');

    expect(entries.map((entry) => entry.label)).toEqual(['Update VPN networks for customer-a']);
    entries[0].run();
    expect(run).toHaveBeenCalledWith(expect.objectContaining({ id: 'customer-a' }));
  });

  it('lists navigation first, then every connection with its details entry', () => {
    const sections = paletteSections(input());
    expect(sections.map((section) => section.label)).toEqual(['Go to', 'customer-b', 'customer-a', 'example-c']);
    expect(sections[0].entries[1].shortcut).toEqual(['/']);
    expect(sections[1].entries[0]).toMatchObject({ command: 'details', label: 'Show details' });
  });

  it('finds and ranks connections exactly as the list search does', () => {
    const options = input({ query: 'customer' });
    const expected = searchConnections(options.vpns, 'customer').map((match) => match.vpn.name);
    expect(paletteSections(options).map((section) => section.label)).toEqual(expected);
    expect(paletteSections(input({ query: '10.0.0' })).map((section) => section.label)).toEqual(['example-c']);
  });

  it('matches navigation entries by their label', () => {
    expect(paletteSections(input({ query: 'search' }))[0].entries.map((entry) => entry.id)).toEqual(['nav:search']);
  });

  it('offers only the commands the row menu enables, in the same order', () => {
    const options = input();
    for (const section of paletteSections(options).slice(1)) {
      const target = options.vpns.find((candidate) => candidate.name === section.label)!;
      const enabled = connectionCommands(target, ready).filter((command) => command.enabled).map((command) => command.id);
      expect(section.entries.slice(1).map((entry) => entry.command)).toEqual(enabled);
    }
    const connected = paletteSections(options).find((section) => section.label === 'customer-a')!;
    expect(connected.entries.map((entry) => entry.command)).not.toContain('start');
  });

  it('offers nothing but details while a connection is busy or the runtime is unavailable for its commands', () => {
    const busy = paletteSections(input({ availability: () => ({ ...ready, busy: true }) }));
    for (const section of busy.slice(1)) expect(section.entries.map((entry) => entry.command)).toEqual(['details']);
    const offline = paletteSections(input({ availability: () => ({ ...ready, runtimeAvailable: false }) }));
    for (const section of offline.slice(1)) {
      expect(section.entries.map((entry) => entry.command)).toEqual(['details', 'favorite', 'group']);
    }
  });

  it('sends removals to the same actions as the row, which ask for confirmation first', () => {
    const options = input();
    const section = paletteSections(options).find((candidate) => candidate.label === 'customer-a')!;
    const removeContainer = section.entries.find((entry) => entry.command === 'remove-container')!;
    const removeConnection = section.entries.find((entry) => entry.command === 'remove-connection')!;
    expect(removeContainer.danger).toBe(true);
    expect(removeConnection.danger).toBe(true);
    removeContainer.run();
    removeConnection.run();
    expect(options.actions.lifecycle).toHaveBeenCalledWith(options.vpns[1], 'remove-container');
    expect(options.actions.remove).toHaveBeenCalledWith(options.vpns[1]);
  });

  it('opens with Command+K on Apple platforms and Control+K elsewhere', () => {
    const key = (modifiers: Partial<Record<'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey', boolean>>) => ({
      key: 'k', metaKey: false, ctrlKey: false, altKey: false, shiftKey: false, ...modifiers
    });
    expect(isPaletteShortcut(key({ metaKey: true }), true)).toBe(true);
    expect(isPaletteShortcut(key({ ctrlKey: true }), false)).toBe(true);
    expect(isPaletteShortcut(key({ ctrlKey: true }), true)).toBe(false);
    expect(isPaletteShortcut(key({ metaKey: true, shiftKey: true }), true)).toBe(false);
    expect(isPaletteShortcut(key({}), true)).toBe(false);
  });

  it('moves through the entries with Up and Down, wrapping', () => {
    expect(paletteStep(0, 3, 'ArrowDown')).toBe(1);
    expect(paletteStep(2, 3, 'ArrowDown')).toBe(0);
    expect(paletteStep(0, 3, 'ArrowUp')).toBe(2);
    expect(paletteStep(0, 0, 'ArrowDown')).toBeNull();
    expect(paletteStep(0, 3, 'Enter')).toBeNull();
  });
});

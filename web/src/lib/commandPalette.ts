// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { VpnSummary } from '#lib/api/types.ts';
import type { ConnectionActions } from '#lib/connectionActions.ts';
import { connectionCommands, type ConnectionCommandId } from '#lib/connectionCommands.ts';
import { searchConnections, searchTokens } from '#lib/connectionSearch.ts';
import type { LifecycleAvailability } from '#lib/lifecycleAction.ts';
import type { ShortcutKey } from '#lib/searchShortcut.ts';

/**
 * The command palette (owner decision I2): navigation targets, search focus,
 * and for each connection the commands its row menu would enable right now.
 *
 * Connections are found with the list search (`searchConnections`), so the
 * palette matches and ranks them exactly as the search field does. Every
 * connection command comes from `connectionCommands`, the row menu's own list,
 * so the palette can never offer what the row would disable, and a removal
 * still opens its existing confirmation dialog.
 */

export interface PaletteNavigation {
  id: string;
  label: string;
  /** Keys shown next to the entry, such as `/`. */
  shortcut?: string[];
  run(): void;
}

export interface PaletteEntry {
  id: string;
  label: string;
  hint?: string;
  shortcut?: string[];
  danger: boolean;
  /** The connection the entry acts on; navigation entries have none. */
  vpn?: VpnSummary;
  command?: ConnectionCommandId | 'details' | 'route-updates';
  run(): void;
}

export interface PaletteSection {
  /** Navigation, or the connection's name. */
  key: string;
  label: string;
  entries: PaletteEntry[];
}

export interface PaletteInput {
  query: string;
  vpns: VpnSummary[];
  navigation: PaletteNavigation[];
  navigationLabel: string;
  detailsLabel: string;
  availability(vpn: VpnSummary): LifecycleAvailability;
  actions: ConnectionActions;
  showDetails(vpn: VpnSummary): void;
  /** "Update VPN networks for <connection>", for connections that report their networks. */
  routeUpdates?: {
    label(vpn: VpnSummary): string;
    run(vpn: VpnSummary): void;
  };
}

function matchesLabel(label: string, tokens: string[]): boolean {
  const value = searchTokens(label).join(' ');
  return tokens.every((token) => value.includes(token));
}

export function paletteSections(input: PaletteInput): PaletteSection[] {
  const tokens = searchTokens(input.query);
  const sections: PaletteSection[] = [];
  const navigation = input.navigation
    .filter((entry) => matchesLabel(entry.label, tokens))
    .map((entry): PaletteEntry => ({ ...entry, danger: false }));
  if (navigation.length) sections.push({ key: 'navigation', label: input.navigationLabel, entries: navigation });

  for (const { vpn } of searchConnections(input.vpns, input.query)) {
    const commands = connectionCommands(vpn, input.availability(vpn)).filter((command) => command.enabled);
    sections.push({
      key: `vpn:${vpn.id}`,
      label: vpn.name,
      entries: [
        { id: `vpn:${vpn.id}:details`, label: input.detailsLabel, danger: false, vpn, command: 'details', run: () => input.showDetails(vpn) },
        ...(input.routeUpdates && vpn.route_sync !== undefined
          ? [{
              id: `vpn:${vpn.id}:route-updates`,
              label: input.routeUpdates.label(vpn),
              danger: false,
              vpn,
              command: 'route-updates' as const,
              run: () => input.routeUpdates?.run(vpn)
            }]
          : []),
        ...commands.map((command): PaletteEntry => ({
          id: `vpn:${vpn.id}:${command.id}`,
          label: command.label,
          hint: command.hint,
          danger: command.danger,
          vpn,
          command: command.id,
          run: () => command.run(input.actions, vpn)
        }))
      ]
    });
  }
  return sections;
}

/** Command+K on Apple platforms, Control+K elsewhere. */
export function isPaletteShortcut(event: ShortcutKey, apple: boolean): boolean {
  if (event.key.toLowerCase() !== 'k' || event.altKey || event.shiftKey) return false;
  return apple ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
}

/** The entry Up or Down moves to in the flattened list, wrapping at either end. */
export function paletteStep(current: number, count: number, key: string): number | null {
  if (count === 0) return null;
  if (key === 'ArrowDown') return current < 0 ? 0 : (current + 1) % count;
  if (key === 'ArrowUp') return current < 0 ? count - 1 : (current - 1 + count) % count;
  return null;
}

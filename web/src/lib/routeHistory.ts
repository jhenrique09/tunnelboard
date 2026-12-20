// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { formatPlural, tDynamic } from '#lib/i18n.ts';

export function routeHistoryActionLabel(action: string): string {
  return tDynamic(`route_history_action_${action}`, 'route_history_action_configuration_changed');
}

export function routeHistoryStateLabel(state: string): string {
  return tDynamic(`route_history_state_${state}`, 'route_history_state_unknown');
}

/** The notice after "Make all routes manual"; zero has its own wording. */
export function routeOriginsClearedNotice(cleared: number): string {
  return formatPlural(cleared, {
    zero: 'route_origins_cleared_none',
    one: 'route_origins_cleared_one',
    other: 'route_origins_cleared_other'
  });
}

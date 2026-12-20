// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { RouteOrigin, RouteSyncReview, RouteValue } from '#lib/api/types.ts';

/**
 * Route lists group a connection's routes by who owns them: "Added by you"
 * (manual) and "From VPN" (kept in step with the networks the VPN offers).
 * Manual routes keep their stored order and actions; grouping never reorders
 * them.
 */

export type RouteGroupKey = RouteOrigin;
export type RouteGroupFilter = 'all' | RouteGroupKey;

export interface RouteGroup {
  key: RouteGroupKey;
  routes: RouteValue[];
}

/** A route without an origin predates origins and is manual. */
export function routeOrigin(route: RouteValue): RouteOrigin {
  return route.origin === 'vpn' ? 'vpn' : 'manual';
}

export function isVpnRoute(route: RouteValue): boolean {
  return routeOrigin(route) === 'vpn';
}

/** Both groups, in stored order; manual first. */
export function groupRoutes(routes: RouteValue[]): Record<RouteGroupKey, RouteValue[]> {
  return {
    manual: routes.filter((route) => !isVpnRoute(route)),
    vpn: routes.filter(isVpnRoute)
  };
}

/** Grouping and its filter appear only once a connection has a route from the VPN. */
export function routesAreGrouped(routes: RouteValue[]): boolean {
  return routes.some(isVpnRoute);
}

/** The filter is offered only when there is more than one group to choose from. */
export function routeFilterAvailable(routes: RouteValue[]): boolean {
  const groups = groupRoutes(routes);
  return groups.manual.length > 0 && groups.vpn.length > 0;
}

/**
 * The groups to show for a filter. Without any VPN route the list is one
 * ungrouped manual list, exactly as before origins existed. A filter whose
 * group is empty falls back to every group, so a list is never blank while it
 * holds routes.
 */
export function visibleRouteGroups(routes: RouteValue[], filter: RouteGroupFilter): RouteGroup[] {
  const groups = groupRoutes(routes);
  const all: RouteGroup[] = [
    { key: 'manual', routes: groups.manual },
    { key: 'vpn', routes: groups.vpn }
  ];
  if (!routesAreGrouped(routes)) return [{ key: 'manual', routes: groups.manual }];
  const selected = filter === 'all' ? [] : all.filter((group) => group.key === filter && group.routes.length > 0);
  return selected.length ? selected : all.filter((group) => group.routes.length > 0);
}

/**
 * Manual routes the VPN offers exactly, which the operator may hand to the VPN
 * ("Let the VPN manage this route"). Only the review knows this; it is never
 * inferred from the route list.
 */
export function manageableNetworks(review: RouteSyncReview | null): Set<string> {
  return new Set(
    (review?.rows ?? [])
      .filter((row) => row.type === 'covered_by_manual' && row.manageable)
      .map((row) => row.network)
  );
}

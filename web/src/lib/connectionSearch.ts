// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { groupKey, groupNamesEqual } from './connectionGroups';
import type { VpnSummary } from './api/types';

export interface SearchMatch {
  vpn: VpnSummary;
  matchedBy: string | null;
}

interface SearchField {
  value: string;
  label: string;
  kind: 'name' | 'service' | 'other';
}

function normalized(value: string): string {
  return value.normalize('NFD').replace(/\p{M}/gu, '').toLocaleLowerCase();
}

export function searchTokens(query: string): string[] {
  return normalized(query).trim().split(/\s+/).filter(Boolean);
}

function fields(vpn: VpnSummary): SearchField[] {
  const result: SearchField[] = [
    { value: vpn.name, label: vpn.name, kind: 'name' },
    { value: vpn.driver_label, label: vpn.driver_label, kind: 'other' }
  ];
  if (vpn.group) result.push({ value: vpn.group, label: vpn.group, kind: 'other' });
  for (const route of vpn.routes) {
    result.push({ value: route.value, label: route.value, kind: 'other' });
    if (route.alias) result.push({ value: route.alias, label: route.alias, kind: 'other' });
  }
  const services = (vpn as VpnSummary & {
    services?: Array<{ name: string; host: string; port: number }>;
  }).services ?? [];
  for (const service of services) {
    result.push({ value: service.name, label: service.name, kind: 'service' });
    result.push({ value: service.host, label: service.host, kind: 'other' });
    result.push({ value: String(service.port), label: String(service.port), kind: 'other' });
  }
  return result;
}

export function searchConnections(vpns: VpnSummary[], query: string): SearchMatch[] {
  const tokens = searchTokens(query);
  if (!tokens.length) return vpns.map((vpn) => ({ vpn, matchedBy: null }));
  return vpns.flatMap((vpn) => {
    const document = fields(vpn).map((field) => ({ ...field, normalized: normalized(field.value) }));
    if (!tokens.every((token) => document.some((field) => field.normalized.includes(token)))) return [];
    const name = normalized(vpn.name);
    const exact = tokens.length === 1 && name === tokens[0];
    const prefix = tokens.every((token) => name.startsWith(token));
    const service = document.some((field) => field.kind === 'service' && tokens.some((token) => field.normalized.includes(token)));
    const matched = document.find((field) => field.kind !== 'name' && tokens.some((token) => field.normalized.includes(token)));
    const nameMatched = tokens.every((token) => name.includes(token));
    const rank = exact ? 0 : prefix ? 1 : vpn.favorite ? 2 : service ? 3 : 4;
    return [{ vpn, matchedBy: nameMatched ? null : matched?.label ?? null, rank }];
  }).sort((left, right) =>
    left.rank - right.rank ||
    (left.vpn.group ?? '').localeCompare(right.vpn.group ?? '', undefined, { sensitivity: 'base' }) ||
    left.vpn.name.localeCompare(right.vpn.name, undefined, { sensitivity: 'base' })
  ).map(({ vpn, matchedBy }) => ({ vpn, matchedBy }));
}

export type StatusFilter = 'all' | 'attention' | 'active' | 'idle' | 'route_review';

export interface ConnectionSection {
  key: string;
  label: string;
  /** The rows the status filter leaves visible. */
  items: VpnSummary[];
  /** Every connection in the section, independent of the status filter. */
  members: VpnSummary[];
  favorite: boolean;
}

/**
 * Favorites first, then working groups in alphabetical order, then ungrouped.
 *
 * Favorites are a pinned view, not a move: a favorite is also listed in its group
 * (or under ungrouped), so every group shows its full membership. `members` stays
 * complete under a status filter, which is what group counts and group actions use;
 * only `items` is filtered.
 */
export function organizedConnections(
  vpns: VpnSummary[],
  filter: StatusFilter,
  attention: ReadonlySet<string>,
  active: ReadonlySet<string>,
  routeReview: ReadonlySet<string> = new Set()
): ConnectionSection[] {
  const matches = (vpn: VpnSummary) =>
    filter === 'all' ||
    (filter === 'route_review' && routeReview.has(vpn.id)) ||
    (filter === 'attention' && attention.has(vpn.id)) ||
    (filter === 'active' && active.has(vpn.id)) ||
    (filter === 'idle' && !attention.has(vpn.id) && !active.has(vpn.id));
  const section = (key: string, label: string, members: VpnSummary[], favorite = false): ConnectionSection => ({
    key, label, items: members.filter(matches), members, favorite
  });
  // Group names match the way the backend matches them: case-insensitively but
  // accent-sensitively, so "Café" and "Cafe" stay two groups with two keys.
  const groups = new Map<string, VpnSummary[]>();
  for (const vpn of vpns.filter((item) => item.group)) {
    const name = vpn.group as string;
    const canonical = [...groups.keys()].find((key) => groupNamesEqual(key, name)) ?? name;
    groups.set(canonical, [...(groups.get(canonical) ?? []), vpn]);
  }
  const result: ConnectionSection[] = [];
  const favorites = vpns.filter((vpn) => vpn.favorite);
  if (favorites.length) result.push(section('favorites', 'Favorites', favorites, true));
  const byName = (a: string, b: string) =>
    a.localeCompare(b, undefined, { sensitivity: 'base' }) || a.localeCompare(b, undefined, { sensitivity: 'accent' });
  for (const name of [...groups.keys()].sort(byName)) {
    result.push(section(`group:${encodeURIComponent(groupKey(name))}`, name, groups.get(name) ?? []));
  }
  const ungrouped = vpns.filter((vpn) => !vpn.group);
  if (ungrouped.length) result.push(section('ungrouped', 'Ungrouped', ungrouped));
  return result;
}

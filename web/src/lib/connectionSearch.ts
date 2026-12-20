// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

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

export type StatusFilter = 'all' | 'attention' | 'active' | 'idle';

/**
 * Favorites first, then working groups in alphabetical order, then ungrouped.
 *
 * Favorites are a pinned view, not a move: a favorite is also listed in its group
 * (or under ungrouped), so every group shows its full membership.
 */
export function organizedConnections(
  vpns: VpnSummary[],
  filter: StatusFilter,
  attention: ReadonlySet<string>,
  active: ReadonlySet<string>
): Array<{ key: string; label: string; items: VpnSummary[]; favorite: boolean }> {
  const visible = vpns.filter((vpn) =>
    filter === 'all' ||
    (filter === 'attention' && attention.has(vpn.id)) ||
    (filter === 'active' && active.has(vpn.id)) ||
    (filter === 'idle' && !attention.has(vpn.id) && !active.has(vpn.id))
  );
  const groups = new Map<string, VpnSummary[]>();
  for (const vpn of visible.filter((item) => item.group)) {
    const name = vpn.group as string;
    const canonical = [...groups.keys()].find((key) => key.localeCompare(name, undefined, { sensitivity: 'base' }) === 0) ?? name;
    groups.set(canonical, [...(groups.get(canonical) ?? []), vpn]);
  }
  const result: Array<{ key: string; label: string; items: VpnSummary[]; favorite: boolean }> = [];
  const favorites = visible.filter((vpn) => vpn.favorite);
  if (favorites.length) result.push({ key: 'favorites', label: 'Favorites', items: favorites, favorite: true });
  for (const name of [...groups.keys()].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }))) {
    result.push({ key: `group:${encodeURIComponent(normalized(name))}`, label: name, items: groups.get(name) ?? [], favorite: false });
  }
  const ungrouped = visible.filter((vpn) => !vpn.group);
  if (ungrouped.length) result.push({ key: 'ungrouped', label: 'Ungrouped', items: ungrouped, favorite: false });
  return result;
}

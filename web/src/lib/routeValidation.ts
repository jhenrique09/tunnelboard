// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type {
  RouteConflict,
  RouteInput,
  RouteValue,
  VpnSummary
} from '#lib/api/types.ts';
import { t } from '#lib/i18n.ts';

const DOMAIN_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

interface Address {
  bits: 32 | 128;
  value: bigint;
}

interface Network extends Address {
  first: bigint;
  last: bigint;
  prefix: number;
  text: string;
}

export interface RouteValidation {
  routes: RouteValue[];
  conflicts: RouteConflict[];
  localOverlaps: string[];
  error: string;
}

function normalizeDomain(value: string, allowWildcard: boolean): string {
  const raw = value.trim().toLowerCase().replace(/\.+$/, '');
  const wildcard = allowWildcard && raw.startsWith('*.');
  const domain = wildcard ? raw.slice(2) : raw;
  if (!DOMAIN_PATTERN.test(domain)) {
    throw new Error(t('route_error_domain'));
  }
  return wildcard ? `*.${domain}` : domain;
}

function parseIpv4(value: string): Address {
  const parts = value.split('.');
  if (parts.length !== 4) throw new Error(t('route_error_ip'));
  let address = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      throw new Error(t('route_error_ip'));
    }
    const octet = Number(part);
    if (octet > 255) throw new Error(t('route_error_ip'));
    address = (address << 8n) | BigInt(octet);
  }
  return { bits: 32, value: address };
}

function parseIpv6(value: string): Address {
  let source = value.toLowerCase();
  if (source.includes('.')) {
    const separator = source.lastIndexOf(':');
    if (separator < 0) throw new Error(t('route_error_ip'));
    const ipv4 = parseIpv4(source.slice(separator + 1));
    source = `${source.slice(0, separator)}:${(ipv4.value >> 16n).toString(16)}:${(
      ipv4.value & 0xffffn
    ).toString(16)}`;
  }

  const compression = source.indexOf('::');
  if (compression !== source.lastIndexOf('::')) {
    throw new Error(t('route_error_ip'));
  }
  const read = (part: string): number[] => {
    if (!part) return [];
    const groups = part.split(':');
    if (groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) {
      throw new Error(t('route_error_ip'));
    }
    return groups.map((group) => Number.parseInt(group, 16));
  };

  let groups: number[];
  if (compression >= 0) {
    const left = read(source.slice(0, compression));
    const right = read(source.slice(compression + 2));
    const missing = 8 - left.length - right.length;
    if (missing < 1) throw new Error(t('route_error_ip'));
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    groups = read(source);
    if (groups.length !== 8) throw new Error(t('route_error_ip'));
  }

  let address = 0n;
  for (const group of groups) address = (address << 16n) | BigInt(group);
  return { bits: 128, value: address };
}

function parseAddress(value: string): Address {
  const raw = value.trim();
  if (!raw) throw new Error(t('route_error_ip_required'));
  return raw.includes(':') ? parseIpv6(raw) : parseIpv4(raw);
}

function formatAddress(address: Address): string {
  if (address.bits === 32) {
    return [24n, 16n, 8n, 0n]
      .map((shift) => Number((address.value >> shift) & 0xffn))
      .join('.');
  }

  const groups = Array.from(
    { length: 8 },
    (_, index) => Number((address.value >> BigInt((7 - index) * 16)) & 0xffffn)
  );
  let bestStart = -1;
  let bestLength = 0;
  for (let start = 0; start < groups.length; ) {
    if (groups[start] !== 0) {
      start += 1;
      continue;
    }
    let end = start;
    while (end < groups.length && groups[end] === 0) end += 1;
    if (end - start > bestLength) {
      bestStart = start;
      bestLength = end - start;
    }
    start = end;
  }
  if (bestLength < 2) return groups.map((group) => group.toString(16)).join(':');
  const left = groups.slice(0, bestStart).map((group) => group.toString(16)).join(':');
  const right = groups
    .slice(bestStart + bestLength)
    .map((group) => group.toString(16))
    .join(':');
  return `${left}::${right}`;
}

function networkFrom(address: Address, prefix: number, strict: boolean): Network {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > address.bits) {
    throw new Error(t('route_error_prefix', { maximum: address.bits }));
  }
  const hostBits = address.bits - prefix;
  const hostMask = hostBits === 0 ? 0n : (1n << BigInt(hostBits)) - 1n;
  const first = address.value & ~hostMask;
  if (strict && first !== address.value) {
    throw new Error(t('route_error_host_bits'));
  }
  return {
    ...address,
    value: first,
    first,
    last: first | hostMask,
    prefix,
    text: `${formatAddress({ bits: address.bits, value: first })}/${prefix}`
  };
}

function parseNetwork(value: string, strict = true): Network {
  const parts = value.trim().split('/');
  if (parts.length !== 2 || !/^(0|[1-9][0-9]{0,2})$/.test(parts[1])) {
    throw new Error(t('route_error_cidr'));
  }
  return networkFrom(parseAddress(parts[0]), Number(parts[1]), strict);
}

/**
 * The canonical text of a network or a bare address (as its /32 or /128), so two
 * spellings of one network compare equal. An unparsable value is returned as is.
 */
export function networkKey(value: string): string {
  try {
    if (value.includes('/')) return parseNetwork(value, false).text;
    const address = parseAddress(value);
    return `${formatAddress(address)}/${address.bits}`;
  } catch {
    return value;
  }
}

function trailingZeroBits(value: bigint, bits: number): number {
  if (value === 0n) return bits;
  let count = 0;
  while ((value & 1n) === 0n) {
    value >>= 1n;
    count += 1;
  }
  return count;
}

function floorLog2(value: bigint): number {
  let result = -1;
  while (value > 0n) {
    value >>= 1n;
    result += 1;
  }
  return result;
}

function summarizeRange(start: Address, end: Address): Network[] {
  if (start.bits !== end.bits || start.value > end.value) {
    throw new Error(t('route_error_range'));
  }
  const networks: Network[] = [];
  let current = start.value;
  while (current <= end.value) {
    const alignedBits = trailingZeroBits(current, start.bits);
    const remainingBits = floorLog2(end.value - current + 1n);
    const hostBits = Math.min(alignedBits, remainingBits);
    networks.push(networkFrom({ bits: start.bits, value: current }, start.bits - hostBits, true));
    current += 1n << BigInt(hostBits);
  }
  return networks;
}

function normalizeRoutes(input: RouteInput): RouteValue[] {
  if (input.kind === 'domain') {
    return [{ kind: 'domain', value: normalizeDomain(input.value, true) }];
  }
  if (input.kind === 'ip') {
    let address: Network;
    if (input.value.includes('/')) {
      address = parseNetwork(input.value);
    } else {
      const parsed = parseAddress(input.value);
      address = networkFrom(parsed, parsed.bits, true);
    }
    if (address.prefix !== address.bits) {
      throw new Error(t('route_error_exact_ip'));
    }
    const alias = input.alias ? normalizeDomain(input.alias, false) : undefined;
    return [{ kind: 'ip', value: address.text, ...(alias ? { alias } : {}) }];
  }
  if (input.end) {
    return summarizeRange(parseAddress(input.value), parseAddress(input.end)).map((network) => ({
      kind: 'network' as const,
      value: network.text
    }));
  }
  if (input.value.includes('/')) {
    return [{ kind: 'network', value: parseNetwork(input.value).text }];
  }
  const address = parseAddress(input.value);
  return [{ kind: 'network', value: networkFrom(address, address.bits, true).text }];
}

function domainPatternsOverlap(first: string, second: string): boolean {
  const firstWildcard = first.startsWith('*.');
  const secondWildcard = second.startsWith('*.');
  const firstDomain = firstWildcard ? first.slice(2) : first;
  const secondDomain = secondWildcard ? second.slice(2) : second;
  if (!firstWildcard && !secondWildcard) return firstDomain === secondDomain;
  if (firstWildcard && secondWildcard) {
    return (
      firstDomain === secondDomain ||
      firstDomain.endsWith(`.${secondDomain}`) ||
      secondDomain.endsWith(`.${firstDomain}`)
    );
  }
  const wildcardDomain = firstWildcard ? firstDomain : secondDomain;
  const exactDomain = firstWildcard ? secondDomain : firstDomain;
  return exactDomain.endsWith(`.${wildcardDomain}`);
}

function networksOverlap(first: string, second: string): boolean {
  const left = parseNetwork(first);
  const right = parseNetwork(second);
  return left.bits === right.bits && left.first <= right.last && right.first <= left.last;
}

function overlappingLocalNetworks(routes: RouteValue[], localNetworks: string[]): string[] {
  const overlaps = new Set<string>();
  for (const route of routes) {
    if (route.kind === 'domain') continue;
    for (const network of localNetworks) {
      try {
        if (networksOverlap(route.value, network)) overlaps.add(network);
      } catch {
        // Host diagnostics are advisory. Ignore a malformed platform value instead
        // of turning a valid route into a form error.
      }
    }
  }
  return [...overlaps];
}

function conflict(requested: string, owner: string, existing: string): RouteConflict {
  return { code: 'error.route_conflict', requested, owner, existing };
}

function validateTargetAlias(
  owner: VpnSummary,
  requested: RouteValue[],
  original?: RouteValue
): void {
  const existingRoutes = owner.routes.filter(
    (route) => !original || route.kind !== original.kind || route.value !== original.value
  );
  for (const route of requested) {
    if (!route.alias) continue;
    const address = parseNetwork(route.value).first;
    for (const existing of existingRoutes) {
      if (existing.kind === 'domain' && domainPatternsOverlap(route.alias, existing.value)) {
        throw new Error(t('route_error_alias_domain', { alias: route.alias, domain: existing.value }));
      }
      if (!existing.alias) continue;
      const existingNetwork = parseNetwork(existing.value);
      const existingAddress = existingNetwork.first;
      if (existingAddress === address && existing.alias === route.alias) continue;
      if (existingAddress === address) {
        throw new Error(t('route_error_ip_alias', { address: formatAddress({ bits: existingNetwork.bits, value: address }), alias: existing.alias }));
      }
      if (domainPatternsOverlap(route.alias, existing.alias)) {
        throw new Error(t('route_error_alias_overlap', { alias: route.alias, existing: existing.alias }));
      }
    }
  }
}

export function validateRouteOwnership(
  owner: VpnSummary,
  vpns: VpnSummary[],
  input: RouteInput,
  original?: RouteValue,
  localNetworks: string[] = []
): RouteValidation {
  if (!input.value.trim()) {
    return { routes: [], conflicts: [], localOverlaps: [], error: '' };
  }
  try {
    const routes = normalizeRoutes(input);
    validateTargetAlias(owner, routes, original);
    const conflicts: RouteConflict[] = [];
    for (const route of routes) {
      for (const vpn of vpns) {
        if (vpn.id === owner.id) continue;
        if (route.kind === 'domain') {
          for (const existing of vpn.routes) {
            if (
              (existing.kind === 'domain' && domainPatternsOverlap(route.value, existing.value)) ||
              (existing.alias && domainPatternsOverlap(route.value, existing.alias))
            ) {
              conflicts.push(conflict(route.value, vpn.name, existing.alias ?? existing.value));
            }
          }
          continue;
        }
        for (const existing of vpn.routes) {
          if (existing.kind !== 'domain' && networksOverlap(route.value, existing.value)) {
            conflicts.push(conflict(route.value, vpn.name, existing.value));
          }
          if (route.alias) {
            const existingDomain = existing.kind === 'domain' ? existing.value : existing.alias;
            if (existingDomain && domainPatternsOverlap(route.alias, existingDomain)) {
              conflicts.push(conflict(route.alias, vpn.name, existingDomain));
            }
          }
        }
      }
    }
    return {
      routes,
      conflicts,
      localOverlaps: overlappingLocalNetworks(routes, localNetworks),
      error: ''
    };
  } catch (reason) {
    return {
      routes: [],
      conflicts: [],
      localOverlaps: [],
      error: reason instanceof Error ? reason.message : t('route_error_validation')
    };
  }
}

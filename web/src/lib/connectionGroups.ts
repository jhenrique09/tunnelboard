// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

export function normalizeGroupName(value: string): string {
  return value.trim().normalize('NFC');
}

export function groupKey(value: string): string {
  // The upper/lower round trip expands forms such as “ß” to “ss” and more
  // closely matches the Unicode case-folding enforced by the Python domain layer.
  return normalizeGroupName(value).toUpperCase().toLowerCase();
}

export function groupNamesEqual(left: string, right: string): boolean {
  return groupKey(left) === groupKey(right);
}

export function canonicalGroupName(value: string, groups: string[]): string {
  const normalized = normalizeGroupName(value);
  if (!normalized) return '';
  return groups.find((group) => groupKey(group) === groupKey(normalized)) ?? normalized;
}

export function duplicatesExistingGroup(
  value: string,
  groups: string[],
  excluded = ''
): boolean {
  const requested = groupKey(value);
  const ignored = groupKey(excluded);
  return Boolean(requested) && groups.some((group) => {
    const candidate = groupKey(group);
    return candidate === requested && candidate !== ignored;
  });
}

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

export type CollapsibleVpnGroup = 'attention' | 'running' | 'idle';

export type VpnGroupVisibility = Record<CollapsibleVpnGroup, boolean>;

export const DEFAULT_VPN_GROUP_VISIBILITY: VpnGroupVisibility = {
  attention: true,
  running: true,
  idle: true
};

export function parseVpnGroupVisibility(value: string | null): VpnGroupVisibility {
  if (!value) return { ...DEFAULT_VPN_GROUP_VISIBILITY };
  try {
    const parsed = JSON.parse(value) as Record<string, unknown>;
    return {
      attention: typeof parsed.attention === 'boolean' ? parsed.attention : true,
      running: typeof parsed.running === 'boolean' ? parsed.running : true,
      idle: typeof parsed.idle === 'boolean' ? parsed.idle : true
    };
  } catch {
    return { ...DEFAULT_VPN_GROUP_VISIBILITY };
  }
}

export function serializeVpnGroupVisibility(value: VpnGroupVisibility): string {
  return JSON.stringify({
    attention: value.attention,
    running: value.running,
    idle: value.idle
  });
}

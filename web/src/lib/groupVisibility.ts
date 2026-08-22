export type CollapsibleVpnGroup = 'running' | 'idle';

export type VpnGroupVisibility = Record<CollapsibleVpnGroup, boolean>;

export const DEFAULT_VPN_GROUP_VISIBILITY: VpnGroupVisibility = {
  running: true,
  idle: true
};

export function parseVpnGroupVisibility(value: string | null): VpnGroupVisibility {
  if (!value) return { ...DEFAULT_VPN_GROUP_VISIBILITY };
  try {
    const parsed = JSON.parse(value) as Record<string, unknown>;
    return {
      running: typeof parsed.running === 'boolean' ? parsed.running : true,
      idle: typeof parsed.idle === 'boolean' ? parsed.idle : true
    };
  } catch {
    return { ...DEFAULT_VPN_GROUP_VISIBILITY };
  }
}

export function serializeVpnGroupVisibility(value: VpnGroupVisibility): string {
  return JSON.stringify({ running: value.running, idle: value.idle });
}

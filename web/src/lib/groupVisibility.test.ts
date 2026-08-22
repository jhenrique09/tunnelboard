import { describe, expect, it } from 'vitest';

import {
  DEFAULT_VPN_GROUP_VISIBILITY,
  parseVpnGroupVisibility,
  serializeVpnGroupVisibility
} from './groupVisibility';

describe('connection group visibility', () => {
  it('defaults both optional groups to open', () => {
    expect(parseVpnGroupVisibility(null)).toEqual(DEFAULT_VPN_GROUP_VISIBILITY);
    expect(parseVpnGroupVisibility('{invalid')).toEqual(DEFAULT_VPN_GROUP_VISIBILITY);
  });

  it('round-trips the running and idle group preferences', () => {
    const value = { running: false, idle: true };
    expect(parseVpnGroupVisibility(serializeVpnGroupVisibility(value))).toEqual(value);
  });
});

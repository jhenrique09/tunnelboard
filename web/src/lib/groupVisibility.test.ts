// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import {
  DEFAULT_VPN_GROUP_VISIBILITY,
  parseVpnGroupVisibility,
  serializeVpnGroupVisibility
} from './groupVisibility';

describe('connection group visibility', () => {
  it('defaults every connection group to open', () => {
    expect(parseVpnGroupVisibility(null)).toEqual(DEFAULT_VPN_GROUP_VISIBILITY);
    expect(parseVpnGroupVisibility('{invalid')).toEqual(DEFAULT_VPN_GROUP_VISIBILITY);
  });

  it('round-trips every connection group preference', () => {
    const value = { attention: false, running: false, idle: true };
    expect(parseVpnGroupVisibility(serializeVpnGroupVisibility(value))).toEqual(value);
  });

  it('opens the attention group for preferences saved before it was collapsible', () => {
    expect(parseVpnGroupVisibility('{"running":false,"idle":false}')).toEqual({
      attention: true,
      running: false,
      idle: false
    });
  });
});

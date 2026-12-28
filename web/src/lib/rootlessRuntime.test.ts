// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { rootlessBlock } from './rootlessRuntime';

describe('a driver on a rootless container engine', () => {
  const fortinet = { device_cgroup_rules: ['c 108:* rmw'] };

  it('is blocked only when it needs device access', () => {
    const rootless = { rootless: true, machine: true };
    expect(rootlessBlock(fortinet, rootless)).toBe('machine');
    expect(rootlessBlock({ device_cgroup_rules: [] }, rootless)).toBeNull();
    expect(rootlessBlock(undefined, rootless)).toBeNull();
  });

  it('offers the switch only for a machine Podman manages', () => {
    expect(rootlessBlock(fortinet, { rootless: true, machine: false })).toBe('host');
    expect(rootlessBlock(fortinet, { rootless: false, machine: false })).toBeNull();
    expect(rootlessBlock(fortinet, null)).toBeNull();
  });
});

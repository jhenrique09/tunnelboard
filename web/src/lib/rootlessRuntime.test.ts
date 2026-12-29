// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { offersRootfulSwitch, rootlessBlock } from './rootlessRuntime';

describe('a driver on a rootless container engine', () => {
  const fortinet = { device_cgroup_rules: ['c 108:* rmw'] };

  it('is blocked only when it needs device access', () => {
    const rootless = { rootless: true, machine: true };
    expect(rootlessBlock(fortinet, rootless)).toBe('machine');
    expect(rootlessBlock({ device_cgroup_rules: [] }, rootless)).toBeNull();
    expect(rootlessBlock(undefined, rootless)).toBeNull();
  });

  it('offers the switch for a machine Podman manages and for Podman on a Linux host', () => {
    expect(rootlessBlock(fortinet, { rootless: true, machine: false, system_service: true })).toBe('system');
    expect(rootlessBlock(fortinet, { rootless: true, machine: false })).toBe('host');
    expect(rootlessBlock(fortinet, { rootless: false, machine: false })).toBeNull();
    expect(rootlessBlock(fortinet, null)).toBeNull();
  });

  it('offers the switch on the start failures it can solve', () => {
    expect(offersRootfulSwitch('error.runtime_rootless_machine')).toBe(true);
    expect(offersRootfulSwitch('error.runtime_rootless_system')).toBe(true);
    expect(offersRootfulSwitch('error.runtime_rootless')).toBe(false);
    expect(offersRootfulSwitch(null)).toBe(false);
  });
});

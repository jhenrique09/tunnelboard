// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { ContainerRuntimeStatus, DriverInfo } from '#lib/api/types.ts';

const ROOTFUL_SWITCH_ERRORS = new Set([
  'error.runtime_rootless_machine',
  'error.runtime_rootless_system'
]);

/** Whether a start failed for a reason the interface can solve by enabling rootful mode. */
export function offersRootfulSwitch(code: string | null | undefined): boolean {
  return !!code && ROOTFUL_SWITCH_ERRORS.has(code);
}

/**
 * Why this driver cannot start on the current container engine: "machine" when it is
 * a Podman machine TunnelBoard can switch, "system" when it is Podman on a Linux host,
 * where TunnelBoard can set up a rootful service, and "host" when only the operator
 * can change it.
 */
export function rootlessBlock(
  driver: Pick<DriverInfo, 'device_cgroup_rules'> | undefined,
  runtime: Pick<ContainerRuntimeStatus, 'rootless' | 'machine' | 'system_service'> | null
): 'machine' | 'system' | 'host' | null {
  if (!driver?.device_cgroup_rules?.length || !runtime?.rootless) return null;
  if (runtime.machine) return 'machine';
  return runtime.system_service ? 'system' : 'host';
}

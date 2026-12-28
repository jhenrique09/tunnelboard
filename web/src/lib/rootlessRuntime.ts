// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { ContainerRuntimeStatus, DriverInfo } from '#lib/api/types.ts';

/** The start failure the interface can solve by switching Podman to rootful mode. */
export const ROOTLESS_MACHINE_ERROR = 'error.runtime_rootless_machine';

/**
 * Why this driver cannot start on the current container engine: "machine" when it is
 * a Podman machine TunnelBoard can switch, "host" when only the operator can change it.
 */
export function rootlessBlock(
  driver: Pick<DriverInfo, 'device_cgroup_rules'> | undefined,
  runtime: Pick<ContainerRuntimeStatus, 'rootless' | 'machine'> | null
): 'machine' | 'host' | null {
  if (!driver?.device_cgroup_rules?.length || !runtime?.rootless) return null;
  return runtime.machine ? 'machine' : 'host';
}

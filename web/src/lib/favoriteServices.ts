// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { FavoriteService } from '#lib/api/types.ts';
import type { MessageId } from '#lib/i18n.ts';

export function serviceAvailabilityMessage(service: FavoriteService): MessageId {
  if (!service.routing_complete) return 'services_routing_incomplete';
  if (!service.probe) return 'services_not_tested';
  if (service.probe.stale) return 'services_result_stale';
  return `services_${service.probe.status}` as MessageId;
}

export function canOpenService(service: FavoriteService): boolean {
  return service.routing_complete && Boolean(service.url);
}

export function canCopyService(service: FavoriteService): boolean {
  return Boolean(service.address);
}

export function recurringProbeEnabled(service: FavoriteService): boolean {
  return service.probe_interval_seconds !== null;
}

export function diagnosticServiceTarget(service: FavoriteService): { destination: string; port: number } {
  return { destination: service.host, port: service.port };
}

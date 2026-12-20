// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { RouteSyncCounts, RouteSyncSummary, VpnSummary } from '#lib/api/types.ts';
import { formatList, formatNumber, formatPlural, formatTime, t, type MessageId } from '#lib/i18n.ts';

/**
 * Route-update indicators: the connection row's mark, the workspace bar's
 * "Route updates (n)", the details panel's "VPN networks" section, and the
 * "Needs route review" filter. They all read the summary the status revision
 * carries, which holds counts only, never network values.
 */

export interface RouteUpdateMark {
  tone: 'info' | 'warning';
  /** Tooltip and accessible description, with counts. */
  label: string;
}

/** A connection whose VPN offers networks the operator has not reviewed. */
export function needsRouteReview(vpn: Pick<VpnSummary, 'route_sync'>): boolean {
  const status = vpn.route_sync?.status;
  return status === 'changes_available' || status === 'first_sync';
}

export function routeReviewConnections<T extends Pick<VpnSummary, 'route_sync'>>(vpns: T[]): T[] {
  return vpns.filter(needsRouteReview);
}

/** "3 new networks and 1 network no longer offered". */
export function routeUpdateCounts(summary: RouteSyncSummary): string {
  const parts = [
    ...(summary.new_count > 0
      ? [formatPlural(summary.new_count, { one: 'route_update_new_one', other: 'route_update_new_other' }, { count: formatNumber(summary.new_count) })]
      : []),
    ...(summary.withdrawn_count > 0
      ? [formatPlural(summary.withdrawn_count, { one: 'route_update_withdrawn_one', other: 'route_update_withdrawn_other' }, { count: formatNumber(summary.withdrawn_count) })]
      : [])
  ];
  return parts.length ? formatList(parts) : t('route_update_review_needed');
}

/** The mark on a connection row's route action; warning when VPN routes were withdrawn. */
export function routeUpdateMark(vpn: Pick<VpnSummary, 'route_sync'>): RouteUpdateMark | null {
  const summary = vpn.route_sync;
  if (!summary || !needsRouteReview(vpn)) return null;
  return {
    tone: summary.withdrawn_count > 0 || summary.severity === 'warning' ? 'warning' : 'info',
    label: t('route_update_mark', { details: routeUpdateCounts(summary) })
  };
}

/** The status line of the details panel's "VPN networks" section. */
export function routeSyncStatusLine(summary: RouteSyncSummary | null | undefined): string {
  if (!summary) return t('route_sync_status_unavailable');
  if (!summary.image_supported) return t('route_sync_unsupported');
  switch (summary.status) {
    case 'unavailable': return t('route_sync_status_unavailable');
    case 'settling': return t('route_sync_waiting');
    case 'full_tunnel': return t('route_sync_status_full_tunnel');
    case 'in_sync': return summary.empty_offer ? t('route_sync_status_empty') : t('route_sync_status_in_sync');
    case 'first_sync':
    case 'changes_available': return t('route_update_mark', { details: routeUpdateCounts(summary) });
  }
}

/** "Checked at 10:42" for a live offer, "As of 10:42" for the last known one. */
export function routeSyncCheckedLine(summary: RouteSyncSummary | null | undefined): string | null {
  if (!summary?.checked_at) return null;
  const time = formatTime(summary.checked_at);
  if (!time) return null;
  return summary.live ? t('route_sync_checked_at', { time }) : t('route_sync_as_of', { time });
}

const countMessages: Array<[keyof RouteSyncCounts, MessageId]> = [
  ['withdrawn', 'route_sync_count_withdrawn'],
  ['new', 'route_sync_count_new'],
  ['new_conflict', 'route_sync_count_new_conflict'],
  ['vpn_current', 'route_sync_count_vpn_current'],
  ['covered_by_manual', 'route_sync_count_covered_by_manual'],
  ['manual_unoffered', 'route_sync_count_manual_unoffered'],
  ['ignored', 'route_sync_count_ignored'],
  ['declined', 'route_sync_count_declined']
];

/** The non-zero counts per row type, in impact order. */
export function routeSyncCountRows(summary: RouteSyncSummary | null | undefined): Array<{ key: string; label: string; count: number }> {
  if (!summary) return [];
  return countMessages
    .map(([key, message]) => ({ key, label: t(message), count: Number(summary.counts?.[key] ?? 0) }))
    .filter((row) => row.count > 0);
}

/** Durations and counts recorded to tune the limits; shown, never acted on. */
export function routeSyncInstrumentation(summary: RouteSyncSummary | null | undefined): Array<{ key: string; label: string; value: string }> {
  if (!summary) return [];
  const rows: Array<{ key: string; label: string; value: string }> = [];
  if (summary.connected_to_ready_seconds !== null && summary.connected_to_ready_seconds !== undefined) {
    rows.push({
      key: 'ready',
      label: t('route_sync_ready_time'),
      value: t('route_sync_seconds', { count: formatNumber(Math.round(summary.connected_to_ready_seconds)) })
    });
  }
  if (summary.largest_offer > 0) {
    rows.push({
      key: 'largest',
      label: t('route_sync_largest_offer'),
      value: formatPlural(summary.largest_offer, { one: 'route_sync_networks_one', other: 'route_sync_networks_other' }, { count: formatNumber(summary.largest_offer) })
    });
  }
  return rows;
}

/**
 * The workspace bar's route-updates menu. Its accessible name replaces the
 * visible text, so it carries the same count.
 */
export function routeUpdatesMenuText(count: number): { text: string; label: string } {
  const value = formatNumber(count);
  return {
    text: t('workspace_route_updates', { count: value }),
    label: t('workspace_route_updates_label', { count: value })
  };
}

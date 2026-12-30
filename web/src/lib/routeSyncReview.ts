// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { ApiError } from '#lib/api/transport.ts';
import type {
  RouteSyncReview,
  RouteSyncRow,
  RouteSyncSaveRequest,
  RouteSyncSaveResult,
  RouteSyncSummary,
  RouteValue,
  VpnSummary
} from '#lib/api/types.ts';
import type { TunnelBoardClient } from '#lib/api/client.ts';
import { formatPlural, t } from '#lib/i18n.ts';
import { networkKey } from '#lib/routeValidation.ts';

/**
 * The "Update networks from VPN" review, as data. The dialog renders these
 * sections in impact order and keeps only the operator's selection; what may be
 * saved is decided here and enforced again by the host, which never lets a save
 * touch a route added by the operator.
 */

/** Networks the operator decided on: what to save, and what never to suggest again. */
export interface ReviewChoices {
  selected: ReadonlySet<string>;
  ignore: ReadonlySet<string>;
}

export interface ManualEntry {
  route: RouteValue;
  /** The VPN offers this network or one inside it. */
  offered: boolean;
  /** The exact offered network the VPN may manage on request, if any. */
  manageable: string | null;
  /** The VPN offers nothing that overlaps it; information only. */
  unoffered: boolean;
}

export interface ReviewSections {
  /** VPN routes the VPN no longer offers; selected for removal by default. */
  withdrawn: RouteSyncRow[];
  /** New networks, including those another connection already routes. */
  added: RouteSyncRow[];
  /** New domains the VPN resolves, likewise. */
  domains: RouteSyncRow[];
  /** VPN routes that are still offered; collapsed. */
  unchanged: RouteSyncRow[];
  /** Routes added by the operator; read-only, collapsed. */
  manual: ManualEntry[];
  /** Networks the operator asked never to be suggested again; restorable. */
  ignored: string[];
}

/** Rows a save may change: withdrawn VPN routes and conflict-free new networks. */
export function isActionableRow(row: RouteSyncRow): boolean {
  return row.type === 'withdrawn' || row.type === 'new';
}

/** The host's proposal: withdrawn routes removed, safe new networks added. */
export function defaultChoices(rows: RouteSyncRow[]): ReviewChoices {
  return {
    selected: new Set(rows.filter((row) => isActionableRow(row) && row.selected).map((row) => row.network)),
    ignore: new Set()
  };
}

/**
 * After a stale save the review is read again. A choice survives where the same
 * network is still offered as the same kind of row; anything new starts from the
 * host's proposal.
 */
export function mergeChoices(
  previousRows: RouteSyncRow[],
  previous: ReviewChoices,
  nextRows: RouteSyncRow[]
): ReviewChoices {
  const before = new Map(previousRows.map((row) => [row.network, row.type]));
  const selected = new Set<string>();
  const ignore = new Set<string>();
  for (const row of nextRows) {
    const kept = before.get(row.network) === row.type;
    if (kept && previous.ignore.has(row.network) && isIgnorable(row)) ignore.add(row.network);
    if (!isActionableRow(row) || ignore.has(row.network)) continue;
    if (kept ? previous.selected.has(row.network) : row.selected) selected.add(row.network);
  }
  return { selected, ignore };
}

/** Rows "Don't suggest again" applies to. */
export function isIgnorable(row: RouteSyncRow): boolean {
  return row.type === 'new' || row.type === 'new_conflict';
}

/** "Select all" acts on VPN rows only; routes added by the operator are never selectable. */
export function selectAll(rows: RouteSyncRow[], choices: ReviewChoices): ReviewChoices {
  return {
    selected: new Set(
      rows.filter((row) => isActionableRow(row) && !choices.ignore.has(row.network)).map((row) => row.network)
    ),
    ignore: choices.ignore
  };
}

export function clearSelection(choices: ReviewChoices): ReviewChoices {
  return { selected: new Set(), ignore: choices.ignore };
}

export function toggleSelected(choices: ReviewChoices, network: string, selected: boolean): ReviewChoices {
  const next = new Set(choices.selected);
  if (selected) next.add(network);
  else next.delete(network);
  return { selected: next, ignore: choices.ignore };
}

export function toggleIgnored(choices: ReviewChoices, network: string, ignored: boolean): ReviewChoices {
  const ignore = new Set(choices.ignore);
  const selected = new Set(choices.selected);
  if (ignored) {
    ignore.add(network);
    selected.delete(network);
  } else {
    ignore.delete(network);
  }
  return { selected, ignore };
}

export function reviewSections(review: RouteSyncReview): ReviewSections {
  const rows = review.rows;
  const coveredByManual = rows.filter((row) => row.type === 'covered_by_manual');
  const unoffered = new Set(
    rows.filter((row) => row.type === 'manual_unoffered').map((row) => networkKey(row.network))
  );
  const manual = review.manual_routes.map((route): ManualEntry => {
    // Rows carry canonical networks; a stored route may be spelled differently.
    const key = route.kind === 'domain' ? route.value : networkKey(route.value);
    const offeredRows = coveredByManual.filter(
      (row) => (row.covered_by !== null && networkKey(row.covered_by) === key) || networkKey(row.network) === key
    );
    const exact = offeredRows.find((row) => row.manageable && networkKey(row.network) === key);
    return {
      route,
      offered: offeredRows.length > 0,
      manageable: route.kind !== 'ip' && exact ? exact.network : null,
      unoffered: unoffered.has(key)
    };
  });
  const ignored = [
    ...rows.filter((row) => row.type === 'ignored').map((row) => row.network),
    ...review.ignored
  ];
  const offered = rows.filter((row) => row.type === 'new' || row.type === 'new_conflict');
  return {
    withdrawn: rows.filter((row) => row.type === 'withdrawn'),
    added: offered.filter((row) => row.kind !== 'domain'),
    domains: offered.filter((row) => row.kind === 'domain'),
    unchanged: rows.filter((row) => row.type === 'vpn_current'),
    manual,
    ignored: [...new Set(ignored)]
  };
}

/** Routes added by the operator; the summary always states how many are left alone. */
export function manualRouteCount(review: RouteSyncReview): number {
  return review.manual_count ?? review.manual_routes.length;
}

export function selectedCounts(review: RouteSyncReview, choices: ReviewChoices): { add: number; remove: number } {
  let add = 0;
  let remove = 0;
  for (const row of review.rows) {
    if (!choices.selected.has(row.network)) continue;
    if (row.type === 'new') add += 1;
    if (row.type === 'withdrawn') remove += 1;
  }
  return { add, remove };
}

export interface ReviewSummary {
  /** "3 routes will be added, 1 route will be removed". */
  changes: string;
  /** "5 routes added by you are not changed"; always stated, so the guarantee is visible. */
  manual: string;
}

/** What a save does with the current selection. */
export function reviewSummary(review: RouteSyncReview, choices: ReviewChoices): ReviewSummary {
  const { add, remove } = selectedCounts(review, choices);
  const changes = [
    ...(add ? [formatPlural(add, { one: 'route_sync_summary_add_one', other: 'route_sync_summary_add_other' })] : []),
    ...(remove ? [formatPlural(remove, { one: 'route_sync_summary_remove_one', other: 'route_sync_summary_remove_other' })] : [])
  ];
  return {
    changes: changes.length ? changes.join(', ') : t('route_sync_summary_no_changes'),
    manual: formatPlural(manualRouteCount(review), {
      zero: 'route_sync_summary_manual_none',
      one: 'route_sync_summary_manual_one',
      other: 'route_sync_summary_manual_other'
    })
  };
}

/** A save needs a ready offer the review was computed from. */
export function canSaveReview(review: RouteSyncReview | null): boolean {
  return Boolean(
    review?.available &&
    review.expected_fingerprint &&
    review.expected_revision &&
    review.summary.status !== 'settling'
  );
}

/**
 * "Mark as reviewed" accepts the offer without changing routes. It is not
 * available while a withdrawn VPN route is unresolved, so the warning that
 * traffic to it fails cannot be silenced by accident.
 */
export function canMarkReviewed(review: RouteSyncReview | null): boolean {
  return Boolean(
    review?.available &&
    review.expected_fingerprint &&
    !review.rows.some((row) => row.type === 'withdrawn')
  );
}

/** The request a save sends; conflict rows are never added here. */
export function savePayload(review: RouteSyncReview, choices: ReviewChoices): RouteSyncSaveRequest | null {
  if (!canSaveReview(review)) return null;
  const add: string[] = [];
  const remove: string[] = [];
  const ignore: string[] = [];
  for (const row of review.rows) {
    if (choices.ignore.has(row.network) && isIgnorable(row)) {
      ignore.push(row.network);
      continue;
    }
    if (!choices.selected.has(row.network)) continue;
    if (row.type === 'new') add.push(row.network);
    if (row.type === 'withdrawn') remove.push(row.network);
  }
  return {
    expected_fingerprint: review.expected_fingerprint as string,
    expected_revision: review.expected_revision as string,
    add,
    remove,
    ignore
  };
}

export function isStaleReview(reason: unknown): boolean {
  return reason instanceof ApiError && reason.body.code === 'error.route_sync_stale';
}

/**
 * A new connection without network routes ends the wizard on its VPN networks
 * instead of at "connected"; one that already routes networks goes straight to
 * resource setup.
 */
export function offersNetworkImport(vpn: Pick<VpnSummary, 'routes'>): boolean {
  return !vpn.routes.some((route) => route.kind === 'network' || route.kind === 'ip');
}

/**
 * What the review shows instead of rows, or `review` when it lists them. Only the
 * wizard waits (`waiting`, then `timed_out`); a review opened elsewhere while the
 * VPN is still setting up shows `settling` with a reload action instead of a
 * spinner that nothing would ever stop.
 */
export type OfferStage =
  | 'waiting'
  | 'timed_out'
  | 'settling'
  | 'unsupported'
  | 'unavailable'
  | 'full_tunnel'
  | 'empty'
  | 'review';

/** How long the wizard waits for the VPN to finish setting up its networks. */
export const OFFER_WAIT_LIMIT_MS = 30_000;
export const OFFER_POLL_INTERVAL_MS = 3_000;

/**
 * Where an offer stands. While the VPN is still installing its networks the
 * wizard waits up to `OFFER_WAIT_LIMIT_MS`, then offers "Check later". A connection
 * that has not been observed yet is waited on the same way when `waiting` is
 * allowed, because a new connection has its first offer only seconds after it
 * is ready.
 */
export function offerStage(
  summary: RouteSyncSummary | null | undefined,
  elapsedMs = 0,
  waiting = false
): OfferStage {
  if (summary && !summary.image_supported) return 'unsupported';
  const pending = !summary || summary.status === 'settling' || summary.status === 'unavailable';
  if (pending) {
    if (waiting) return elapsedMs < OFFER_WAIT_LIMIT_MS ? 'waiting' : 'timed_out';
    return summary?.status === 'settling' ? 'settling' : 'unavailable';
  }
  // A full tunnel has no networks to list, but it may still name domains.
  if ((summary.full_tunnel || summary.status === 'full_tunnel') && !summary.domain_count) return 'full_tunnel';
  if (summary.empty_offer) return 'empty';
  return 'review';
}

/**
 * The wizard's wait for a first offer. Polling reads the stored review only: the
 * background observation fetches a new offer on its own, and an explicit check
 * would publish a status change on every poll. The time limit is a timer of its
 * own, so a poll that never answers cannot keep the wait open, and `stop` clears
 * everything when the dialog goes away.
 */
export interface OfferWait {
  stop(): void;
}

export function startOfferWait(options: {
  poll: () => Promise<boolean>;
  ontimeout: () => void;
  interval?: number;
  limit?: number;
}): OfferWait {
  const interval = options.interval ?? OFFER_POLL_INTERVAL_MS;
  let stopped = false;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  const limitTimer = setTimeout(() => {
    if (stopped) return;
    stopped = true;
    if (pollTimer !== null) clearTimeout(pollTimer);
    options.ontimeout();
  }, options.limit ?? OFFER_WAIT_LIMIT_MS);
  const schedule = () => {
    if (stopped) return;
    pollTimer = setTimeout(async () => {
      pollTimer = null;
      if (stopped) return;
      let done = false;
      try {
        done = await options.poll();
      } catch {
        done = false;
      }
      if (done) {
        stopped = true;
        clearTimeout(limitTimer);
        return;
      }
      schedule();
    }, interval);
  };
  schedule();
  return {
    stop() {
      stopped = true;
      clearTimeout(limitTimer);
      if (pollTimer !== null) clearTimeout(pollTimer);
    }
  };
}

/**
 * A save, then the dashboard refresh. Only the save decides success: a refresh
 * that fails afterwards is reported separately and never makes a saved change
 * look unsaved, which would invite a second save from a reset selection.
 */
export async function saveThenRefresh(
  save: () => Promise<RouteSyncSaveResult>,
  refresh?: () => void | Promise<void>
): Promise<{ result: RouteSyncSaveResult; refreshed: boolean }> {
  const result = await save();
  try {
    await refresh?.();
    return { result, refreshed: true };
  } catch {
    return { result, refreshed: false };
  }
}

/**
 * Accept a conflicting network or domain as a VPN route of this connection: the existing
 * transfer takes it from the other connection, then the origin change hands it
 * to the VPN, both through the revision-aware route mutations.
 */
export async function transferConflictToVpn(
  client: Pick<TunnelBoardClient, 'addRoute' | 'routeSyncReview' | 'setRouteOrigin'>,
  connection: string,
  { network, kind }: Pick<RouteSyncRow, 'network' | 'kind'>
): Promise<RouteSyncReview> {
  await client.addRoute(connection, { kind, value: network, transfer: true });
  const reviewed = await client.routeSyncReview(connection);
  if (!reviewed.expected_revision) return reviewed;
  return client.setRouteOrigin(connection, network, 'vpn', reviewed.expected_revision);
}

/**
 * Hand several routes added by the operator to the VPN, one revision-aware change
 * at a time. Each answer is reported as it arrives, so a failure part way leaves
 * the review showing what was already handed over.
 */
export async function manageRoutes(
  client: Pick<TunnelBoardClient, 'setRouteOrigin'>,
  connection: string,
  networks: string[],
  expectedRevision: string,
  onstep: (review: RouteSyncReview) => void
): Promise<void> {
  let revision: string | null = expectedRevision;
  for (const network of networks) {
    if (!revision) return;
    const next = await client.setRouteOrigin(connection, network, 'vpn', revision);
    onstep(next);
    revision = next.expected_revision;
  }
}

/** The checkbox of a row is named by what saving it does, not by the network alone. */
export function rowCheckboxLabel(row: RouteSyncRow): string {
  return row.type === 'withdrawn'
    ? t('route_sync_row_remove', { network: row.network })
    : t('route_sync_row_add', { network: row.network });
}

/** A row action named with its network, so a list of them stays distinguishable. */
const ROW_ACTION_LABELS = {
  keep: 'route_sync_row_action_keep',
  transfer: 'route_sync_row_action_transfer',
  dont_suggest: 'route_sync_row_action_dont_suggest',
  undo: 'route_sync_row_action_undo',
  suggest_again: 'route_sync_row_action_suggest_again',
  manage: 'route_sync_row_action_manage'
} as const;

export function rowActionLabel(action: keyof typeof ROW_ACTION_LABELS, network: string): string {
  return t(ROW_ACTION_LABELS[action], { network });
}

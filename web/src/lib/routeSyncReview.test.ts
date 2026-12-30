// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '#lib/api/transport.ts';
import type { RouteSyncReview, RouteSyncRow, RouteSyncSummary } from '#lib/api/types.ts';
import { applyLocale } from '#lib/i18n.ts';
import {
  OFFER_WAIT_LIMIT_MS,
  canMarkReviewed,
  canSaveReview,
  clearSelection,
  defaultChoices,
  isStaleReview,
  manageRoutes,
  mergeChoices,
  offerStage,
  offersNetworkImport,
  reviewSections,
  reviewSummary,
  rowActionLabel,
  rowCheckboxLabel,
  savePayload,
  saveThenRefresh,
  selectAll,
  startOfferWait,
  toggleIgnored,
  toggleSelected,
  transferConflictToVpn
} from './routeSyncReview';

const fingerprint = 'f'.repeat(64);

function summary(overrides: Partial<RouteSyncSummary> = {}): RouteSyncSummary {
  return {
    status: 'changes_available', severity: 'info', mode: 'notify', live: true, image_supported: true,
    checked_at: '2026-12-20T12:00:00Z', reviewed_at: null, changing: false, full_tunnel: false,
    empty_offer: false, truncated: false, offer_count: 4, domain_count: 0, new_count: 2, withdrawn_count: 0,
    counts: {}, connected_to_ready_seconds: 4, largest_offer: 4, ...overrides
  };
}

function row(network: string, type: RouteSyncRow['type'], overrides: Partial<RouteSyncRow> = {}): RouteSyncRow {
  return {
    network, kind: network.startsWith('*.') ? 'domain' : 'network', type, selected: type === 'new' || type === 'withdrawn', conflict: null, host_overlap: null,
    declined: false, manageable: false, covered_by: null, ...overrides
  };
}

function review(rows: RouteSyncRow[], overrides: Partial<RouteSyncReview> = {}): RouteSyncReview {
  return {
    connection: 'customer-a',
    available: true,
    summary: summary(),
    rows,
    manual_routes: [
      { kind: 'domain', value: 'intranet.example.com' },
      { kind: 'network', value: '10.10.0.0/16' },
      { kind: 'network', value: '10.60.0.0/16' },
      { kind: 'ip', value: '10.30.0.8/32', alias: 'db.internal' },
      { kind: 'network', value: '172.16.0.0/12' }
    ],
    manual_count: 5,
    vpn_count: 2,
    expected_fingerprint: fingerprint,
    expected_revision: 'revision-9',
    offer: null,
    ignored: [],
    ...overrides
  };
}

const rows: RouteSyncRow[] = [
  row('10.90.0.0/16', 'withdrawn'),
  row('10.20.0.0/16', 'new'),
  row('10.21.0.0/16', 'new'),
  row('10.22.0.0/16', 'new'),
  row('10.23.0.0/16', 'new', { selected: false, host_overlap: '10.23.0.0/24' }),
  row('10.24.0.0/16', 'new_conflict', { selected: false, conflict: { owner: 'customer-b', existing: '10.24.0.0/16' } }),
  row('10.40.0.0/16', 'vpn_current'),
  row('10.10.0.0/16', 'covered_by_manual', { selected: false, manageable: true, covered_by: '10.10.0.0/16' }),
  row('10.60.4.0/24', 'covered_by_manual', { selected: false, covered_by: '10.60.0.0/16' }),
  row('172.16.0.0/12', 'manual_unoffered', { selected: false }),
  row('10.70.0.0/16', 'ignored', { selected: false })
];

afterEach(() => vi.unstubAllGlobals());

function english() {
  const values = new Map<string, string>();
  vi.stubGlobal('navigator', { languages: ['en-US'] });
  vi.stubGlobal('document', { documentElement: { lang: '', dir: '' } });
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value)
  });
}

describe('route update review', () => {
  it('selects withdrawn routes and safe new networks by default, never conflicts or overlaps', () => {
    expect([...defaultChoices(rows).selected]).toEqual(['10.90.0.0/16', '10.20.0.0/16', '10.21.0.0/16', '10.22.0.0/16']);
  });

  it('states the change and always the untouched routes added by you', () => {
    english();
    applyLocale('en');
    const current = review(rows);

    expect(reviewSummary(current, defaultChoices(rows))).toEqual({
      changes: '3 routes will be added, 1 route will be removed',
      manual: '5 routes added by you are not changed'
    });
    expect(reviewSummary(current, clearSelection(defaultChoices(rows)))).toEqual({
      changes: 'No routes will change',
      manual: '5 routes added by you are not changed'
    });
    expect(reviewSummary(review(rows, { manual_count: 1 }), defaultChoices(rows)).manual).toBe(
      '1 route added by you is not changed'
    );
    expect(reviewSummary(review(rows, { manual_count: 0, manual_routes: [] }), defaultChoices(rows)).manual).toBe(
      'No routes added by you'
    );

    applyLocale('pt-BR');
    expect(reviewSummary(current, defaultChoices(rows))).toEqual({
      changes: '3 rotas serão adicionadas, 1 rota será removida',
      manual: '5 rotas adicionadas por você não são alteradas'
    });
    applyLocale('en');
  });

  it('lists routes added by you read-only, marking what the VPN offers and what it may manage', () => {
    const sections = reviewSections(review(rows, { ignored: ['10.71.0.0/16'] }));

    expect(sections.withdrawn.map((item) => item.network)).toEqual(['10.90.0.0/16']);
    expect(sections.added.map((item) => item.type)).toEqual(['new', 'new', 'new', 'new', 'new_conflict']);
    expect(sections.unchanged.map((item) => item.network)).toEqual(['10.40.0.0/16']);
    expect(sections.ignored).toEqual(['10.70.0.0/16', '10.71.0.0/16']);
    expect(sections.manual.map((entry) => [entry.route.value, entry.offered, entry.manageable, entry.unoffered])).toEqual([
      ['intranet.example.com', false, null, false],
      ['10.10.0.0/16', true, '10.10.0.0/16', false],
      ['10.60.0.0/16', true, null, false],
      ['10.30.0.8/32', false, null, false],
      ['172.16.0.0/12', false, null, true]
    ]);
  });

  it('matches routes added by you to rows whatever their spelling', () => {
    const spelled = reviewSections(
      review(
        [
          row('10.9.0.5/32', 'manual_unoffered'),
          row('fd00::/64', 'covered_by_manual', { manageable: true, covered_by: 'fd00::/64' })
        ],
        {
          manual_routes: [
            { kind: 'ip', value: '10.9.0.5' },
            { kind: 'network', value: 'FD00:0::/64' }
          ]
        }
      )
    );
    expect(spelled.manual.map((entry) => [entry.offered, entry.manageable, entry.unoffered])).toEqual([
      [false, null, true],
      [true, 'fd00::/64', false]
    ]);
  });

  it('saves only VPN rows: selected additions and removals, and networks not to suggest again', () => {
    let choices = defaultChoices(rows);
    choices = toggleSelected(choices, '10.21.0.0/16', false);
    choices = toggleIgnored(choices, '10.22.0.0/16', true);
    choices = toggleIgnored(choices, '10.24.0.0/16', true);
    // Crafted selections of rows a save may not change are dropped here as well.
    choices = toggleSelected(choices, '10.24.0.0/16', true);
    choices = toggleSelected(choices, '10.10.0.0/16', true);
    choices = toggleSelected(choices, '172.16.0.0/12', true);

    expect(savePayload(review(rows), choices)).toEqual({
      expected_fingerprint: fingerprint,
      expected_revision: 'revision-9',
      add: ['10.20.0.0/16'],
      remove: ['10.90.0.0/16'],
      ignore: ['10.22.0.0/16', '10.24.0.0/16']
    });
  });

  it('applies select all and clear to VPN rows only', () => {
    const ignored = toggleIgnored(defaultChoices(rows), '10.22.0.0/16', true);
    const all = selectAll(rows, ignored);

    expect([...all.selected]).toEqual(['10.90.0.0/16', '10.20.0.0/16', '10.21.0.0/16', '10.23.0.0/16']);
    expect([...all.ignore]).toEqual(['10.22.0.0/16']);
    expect(clearSelection(all).selected.size).toBe(0);
  });

  it('keeps mark as reviewed unavailable while a withdrawn VPN route is unresolved', () => {
    expect(canMarkReviewed(review(rows))).toBe(false);
    expect(canMarkReviewed(review(rows.filter((item) => item.type !== 'withdrawn')))).toBe(true);
    expect(canMarkReviewed(review([], { available: false, expected_fingerprint: null }))).toBe(false);
  });

  it('saves only a ready offer the review was computed from', () => {
    expect(canSaveReview(review(rows))).toBe(true);
    expect(canSaveReview(review(rows, { summary: summary({ status: 'settling' }) }))).toBe(false);
    expect(canSaveReview(review(rows, { expected_fingerprint: null }))).toBe(false);
    expect(savePayload(review(rows, { available: false }), defaultChoices(rows))).toBeNull();
  });

  it('keeps choices where rows still exist after a stale save, and proposes the rest anew', () => {
    let choices = toggleSelected(defaultChoices(rows), '10.20.0.0/16', false);
    choices = toggleIgnored(choices, '10.21.0.0/16', true);
    const next = [
      row('10.20.0.0/16', 'new'),
      row('10.21.0.0/16', 'new'),
      row('10.22.0.0/16', 'vpn_current'),
      row('10.25.0.0/16', 'new'),
      row('10.90.0.0/16', 'withdrawn')
    ];

    const merged = mergeChoices(rows, choices, next);

    expect([...merged.selected]).toEqual(['10.25.0.0/16', '10.90.0.0/16']);
    expect([...merged.ignore]).toEqual(['10.21.0.0/16']);
  });

  it('recognizes the stale-review refusal from either transport', () => {
    expect(isStaleReview(new ApiError(409, { code: 'error.route_sync_stale' }))).toBe(true);
    expect(isStaleReview(new ApiError(400, { code: 'error.route_sync_rejected' }))).toBe(false);
    expect(isStaleReview(new Error('error.route_sync_stale'))).toBe(false);
  });
});

describe('offer stage', () => {
  it('waits for a settling offer up to the limit, then offers to check later', () => {
    expect(offerStage(summary({ status: 'settling' }), 0, true)).toBe('waiting');
    expect(offerStage(summary({ status: 'settling' }), OFFER_WAIT_LIMIT_MS - 1, true)).toBe('waiting');
    expect(offerStage(summary({ status: 'settling' }), OFFER_WAIT_LIMIT_MS, true)).toBe('timed_out');
  });

  it('waits for a first offer only where the caller asked to wait', () => {
    expect(offerStage(summary({ status: 'unavailable' }), 0, true)).toBe('waiting');
    expect(offerStage(null, 0, true)).toBe('waiting');
    expect(offerStage(summary({ status: 'unavailable' }), 0, false)).toBe('unavailable');
  });

  it('reports a settling offer outside the wizard instead of an unavailable one', () => {
    expect(offerStage(summary({ status: 'settling' }), 0, false)).toBe('settling');
    expect(offerStage(summary({ status: 'settling' }), OFFER_WAIT_LIMIT_MS * 2, false)).toBe('settling');
  });

  it('explains a full tunnel, an empty offer, and an image that cannot report networks', () => {
    expect(offerStage(summary({ status: 'full_tunnel', full_tunnel: true }), 0, true)).toBe('full_tunnel');
    expect(offerStage(summary({ status: 'in_sync', empty_offer: true }), 0, true)).toBe('empty');
    expect(offerStage(summary({ status: 'unavailable', image_supported: false }), 0, true)).toBe('unsupported');
    expect(offerStage(summary({ status: 'first_sync' }), 0, true)).toBe('review');
  });
});

describe('wizard networks step', () => {
  it('ends the wizard on VPN networks only for a connection without network routes', () => {
    expect(offersNetworkImport({ routes: [] })).toBe(true);
    expect(offersNetworkImport({ routes: [{ kind: 'domain', value: 'intranet.example.com' }] })).toBe(true);
    expect(offersNetworkImport({ routes: [{ kind: 'network', value: '10.20.0.0/16' }] })).toBe(false);
    expect(offersNetworkImport({ routes: [{ kind: 'ip', value: '10.30.0.8/32' }] })).toBe(false);
  });

  it('shows the waiting state while settling, then check later, and never lists rows meanwhile', () => {
    const settling = summary({ status: 'settling' });
    const stages = [0, 10_000, 29_999, 30_000, 45_000].map((elapsed) => offerStage(settling, elapsed, true));

    expect(stages).toEqual(['waiting', 'waiting', 'waiting', 'timed_out', 'timed_out']);
  });

  it('links a full tunnel and an empty offer to resource setup instead of a review', () => {
    expect(offerStage(summary({ status: 'full_tunnel', full_tunnel: true, empty_offer: false }), 31_000, true)).toBe('full_tunnel');
    expect(offerStage(summary({ status: 'in_sync', empty_offer: true }), 31_000, true)).toBe('empty');
  });
});

describe('offer wait', () => {
  afterEach(() => vi.useRealTimers());

  it('times out on its own timer even while a poll never answers', async () => {
    vi.useFakeTimers();
    const poll = vi.fn(() => new Promise<boolean>(() => undefined));
    const ontimeout = vi.fn();
    startOfferWait({ poll, ontimeout, interval: 1_000, limit: 5_000 });

    await vi.advanceTimersByTimeAsync(1_000);
    expect(poll).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(4_000);

    expect(ontimeout).toHaveBeenCalledTimes(1);
    expect(poll).toHaveBeenCalledTimes(1);
  });

  it('polls until an offer is ready and then stops without timing out', async () => {
    vi.useFakeTimers();
    const poll = vi.fn().mockResolvedValueOnce(false).mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce(true);
    const ontimeout = vi.fn();
    startOfferWait({ poll, ontimeout, interval: 1_000, limit: 10_000 });

    await vi.advanceTimersByTimeAsync(20_000);

    expect(poll).toHaveBeenCalledTimes(3);
    expect(ontimeout).not.toHaveBeenCalled();
  });

  it('clears every timer when stopped', async () => {
    vi.useFakeTimers();
    const poll = vi.fn(async () => false);
    const ontimeout = vi.fn();
    const wait = startOfferWait({ poll, ontimeout, interval: 1_000, limit: 5_000 });

    wait.stop();
    await vi.advanceTimersByTimeAsync(10_000);

    expect(poll).not.toHaveBeenCalled();
    expect(ontimeout).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('saving and transferring', () => {
  const saved = { review: null, pending_apply: true } as never;

  it('keeps a successful save when the refresh afterwards fails', async () => {
    const outcome = await saveThenRefresh(async () => saved, async () => {
      throw new Error('offline');
    });

    expect(outcome).toEqual({ result: saved, refreshed: false });
  });

  it('reports a save that fails as a failure, without refreshing', async () => {
    const refresh = vi.fn();
    await expect(saveThenRefresh(async () => {
      throw new Error('rejected');
    }, refresh)).rejects.toThrow('rejected');
    expect(refresh).not.toHaveBeenCalled();
  });

  it('transfers a conflicting network, then hands it to the VPN at the new revision', async () => {
    const calls: string[] = [];
    const client = {
      addRoute: vi.fn(async () => { calls.push('add'); return {}; }),
      routeSyncReview: vi.fn(async () => { calls.push('review'); return { expected_revision: 'r2' }; }),
      setRouteOrigin: vi.fn(async () => { calls.push('origin'); return { expected_revision: 'r3' }; })
    };

    const result = await transferConflictToVpn(client as never, 'customer-a', row('10.20.0.0/16', 'new_conflict'));

    expect(calls).toEqual(['add', 'review', 'origin']);
    expect(client.addRoute).toHaveBeenCalledWith('customer-a', { kind: 'network', value: '10.20.0.0/16', transfer: true });
    expect(client.setRouteOrigin).toHaveBeenCalledWith('customer-a', '10.20.0.0/16', 'vpn', 'r2');
    expect(result).toEqual({ expected_revision: 'r3' });

    await transferConflictToVpn(client as never, 'customer-a', row('*.corp.example.com', 'new_conflict'));
    expect(client.addRoute).toHaveBeenLastCalledWith('customer-a', { kind: 'domain', value: '*.corp.example.com', transfer: true });
  });
});

describe('handing several routes to the VPN', () => {
  it('chains the revisions and reports each step', async () => {
    const setRouteOrigin = vi.fn()
      .mockResolvedValueOnce({ expected_revision: 'r2' })
      .mockResolvedValueOnce({ expected_revision: 'r3' });
    const onstep = vi.fn();

    await manageRoutes({ setRouteOrigin } as never, 'customer-a', ['10.10.0.0/16', '10.11.0.0/16'], 'r1', onstep);

    expect(setRouteOrigin.mock.calls).toEqual([
      ['customer-a', '10.10.0.0/16', 'vpn', 'r1'],
      ['customer-a', '10.11.0.0/16', 'vpn', 'r2']
    ]);
    expect(onstep.mock.calls.map(([next]) => next.expected_revision)).toEqual(['r2', 'r3']);
  });

  it('stops at a failure and keeps what was already handed over', async () => {
    const setRouteOrigin = vi.fn()
      .mockResolvedValueOnce({ expected_revision: 'r2' })
      .mockRejectedValueOnce(new Error('stale'));
    const onstep = vi.fn();

    await expect(
      manageRoutes({ setRouteOrigin } as never, 'customer-a', ['10.10.0.0/16', '10.11.0.0/16', '10.12.0.0/16'], 'r1', onstep)
    ).rejects.toThrow('stale');

    expect(setRouteOrigin).toHaveBeenCalledTimes(2);
    expect(onstep).toHaveBeenCalledTimes(1);
  });
});

describe('domains the VPN resolves', () => {
  const offered = [row('10.20.0.0/16', 'new'), row('*.corp.example.com', 'new'), row('*.lab.example.com', 'new_conflict', { selected: false })];

  it('are listed apart from networks and saved with them', () => {
    const current = review(offered);
    const sections = reviewSections(current);
    expect(sections.added.map((item) => item.network)).toEqual(['10.20.0.0/16']);
    expect(sections.domains.map((item) => item.network)).toEqual(['*.corp.example.com', '*.lab.example.com']);
    expect(savePayload(current, defaultChoices(current.rows))?.add).toEqual(['10.20.0.0/16', '*.corp.example.com']);
  });

  it('can be handed to the VPN when the operator added exactly that domain', () => {
    const manual = { kind: 'domain' as const, value: '*.corp.example.com' };
    const [entry] = reviewSections(review(
      [row('*.corp.example.com', 'covered_by_manual', { manageable: true, covered_by: '*.corp.example.com' })],
      { manual_routes: [manual] }
    )).manual;
    expect(entry).toMatchObject({ offered: true, manageable: '*.corp.example.com' });
  });

  it('are still reviewed when the VPN is a full tunnel without networks', () => {
    expect(offerStage(summary({ status: 'first_sync', full_tunnel: true, domain_count: 1 }))).toBe('review');
    expect(offerStage(summary({ status: 'full_tunnel', full_tunnel: true, domain_count: 1 }))).toBe('review');
  });
});

describe('row labels', () => {
  it('names checkboxes by what saving does and actions by their network', () => {
    english();
    applyLocale('en');

    expect(rowCheckboxLabel(row('10.20.0.0/16', 'new'))).toBe('Add 10.20.0.0/16 as a route from the VPN');
    expect(rowCheckboxLabel(row('10.30.0.0/16', 'withdrawn'))).toBe('Remove 10.30.0.0/16, which the VPN no longer offers');
    expect(rowActionLabel('keep', '10.40.0.0/16')).toBe('Keep this route: 10.40.0.0/16');
    expect(rowActionLabel('transfer', '10.40.0.0/16')).toBe('Move to this connection: 10.40.0.0/16');
  });
});

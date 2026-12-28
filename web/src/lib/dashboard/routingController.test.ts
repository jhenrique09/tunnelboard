// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { TunnelBoardClient } from '#lib/api/client.ts';
import type { RouteChangeReview } from '#lib/api/types.ts';
import { DashboardState } from './dashboardState.svelte.ts';
import { DialogState } from './dialogState.svelte.ts';
import { RoutingController } from './routingController.ts';
import type { StatusSync } from './statusSync.svelte.ts';

function setup() {
  const answers: { resolve: (review: RouteChangeReview) => void; reject: (reason: Error) => void }[] = [];
  const client = {
    routeChangeReview: () => new Promise<RouteChangeReview>((resolve, reject) => answers.push({ resolve, reject }))
  } as unknown as TunnelBoardClient;
  const dashboard = new DashboardState();
  const dialogs = new DialogState();
  return { answers, dashboard, dialogs, routing: new RoutingController(dashboard, {} as StatusSync, dialogs, client) };
}

const review = (id: string) => ({ saved_revision_id: id }) as RouteChangeReview;

describe('route change review', () => {
  it('opens before the review is read, and asks only once', async () => {
    const { answers, dialogs, routing } = setup();
    const opening = routing.applyRoutes();
    void routing.applyRoutes();
    expect(dialogs.routeReviewLoading).toBe(true);
    expect(answers).toHaveLength(1);

    answers[0].resolve(review('revision-a'));
    await opening;
    expect(dialogs.routeReviewLoading).toBe(false);
    expect(dialogs.routeReview?.saved_revision_id).toBe('revision-a');
  });

  it('stays closed when it was closed while loading, and ignores that answer', async () => {
    const { answers, dialogs, routing } = setup();
    const first = routing.applyRoutes();
    dialogs.closeRouteReview();
    const second = routing.applyRoutes();
    answers[0].resolve(review('revision-a'));
    await first;
    expect(dialogs.routeReview).toBeNull();
    expect(dialogs.routeReviewLoading).toBe(true);

    answers[1].resolve(review('revision-b'));
    await second;
    expect(dialogs.routeReview?.saved_revision_id).toBe('revision-b');
  });

  it('closes and reports a review that cannot be read', async () => {
    const { answers, dashboard, dialogs, routing } = setup();
    const opening = routing.applyRoutes();
    answers[0].reject(new Error('unavailable'));
    await opening;
    expect(dialogs.routeReviewLoading).toBe(false);
    expect(dashboard.failure).toBeTruthy();
  });
});

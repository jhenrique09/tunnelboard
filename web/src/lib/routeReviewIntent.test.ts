// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { latestRouteReview, routeReviewFromHash, routeReviewsFromUiActions } from './routeReviewIntent';

describe('route-update notification actions', () => {
  it('opens the review a browser notification names in the URL hash', () => {
    expect(routeReviewFromHash('#/route-review/customer-a')).toBe('customer-a');
    expect(routeReviewFromHash('#/route-review/customer%2Da')).toBe('customer-a');
  });

  it('ignores other hashes, including the desktop transport marker', () => {
    expect(routeReviewFromHash('')).toBeNull();
    expect(routeReviewFromHash('#tunnelboard_transport=pywebview')).toBeNull();
    expect(routeReviewFromHash('#/route-review/')).toBeNull();
    expect(routeReviewFromHash('#/route-review/Customer-A')).toBeNull();
    expect(routeReviewFromHash('#/route-review/customer-a/../b')).toBeNull();
    expect(routeReviewFromHash('#/route-review/%E0%A4%A')).toBeNull();
  });

  it('turns desktop in-application actions into the same review intents', () => {
    expect(routeReviewsFromUiActions([
      { kind: 'route_review', connection: 'customer-a' },
      { kind: 'route_review', connection: 'customer-b' },
      { kind: 'route_review', connection: 'customer-a' },
      { kind: 'something_else', connection: 'customer-c' },
      { kind: 'route_review', connection: '../customer-d' },
      null,
      'route_review'
    ])).toEqual(['customer-a', 'customer-b']);
    expect(routeReviewsFromUiActions(undefined)).toEqual([]);
  });

  it('opens the most recent review when several arrive together', () => {
    expect(latestRouteReview(['customer-a', 'customer-b'])).toBe('customer-b');
    expect(latestRouteReview([])).toBeNull();
  });
});

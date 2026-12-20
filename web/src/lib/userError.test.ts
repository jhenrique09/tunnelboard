// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { ApiError } from './api/transport';
import { OperatorError, userFacingError } from './userError';

describe('userFacingError', () => {
  const fallback = 'TunnelBoard could not complete this action.';

  it('replaces internal desktop and network details with operator-facing copy', () => {
    for (const message of [
      'The pywebview bridge did not become ready.',
      'desktop_bridge_error',
      'WebSocket connection failed',
      'Failed to fetch',
      'NetworkError when attempting to fetch resource.'
    ]) {
      expect(userFacingError(new Error(message), fallback)).toBe(fallback);
    }
  });

  it('preserves a domain error that helps the operator fix the request', () => {
    expect(userFacingError(new OperatorError('Stop the connection before editing it.'), fallback))
      .toBe('Stop the connection before editing it.');
  });

  it('shows coded backend errors and hides engine wording it cannot vouch for', () => {
    expect(userFacingError(new ApiError(409, { code: 'error.route_review_stale' }), fallback))
      .not.toBe(fallback);
    expect(userFacingError(new ApiError(500, { code: 'desktop_bridge_error' }), fallback)).toBe(fallback);
    for (const message of [
      'The network connection was lost.',
      "undefined is not an object (evaluating 'state.items')",
      'A server with the specified hostname could not be found.',
      'The operation couldn’t be completed.'
    ]) {
      expect(userFacingError(new Error(message), fallback)).toBe(fallback);
    }
  });

  it('uses the fallback for unknown thrown values', () => {
    expect(userFacingError('connection failed', fallback)).toBe(fallback);
  });
});

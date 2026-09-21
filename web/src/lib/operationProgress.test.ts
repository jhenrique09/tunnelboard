// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { OperationRecord } from './api/types';
import {
  connectionOperationBusy,
  newestOperation,
  pendingOperation,
  visibleOperations
} from './operationProgress';

function operation(overrides: Partial<OperationRecord> = {}): OperationRecord {
  return {
    id: 'operation-a',
    kind: 'start',
    status: 'running',
    step: 'testing_connection',
    message_code: 'operation.connection.testing',
    message_arguments: {},
    result: null,
    error_code: null,
    error_arguments: null,
    created_at: '2026-09-16T12:00:00Z',
    updated_at: '2026-09-16T12:00:01Z',
    challenge: null,
    ...overrides
  };
}

describe('dashboard operation progress', () => {
  it('ends the progress banner as soon as completion is known, before dashboard refresh finishes', () => {
    const checking = operation();
    const completed = operation({
      status: 'succeeded',
      step: 'complete',
      message_code: 'operation.completed',
      updated_at: '2026-09-16T12:00:02Z'
    });

    expect(pendingOperation([checking])).toBe(checking);
    expect(pendingOperation([newestOperation(checking, completed)])).toBeNull();
    // The older operation poll arrives after the connection event's newer read.
    expect(newestOperation(completed, checking)).toBe(completed);
    expect(pendingOperation([newestOperation(completed, checking)])).toBeNull();
  });

  it('never shows failed operations as spinning progress', () => {
    const failed = operation({ status: 'failed', message_code: 'operation.failed' });
    expect(pendingOperation([failed])).toBeNull();
    expect(newestOperation(failed, operation())).toBe(failed);
  });

  it('continues displaying another pending operation while a completed one is retained', () => {
    const completed = operation({ status: 'succeeded' });
    const queued = operation({ id: 'operation-b', status: 'queued' });
    expect(pendingOperation([completed, queued])).toBe(queued);
    expect(pendingOperation([null, queued])).toBe(queued);
    expect(pendingOperation([null])).toBeNull();
  });

  it('does not regress a newer progress step when an earlier read arrives late', () => {
    const saving = operation({
      step: 'trusting_gateway_certificate',
      message_code: 'operation.certificate.saving',
      updated_at: '2026-09-16T12:00:02Z'
    });
    expect(newestOperation(saving, operation())).toBe(saving);
    expect(newestOperation(operation(), saving)).toBe(saving);
  });

  it('does not apply a response to a replacement operation', () => {
    const replacement = operation({ id: 'operation-b' });
    expect(newestOperation(replacement, operation({ status: 'succeeded' }))).toBe(replacement);
  });

  it('accepts completion even when timestamps round to the same millisecond', () => {
    const completed = operation({ status: 'succeeded' });
    expect(newestOperation(operation(), completed)).toBe(completed);
  });

  it('keeps unrelated connections available during a lifecycle operation', () => {
    const operations = { alpha: operation() };
    expect(connectionOperationBusy('alpha', null, operations, {})).toBe(true);
    expect(connectionOperationBusy('beta', null, operations, {})).toBe(false);
    expect(connectionOperationBusy('beta', operation({ kind: 'apply_routes' }), operations, {})).toBe(true);
  });

  it('blocks only the connection whose lifecycle request is being submitted', () => {
    const submissions = { alpha: true };
    expect(connectionOperationBusy('alpha', null, {}, submissions)).toBe(true);
    expect(connectionOperationBusy('beta', null, {}, submissions)).toBe(false);
  });

  it('shows one named progress entry for every pending connection operation', () => {
    const alpha = operation({ id: 'operation-alpha' });
    const beta = operation({ id: 'operation-beta', status: 'queued' });
    const completed = operation({ id: 'operation-gamma', status: 'succeeded' });

    expect(visibleOperations(null, { alpha, beta, gamma: completed })).toEqual([
      { connection: 'alpha', operation: alpha },
      { connection: 'beta', operation: beta }
    ]);
  });

  it('keeps a global operation visible without a connection prefix', () => {
    const global = operation({ kind: 'apply_routes' });
    expect(visibleOperations(global, {})).toEqual([
      { connection: null, operation: global }
    ]);
  });
});

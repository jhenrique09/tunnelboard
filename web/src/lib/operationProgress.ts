// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { OperationRecord } from './api/types';

export interface VisibleOperation {
  connection: string | null;
  operation: OperationRecord;
}

export function pendingOperation(
  operations: (OperationRecord | null)[]
): OperationRecord | null {
  return operations.find((operation) =>
    operation?.status === 'queued' || operation?.status === 'running'
  ) ?? null;
}

export function newestOperation(
  current: OperationRecord,
  incoming: OperationRecord
): OperationRecord {
  // Status events and the operation poll can complete in a different order.
  // A late response must not revive a finished operation or replace a new one.
  if (incoming.id !== current.id || !pendingOperation([current])) return current;
  if (Date.parse(incoming.updated_at) < Date.parse(current.updated_at)) return current;
  return incoming;
}

export function connectionOperationBusy(
  connection: string,
  activeOperation: OperationRecord | null,
  operations: Record<string, OperationRecord>,
  pendingSubmissions: Record<string, boolean>
): boolean {
  return activeOperation !== null || Boolean(operations[connection]) || Boolean(pendingSubmissions[connection]);
}

export function visibleOperations(
  activeOperation: OperationRecord | null,
  connectionOperations: Record<string, OperationRecord>
): VisibleOperation[] {
  const visible: VisibleOperation[] = [];
  const active = pendingOperation([activeOperation]);
  if (active) visible.push({ connection: null, operation: active });
  for (const [connection, operation] of Object.entries(connectionOperations)) {
    const pending = pendingOperation([operation]);
    if (pending) visible.push({ connection, operation: pending });
  }
  return visible;
}

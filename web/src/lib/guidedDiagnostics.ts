// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type {
  DestinationDiagnosticAction,
  DestinationDiagnosticOutcome,
  DestinationEvidence,
  DestinationDiagnosticStage
} from '#lib/api/types.ts';
import type { MessageId } from '#lib/i18n.ts';

export const outcomeMessages: Record<DestinationDiagnosticOutcome, MessageId> = {
  reachable: 'diagnostics_outcome_reachable',
  degraded: 'diagnostics_outcome_degraded',
  unreachable: 'diagnostics_outcome_unreachable',
  inconclusive: 'diagnostics_outcome_inconclusive'
};

export const actionMessages: Record<DestinationDiagnosticAction['kind'], MessageId> = {
  open_route_editor: 'diagnostics_action_open_route_editor',
  apply_routes: 'diagnostics_action_apply_routes',
  open_connection: 'diagnostics_action_open_connection',
  open_routing_setup: 'diagnostics_action_open_routing_setup',
  retry: 'diagnostics_action_retry',
  open_advanced_diagnostics: 'diagnostics_action_open_advanced_diagnostics'
};

export const evidenceMessages: Record<DestinationEvidence, MessageId> = {
  configured: 'diagnostics_evidence_configured',
  installed: 'diagnostics_evidence_installed',
  observed: 'diagnostics_evidence_observed'
};

export function needsSeparatePort(value: string): boolean {
  return !/^https?:\/\//i.test(value.trim());
}

export function guidedKeyboardAction(
  event: Pick<KeyboardEvent, 'key' | 'shiftKey'>,
  canRun: boolean
): 'run' | 'close' | null {
  if (event.key === 'Escape') return 'close';
  if (event.key === 'Enter' && !event.shiftKey && canRun) return 'run';
  return null;
}

export function showsDiagnosticEvidence(stage: DestinationDiagnosticStage): boolean {
  return stage.id !== 'input';
}

export function diagnosticDuration(elapsedMs: number | null): number | 'under_one' | null {
  if (elapsedMs === null) return null;
  return elapsedMs === 0 ? 'under_one' : elapsedMs;
}

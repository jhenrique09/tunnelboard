// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyLocale, formatMessage, t } from './i18n';
import {
  actionMessages,
  diagnosticDuration,
  evidenceMessages,
  guidedKeyboardAction,
  needsSeparatePort,
  outcomeMessages,
  showsDiagnosticEvidence
} from './guidedDiagnostics';
import type { DestinationDiagnosticStage } from './api/types';

afterEach(() => vi.unstubAllGlobals());

describe('guided destination diagnostics presentation contract', () => {
  it('shows a separate port only for a domain or IP input', () => {
    expect(needsSeparatePort('service.example.com')).toBe(true);
    expect(needsSeparatePort('2001:db8::1')).toBe(true);
    expect(needsSeparatePort('https://service.example.com/path')).toBe(false);
  });

  it('maps every action, evidence kind, and outcome to localized copy', () => {
    expect(Object.keys(actionMessages)).toEqual([
      'open_route_editor', 'apply_routes', 'open_connection',
      'open_routing_setup', 'retry', 'open_advanced_diagnostics'
    ]);
    expect(Object.keys(evidenceMessages)).toEqual(['configured', 'installed', 'observed']);
    expect(Object.keys(outcomeMessages)).toEqual([
      'reachable', 'degraded', 'unreachable', 'inconclusive'
    ]);
  });

  it('renders structured stages and inconclusive path copy in both locales', () => {
    const values = new Map<string, string>();
    vi.stubGlobal('navigator', { languages: ['en-US'] });
    vi.stubGlobal('document', { documentElement: { lang: '', dir: '' } });
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value)
    });
    applyLocale('en');
    expect(formatMessage('diagnostics.stage.ownership.vpn', { client: 'customer-a' }))
      .toBe('The saved route selects connection “customer-a”.');
    expect(t(outcomeMessages.inconclusive)).toBe('The path could not be fully verified');

    applyLocale('pt-BR');
    expect(formatMessage('diagnostics.stage.ownership.vpn', { client: 'customer-a' }))
      .toBe('A rota salva seleciona a conexão “customer-a”.');
    expect(t(outcomeMessages.inconclusive)).toBe('Não foi possível verificar todo o caminho');
    applyLocale('en');
  });

  it('supports Enter to run and Escape to close without trapping modified Enter', () => {
    expect(guidedKeyboardAction({ key: 'Enter', shiftKey: false }, true)).toBe('run');
    expect(guidedKeyboardAction({ key: 'Enter', shiftKey: true }, true)).toBeNull();
    expect(guidedKeyboardAction({ key: 'Escape', shiftKey: false }, false)).toBe('close');
  });

  it('omits invented evidence for input parsing and avoids a misleading zero duration', () => {
    const inputStage: DestinationDiagnosticStage = {
      id: 'input',
      status: 'passed',
      message_code: 'diagnostics.stage.input.valid',
      message_arguments: {},
      evidence: 'configured',
      next_action: null,
      elapsed_ms: 0
    };
    expect(showsDiagnosticEvidence(inputStage)).toBe(false);
    expect(diagnosticDuration(inputStage.elapsed_ms)).toBe('under_one');
    expect(diagnosticDuration(null)).toBeNull();
  });
});

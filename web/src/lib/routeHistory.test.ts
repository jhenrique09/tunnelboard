// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { applyLocale } from './i18n';
import { routeHistoryActionLabel, routeHistoryStateLabel, routeOriginsClearedNotice } from './routeHistory';

const repositoryRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const backendRoot = join(repositoryRoot, 'tunnelboard');

/**
 * Every action the backend records in routing history. The favorite service,
 * guided resource setup and route sync actions are fixed by favorite_services.py,
 * resource_setup.py and route_sync.py; the scan below fails when a new one appears
 * without wording.
 */
const BACKEND_ACTIONS = [
  'baseline_created',
  'external_configuration_detected',
  'configuration_changed',
  'configuration_imported',
  'connection_created',
  'connection_updated',
  'connection_removed',
  'route_added',
  'route_edited',
  'route_removed',
  'route_transferred',
  'revision_restored',
  'first_resource_configured',
  'service_added',
  'service_updated',
  'services_reordered',
  'service_removed',
  'legacy_services_converted',
  'routes_synchronized_from_vpn',
  'routes_synchronized_from_vpn_automatically',
  'route_origins_cleared',
  'route_origin_kept',
  'route_origin_managed'
];

function catalogue(locale: string): Record<string, string> {
  return JSON.parse(readFileSync(join(repositoryRoot, 'web', 'messages', `${locale}.json`), 'utf8'));
}

function scannedBackendActions(): Set<string> {
  const actions = new Set<string>();
  const patterns = [
    /\baction="([a-z_]+)"/g,
    /\.action\("([a-z_]+)"\)/g,
    /baseline_action: str = "([a-z_]+)"/g,
    /CONFIGURATION_CHANGED = "([a-z_]+)"/g,
    /^ACTION_[A-Z_]+ = "([a-z_]+)"/gm
  ];
  for (const name of readdirSync(backendRoot).filter((item) => item.endsWith('.py'))) {
    const source = readFileSync(join(backendRoot, name), 'utf8');
    for (const pattern of patterns) {
      for (const match of source.matchAll(pattern)) {
        // argparse actions share the `action="..."` spelling.
        if (match[1] !== 'store_true' && match[1] !== 'append') actions.add(match[1]);
      }
    }
  }
  return actions;
}

function browserGlobals() {
  const values = new Map<string, string>();
  vi.stubGlobal('navigator', { languages: ['en-US'] });
  vi.stubGlobal('document', { documentElement: { lang: '', dir: '' } });
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value)
  });
}

afterEach(() => vi.unstubAllGlobals());

describe('routing history wording', () => {
  it('pins every backend history action', () => {
    const scanned = scannedBackendActions();
    for (const action of scanned) expect(BACKEND_ACTIONS).toContain(action);
    for (const action of ['first_resource_configured', 'service_added', 'service_updated',
      'services_reordered', 'service_removed', 'legacy_services_converted',
      'routes_synchronized_from_vpn', 'route_origins_cleared', 'route_origin_managed']) {
      expect(scanned).toContain(action);
    }
  });

  it.each(['en', 'pt-BR'])('has %s wording for every backend action', (locale) => {
    const messages = catalogue(locale);
    for (const action of BACKEND_ACTIONS) {
      expect(messages[`route_history_action_${action}`], action).toBeTruthy();
    }
  });

  it('labels every backend action and falls back for an unknown one', () => {
    browserGlobals();
    applyLocale('en');
    for (const action of BACKEND_ACTIONS) {
      expect(() => routeHistoryActionLabel(action)).not.toThrow();
    }
    expect(routeHistoryActionLabel('service_added')).toBe('Favorite service added');
    expect(routeHistoryActionLabel('a_future_action')).toBe('Routing configuration changed');
    expect(routeHistoryStateLabel('activated')).toBe('Activated');
    expect(routeHistoryStateLabel('a_future_state')).toBe('Prior activation unknown');
  });

  it('words the cleared-origins notice for zero apart from one, in both locales', () => {
    browserGlobals();
    applyLocale('pt-BR');
    expect(routeOriginsClearedNotice(0)).toBe('Nenhuma rota precisou ser alterada.');
    expect(routeOriginsClearedNotice(1)).toBe('1 rota agora é adicionada por você.');
    expect(routeOriginsClearedNotice(1200)).toBe('1.200 rotas agora são adicionadas por você.');

    applyLocale('en');
    expect(routeOriginsClearedNotice(0)).toBe('No route needed to change.');
    expect(routeOriginsClearedNotice(2)).toBe('2 routes are now added by you.');
  });
});

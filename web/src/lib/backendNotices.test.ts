// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { HostTunProvider } from './api/types';
import {
  omittedCredentialsNotice,
  restoreClearsNotice,
  routingHistoryAvailable,
  setupCertificateNeedsNotice,
  uninstallLeftCertificateTrusted,
  unsupportedHostRouting
} from './backendNotices';
import { applyLocale, formatMessage, hasStructuredMessage } from './i18n';

const repositoryRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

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

function provider(overrides: Partial<HostTunProvider> = {}): HostTunProvider {
  return {
    kind: 'unsupported',
    label_code: 'host_tun.unsupported.label',
    state: 'unsupported',
    message_code: 'host_tun.state.unsupported',
    message_arguments: {},
    fallback: null,
    remediation_code: 'host_tun.remediation',
    remediation_fallback: null,
    ready: false,
    intercepts_host_applications: false,
    capabilities: {
      manages_system_resolver: false, can_install: false, can_update: false,
      can_uninstall: false, requires_elevation: false, resolver_mode: 'none'
    },
    details: {},
    ...overrides
  };
}

describe('backend result notices', () => {
  it('maps every new backend error and host routing code in both locales', () => {
    browserGlobals();
    const codes = [
      'error.credential_store.dependency_missing',
      'error.credential_store.service_unavailable',
      'error.credential_store.locked_or_denied',
      'error.credential_store.operation_failed',
      'error.credential_store.not_found',
      'error.credential_store.corrupt',
      'error.internal',
      'operation.interrupted',
      'host_tun.unsupported.label',
      'host_tun.state.unsupported',
      'host_tun.remediation'
    ];
    const backend = {
      en: JSON.parse(readFileSync(join(repositoryRoot, 'tunnelboard/localization/catalogues/en.json'), 'utf8')),
      'pt-BR': JSON.parse(readFileSync(join(repositoryRoot, 'tunnelboard/localization/catalogues/pt-BR.json'), 'utf8'))
    } as const;
    for (const locale of ['en', 'pt-BR'] as const) {
      applyLocale(locale);
      for (const code of codes) {
        expect(hasStructuredMessage(code), code).toBe(true);
        // The SPA says the same thing the backend catalogue says.
        expect(formatMessage(code), `${locale} ${code}`).toBe(backend[locale][code]);
      }
    }
  });

  it('treats a missing routing history flag as available', () => {
    expect(routingHistoryAvailable({})).toBe(true);
    expect(routingHistoryAvailable({ routing_history_available: true })).toBe(true);
    expect(routingHistoryAvailable({ routing_history_available: false })).toBe(false);
  });

  it('names the connections whose credentials an export left out', () => {
    browserGlobals();
    applyLocale('en');
    expect(omittedCredentialsNotice([])).toBeNull();
    expect(omittedCredentialsNotice(undefined)).toBeNull();
    expect(omittedCredentialsNotice(['customer-a', 'customer-b'])).toContain('“customer-a” and “customer-b”');
    applyLocale('pt-BR');
    expect(omittedCredentialsNotice(['customer-a'])).toContain('não foram encontradas');
  });

  it('states what a restore clears on connections created after the revision', () => {
    browserGlobals();
    applyLocale('en');
    expect(restoreClearsNotice(undefined)).toBeNull();
    const notice = restoreClearsNotice(['customer-a']);
    expect(notice).toContain('“customer-a”');
    expect(notice).toContain('internal DNS');
    expect(notice).toContain('favorite services');
  });

  it('gives a declined, unavailable or failed certificate trust the same notice', () => {
    for (const outcome of ['declined', 'unavailable', 'failed']) {
      expect(setupCertificateNeedsNotice(outcome)).toBe(true);
    }
    for (const outcome of ['trusted', 'installed', 'disabled', 'unsupported', 'unchanged', undefined]) {
      expect(setupCertificateNeedsNotice(outcome)).toBe(false);
    }
    expect(uninstallLeftCertificateTrusted('left_trusted')).toBe(true);
    expect(uninstallLeftCertificateTrusted('removed')).toBe(false);
    expect(uninstallLeftCertificateTrusted('unsupported')).toBe(false);
  });

  it('shows the backend wording for an unsupported host routing platform', () => {
    browserGlobals();
    applyLocale('en');
    expect(unsupportedHostRouting(null)).toBeNull();
    expect(unsupportedHostRouting(provider({ state: 'ready', kind: 'macos-launchd' }))).toBeNull();
    expect(unsupportedHostRouting(provider())).toEqual({
      message: 'Host routing is not supported on this platform.',
      remediation: 'Complete the host routing setup for this platform.'
    });
    expect(unsupportedHostRouting(provider({ remediation_code: null }))?.remediation).toBeNull();
  });
});

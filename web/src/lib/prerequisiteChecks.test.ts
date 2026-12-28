// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { CheckResult } from './api/types';
import { applyLocale, t } from './i18n';
import {
  runtimeRemediation,
  prerequisiteCheckMessage,
  prerequisiteCheckRemediation,
  prerequisiteCheckTitle
} from './prerequisiteChecks';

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

function check(id: string, status: CheckResult['status'], details: Record<string, unknown> = {}): CheckResult {
  return {
    id, status, required: false, message_code: '', message_arguments: {}, fallback: null,
    remediation_code: null, remediation_fallback: null, detected_version: null,
    expected_version: null, details
  };
}

describe('prerequisite check wording', () => {
  it('never reports an uninspected network as a conflict or as clear', () => {
    browserGlobals();
    applyLocale('en');
    const tun = check('tun_network', 'not_checked');
    const routes = check('vpn_route_networks', 'not_checked');
    expect(prerequisiteCheckMessage(tun, 0)).toBe(t('prerequisite_tun_not_checked'));
    expect(prerequisiteCheckMessage(routes, 0)).toBe(t('prerequisite_routes_not_checked'));
    expect(prerequisiteCheckRemediation(tun)).toBe(t('prerequisite_networks_not_checked_remediation'));
    expect(prerequisiteCheckRemediation(routes)).toBe(t('prerequisite_networks_not_checked_remediation'));
    expect(prerequisiteCheckMessage(check('tun_network', 'incompatible'), 0)).toBe(t('prerequisite_tun_conflict'));
    expect(prerequisiteCheckMessage(check('vpn_route_networks', 'warning'), 2)).toContain('2');
  });

  it('tells the operator how to start the Podman socket', () => {
    browserGlobals();
    applyLocale('en');
    const code = 'prerequisite.runtime.podman_socket';
    expect(runtimeRemediation(code)).toContain('systemctl --user enable --now podman.socket');
    expect(prerequisiteCheckRemediation(check('container_runtime', 'stopped', { remediation_code: code })))
      .toBe(runtimeRemediation(code));
    expect(runtimeRemediation('prerequisite.runtime.remediation')).toBe(t('prerequisite_runtime_remediation'));
  });

  it('says that Docker Compose is what the container engine is missing', () => {
    browserGlobals();
    const generic = 'prerequisite.runtime.compose_missing';
    const windows = 'prerequisite.runtime.compose_missing_windows';
    for (const locale of ['en', 'pt-BR'] as const) {
      applyLocale(locale);
      expect(runtimeRemediation(generic)).toContain('Docker Compose');
      expect(runtimeRemediation(generic)).not.toContain('winget');
      expect(runtimeRemediation(windows)).toContain('winget install -e --id Docker.DockerCompose');
      expect(prerequisiteCheckRemediation(check('container_runtime', 'incompatible', { remediation_code: windows })))
        .toBe(runtimeRemediation(windows));
    }
  });

  it('names the help page port check and its binding', () => {
    browserGlobals();
    applyLocale('en');
    const ready = check('unavailable_page_port', 'ready', { binding: '127.0.0.1:9091' });
    const busy = check('unavailable_page_port', 'warning', { binding: '127.0.0.1:9091' });
    expect(prerequisiteCheckTitle(busy)).toBe(t('prerequisite_unavailable_page_port'));
    expect(prerequisiteCheckMessage(ready, 0)).toContain('127.0.0.1:9091');
    expect(prerequisiteCheckMessage(busy, 0)).toContain('already in use');
    expect(prerequisiteCheckRemediation(busy)).toContain('sing_box.unavailable_page');
  });

  it('keeps neutral wording for a check this build does not know', () => {
    browserGlobals();
    applyLocale('en');
    expect(prerequisiteCheckTitle(check('future_check', 'warning'))).toBe(t('prerequisite_other_check'));
    expect(prerequisiteCheckRemediation(check('future_check', 'warning'))).toBe(t('prerequisite_generic_remediation'));
  });
});

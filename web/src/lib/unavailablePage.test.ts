// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { UnavailablePageInfo } from './api/types';
import { unavailablePageCertificateView } from './unavailablePage';

function info(https: UnavailablePageInfo['https']): UnavailablePageInfo {
  return { enabled: true, address: '127.0.0.1:9091', service_state: 'listening', https };
}

function outdatedServiceInfo(): UnavailablePageInfo {
  return {
    ...info({ supported: true, available: false, installed: false, trusted: false }),
    service_state: 'outdated'
  };
}

describe('unavailable page certificate settings', () => {
  it('reports a failed read instead of checking forever, with a retry', () => {
    expect(unavailablePageCertificateView(null, 'failed', false)).toEqual({
      message: 'settings_unavailable_page_https_unknown', actions: ['retry']
    });
    expect(unavailablePageCertificateView(null, 'loading', false)).toEqual({
      message: 'settings_unavailable_page_checking', actions: []
    });
  });

  it('tells an outdated routing service apart from one that is not set up', () => {
    const unavailable = info({ supported: true, available: false, installed: false, trusted: false });

    expect(unavailablePageCertificateView(unavailable, 'ready', false).message)
      .toBe('settings_unavailable_page_https_service');
    expect(unavailablePageCertificateView(unavailable, 'ready', true).message)
      .toBe('settings_unavailable_page_https_service_outdated');
    expect(unavailablePageCertificateView(
      info({ supported: true, available: false, reason: 'service_outdated', installed: false, trusted: false }),
      'ready',
      false
    ).message).toBe('settings_unavailable_page_https_service_outdated');
    expect(unavailablePageCertificateView(
      info({ supported: true, available: false, reason: 'service_unavailable', installed: false, trusted: false }),
      'ready',
      false
    ).message).toBe('settings_unavailable_page_https_service');
    expect(unavailablePageCertificateView(
      info({ supported: true, available: false, service_outdated: true, installed: false, trusted: false }),
      'ready',
      false
    ).message).toBe('settings_unavailable_page_https_service_outdated');
    expect(unavailablePageCertificateView(
      outdatedServiceInfo(),
      'ready',
      false
    ).message).toBe('settings_unavailable_page_https_service_outdated');
  });

  it('names the browsers where only they trust the certificate', () => {
    expect(unavailablePageCertificateView(
      info({ supported: true, available: true, store: 'browsers', installed: false, trusted: false }), 'ready', false
    )).toEqual({ message: 'settings_unavailable_page_https_missing_browsers', actions: ['install'] });
    expect(unavailablePageCertificateView(
      info({ supported: true, available: true, store: 'browsers', installed: true, trusted: true }), 'ready', false
    )).toEqual({ message: 'settings_unavailable_page_https_trusted_browsers', actions: ['remove'] });
  });

  it('offers removal of an installed certificate that is not trusted', () => {
    expect(unavailablePageCertificateView(
      info({ supported: true, available: true, installed: true, trusted: false }), 'ready', false
    )).toEqual({ message: 'settings_unavailable_page_https_untrusted', actions: ['install', 'remove'] });
    expect(unavailablePageCertificateView(
      info({ supported: true, available: true, installed: true, trusted: true }), 'ready', false
    )).toEqual({ message: 'settings_unavailable_page_https_trusted', actions: ['remove'] });
    expect(unavailablePageCertificateView(
      info({ supported: true, available: true, installed: false, trusted: false }), 'ready', false
    )).toEqual({ message: 'settings_unavailable_page_https_missing', actions: ['install'] });
    expect(unavailablePageCertificateView(
      info({ supported: false, installed: false, trusted: false }), 'ready', false
    )).toEqual({ message: 'settings_unavailable_page_https_unsupported', actions: [] });
  });
});

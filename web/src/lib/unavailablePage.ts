// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { UnavailablePageInfo } from '#lib/api/types.ts';
import type { MessageId } from '#lib/i18n.ts';

export type UnavailablePageLoad = 'loading' | 'ready' | 'failed';
export type CertificateAction = 'install' | 'remove' | 'retry';

export interface CertificateView {
  message: MessageId;
  actions: CertificateAction[];
}

/**
 * What the settings dialog says about HTTPS for the unavailable page, and which
 * certificate actions it offers. `routingServiceOutdated` comes from the routing
 * prerequisites, so an outdated service is recognised even from a backend that
 * does not report `https.reason`.
 */
export function unavailablePageCertificateView(
  info: UnavailablePageInfo | null,
  load: UnavailablePageLoad,
  routingServiceOutdated: boolean
): CertificateView {
  if (!info) {
    return load === 'failed'
      ? { message: 'settings_unavailable_page_https_unknown', actions: ['retry'] }
      : { message: 'settings_unavailable_page_checking', actions: [] };
  }
  const https = info.https;
  if (!https.supported) return { message: 'settings_unavailable_page_https_unsupported', actions: [] };
  if (https.available === false) {
    const outdated =
      https.reason === 'service_outdated' ||
      https.service_outdated === true ||
      info.service_state === 'outdated' ||
      routingServiceOutdated;
    return outdated
      ? { message: 'settings_unavailable_page_https_service_outdated', actions: [] }
      : { message: 'settings_unavailable_page_https_service', actions: [] };
  }
  const browsers = https.store === 'browsers';
  if (https.installed && https.trusted) {
    return {
      message: browsers ? 'settings_unavailable_page_https_trusted_browsers' : 'settings_unavailable_page_https_trusted',
      actions: ['remove']
    };
  }
  if (https.installed) {
    // Installed but not trusted (trust declined or revoked): it can be trusted
    // again, and it must also be removable.
    return { message: 'settings_unavailable_page_https_untrusted', actions: ['install', 'remove'] };
  }
  return {
    message: browsers ? 'settings_unavailable_page_https_missing_browsers' : 'settings_unavailable_page_https_missing',
    actions: ['install']
  };
}

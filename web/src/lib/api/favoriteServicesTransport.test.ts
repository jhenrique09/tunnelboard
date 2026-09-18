// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { httpRequest } from './httpTransport';

describe('favorite service HTTP transport', () => {
  it('maps typed CRUD, probe, action, and conversion operations', () => {
    expect(httpRequest('add_favorite_service', { client: 'customer-a' }).path).toBe('/api/v1/vpns/customer-a/services');
    expect(httpRequest('edit_favorite_service', { client: 'customer-a', service_id: 'svc_one' }).path).toBe('/api/v1/vpns/customer-a/services/svc_one');
    expect(httpRequest('test_favorite_service', { client: 'customer-a', service_id: 'svc_one' }).path).toBe('/api/v1/vpns/customer-a/services/svc_one/test');
    expect(httpRequest('favorite_service_action', { client: 'customer-a', service_id: 'svc_one', action: 'copy' }).path).toBe('/api/v1/vpns/customer-a/services/svc_one/action?action=copy');
    expect(httpRequest('convert_legacy_services', { client: 'customer-a' }).path).toBe('/api/v1/vpns/customer-a/services/legacy-conversion');
  });
});

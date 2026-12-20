// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import {
  editedDriverConfig,
  gatewayOptionConfig,
  invalidNumberOptions,
  missingRequiredOptions,
  optionText
} from './gatewayOptions';
import type { GatewayField } from './vpnTypes';

const fields: GatewayField[] = [
  { name: 'gateway', label: 'Gateway', hint: '', required: true, kind: 'text' },
  { name: 'port', label: 'Port', hint: '', required: false, kind: 'number', minimum: 1, maximum: 65535 }
];

describe('gateway options bound to number inputs', () => {
  it('accepts numbers where a number input binds one', () => {
    const options = { gateway: ' vpn.example.com ', port: 8443 };

    expect(optionText(options.port)).toBe('8443');
    expect(missingRequiredOptions(['gateway', 'port'], options)).toEqual([]);
    expect(invalidNumberOptions(fields, options)).toEqual([]);
    expect(gatewayOptionConfig(fields, options)).toEqual({ gateway: 'vpn.example.com', port: 8443 });
  });

  it('treats an empty number input as missing', () => {
    const options = { gateway: '', port: null };

    expect(missingRequiredOptions(['gateway', 'port'], options)).toEqual(['gateway', 'port']);
    expect(gatewayOptionConfig(fields, options)).toEqual({});
  });

  it('rejects out-of-range and fractional numbers', () => {
    expect(invalidNumberOptions(fields, { port: 70000 })).toEqual(['port']);
    expect(invalidNumberOptions(fields, { port: 1.5 })).toEqual(['port']);
    expect(invalidNumberOptions(fields, { port: '443' })).toEqual([]);
  });
});

describe('editing gateway options', () => {
  it('keeps saved options the form does not edit', () => {
    const saved = { gateway: 'vpn.example.com', port: 443, trusted_cert: 'pin', custom_flag: true, sso_port: 8020 };

    expect(editedDriverConfig(saved, ['gateway', 'port', 'sso_port'], fields, { gateway: 'vpn.example.net', port: '' }))
      .toEqual({ gateway: 'vpn.example.net', trusted_cert: 'pin', custom_flag: true });
  });
});

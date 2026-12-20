// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { GatewayField } from '#lib/vpnTypes.ts';

/**
 * Values bound to gateway option inputs. Svelte binds a `type="number"` input to a
 * number (or `null` while it is empty), so option values are not always strings.
 */
export type GatewayOptionValue = string | number | null | undefined;
export type GatewayOptions = Record<string, GatewayOptionValue>;

export function optionText(value: GatewayOptionValue): string {
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '';
  return (value ?? '').trim();
}

export function missingRequiredOptions(required: readonly string[], options: GatewayOptions): string[] {
  return required.filter((name) => !optionText(options[name]));
}

export function invalidNumberOptions(fields: readonly GatewayField[], options: GatewayOptions): string[] {
  return fields
    .filter((field) => field.kind === 'number' && optionText(options[field.name]))
    .filter((field) => {
      const value = Number(optionText(options[field.name]));
      return (
        !Number.isInteger(value) ||
        value < (field.minimum ?? 1) ||
        value > (field.maximum ?? 65535)
      );
    })
    .map((field) => field.name);
}

export function gatewayOptionConfig(
  fields: readonly GatewayField[],
  options: GatewayOptions
): Record<string, string | number> {
  const config: Record<string, string | number> = {};
  for (const field of fields) {
    const value = optionText(options[field.name]);
    if (!value) continue;
    config[field.name] = field.kind === 'number' ? Number(value) : value;
  }
  return config;
}

/**
 * The driver configuration saved after editing: every option the driver's form
 * defines comes from the form, and any other saved option, such as a certificate
 * pin learned through the trust flow or a key written by an import, is kept. The
 * backend replaces the whole configuration, so dropping those would erase them.
 * A field the form defines but hides for the chosen sign-in method is removed.
 */
export function editedDriverConfig(
  saved: Readonly<Record<string, string | number | boolean | null>>,
  formFieldNames: readonly string[],
  fields: readonly GatewayField[],
  options: GatewayOptions
): Record<string, string | number | boolean | null> {
  const kept = Object.fromEntries(
    Object.entries(saved).filter(([name]) => !formFieldNames.includes(name))
  );
  return { ...kept, ...gatewayOptionConfig(fields, options) };
}

// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { VpnSummary } from '#lib/api/types.ts';
import { DialogState } from './dialogState.svelte.ts';

describe('dialog state', () => {
  it('unmounts the diagnostics dialog when it closes', () => {
    const dialogs = new DialogState();
    const vpn = { id: 'customer-a', name: 'customer-a' } as VpnSummary;

    dialogs.openDiagnostics(vpn, { destination: 'service.example.com', port: 443 });
    expect(dialogs.debugSessionVpn).toBe(vpn);

    dialogs.closeDiagnostics();
    expect(dialogs.diagnosticsOpen).toBe(false);
    expect(dialogs.debugSessionVpn).toBeNull();
    expect(dialogs.diagnosticPrefill).toBeNull();
  });
});

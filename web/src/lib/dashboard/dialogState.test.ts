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

  it('defers a requested review while another dialog is open, then opens the latest one', () => {
    const dialogs = new DialogState();
    dialogs.selectedVpn = { id: 'customer-a', name: 'customer-a' } as VpnSummary;

    expect(dialogs.requestRouteSyncReview('customer-a')).toBe(false);
    expect(dialogs.requestRouteSyncReview('customer-b')).toBe(false);
    expect(dialogs.routeSyncConnection).toBeNull();
    expect(dialogs.openPendingRouteSyncReview()).toBe(false);

    dialogs.selectedVpn = null;
    expect(dialogs.openPendingRouteSyncReview()).toBe(true);
    expect(dialogs.routeSyncConnection).toBe('customer-b');
    expect(dialogs.pendingRouteSyncConnection).toBeNull();
  });

  it('keeps a requested review waiting behind the update check', () => {
    const dialogs = new DialogState();
    dialogs.updatesOpen = true;
    expect(dialogs.requestRouteSyncReview('customer-a')).toBe(false);

    dialogs.updatesOpen = false;
    expect(dialogs.openPendingRouteSyncReview()).toBe(true);
  });

  it('never replaces a busy review, and opens the request once it is closed', () => {
    const dialogs = new DialogState();
    expect(dialogs.requestRouteSyncReview('customer-a')).toBe(true);
    dialogs.routeSyncBusy = true;

    expect(dialogs.requestRouteSyncReview('customer-b')).toBe(false);
    expect(dialogs.routeSyncConnection).toBe('customer-a');

    dialogs.closeRouteSyncReview();
    expect(dialogs.routeSyncBusy).toBe(false);
    expect(dialogs.openPendingRouteSyncReview()).toBe(true);
    expect(dialogs.routeSyncConnection).toBe('customer-b');
  });

  it('replaces an idle review directly', () => {
    const dialogs = new DialogState();
    dialogs.requestRouteSyncReview('customer-a');

    expect(dialogs.requestRouteSyncReview('customer-b')).toBe(true);
    expect(dialogs.routeSyncConnection).toBe('customer-b');
  });
});

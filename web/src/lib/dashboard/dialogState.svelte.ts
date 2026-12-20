// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type {
  ApplicationPreferences,
  DestinationDiagnosis,
  DestinationDiagnosticAction,
  OperationRecord,
  RouteChangeReview,
  VpnSummary
} from '#lib/api/types.ts';
import type { ThemePreference } from '#lib/theme.ts';

export type RouteCandidate = { kind: 'domain' | 'ip' | 'network'; value: string };
export type DiagnosticPrefill = { destination: string; port: number };
export type TransferMode = 'export' | 'import';

export interface ConfirmationRequest {
  eyebrow?: string;
  title: string;
  message: string;
  confirmLabel: string;
  danger?: boolean;
  action: () => void;
}

/** What the dialogs hand back to the dashboard when the operator confirms them. */
export interface DialogHandlers {
  applyReviewedRoutes: (force: boolean, review: RouteChangeReview) => void;
  routingRevisionRestored: () => void;
  routeSaved: () => void | Promise<void>;
  applyRoutesFromOverlaps: () => void;
  diagnosticAction: (action: DestinationDiagnosticAction, result: DestinationDiagnosis) => void;
  removeVpn: (vpn: VpnSummary, confirmation: string) => void;
  saveOrganization: (vpn: VpnSummary, favorite: boolean, group: string | null) => void;
  renameGroup: (group: string, replacement: string) => void;
  clearGroup: (group: string) => void;
  updateGroupMembership: (connection: string, group: string | null) => void;
  configurationSaved: () => void | Promise<void>;
  vpnCreated: (name: string) => void | Promise<void>;
  connectionsImported: (operation: OperationRecord) => void;
  saveApplicationPreferences: (preferences: ApplicationPreferences, theme: ThemePreference) => void;
  prepareApplicationUninstall: () => void;
  installUnavailablePageCertificate: () => void;
  removeUnavailablePageCertificate: () => void;
  refreshUnavailablePage: () => void;
  closeApplicationSettings: () => void;
}

/**
 * Which dialog the dashboard shows and what it was opened for.
 *
 * The sign-in and gateway certificate dialogs are not here: the challenge they show
 * comes from the host and lives in the dashboard state.
 */
export class DialogState {
  selectedVpn = $state<VpnSummary | null>(null);
  routeCandidate = $state<RouteCandidate | null>(null);
  routeOverlapDialogOpen = $state(false);
  returnToRouteOverlaps = $state(false);
  routeReview = $state<RouteChangeReview | null>(null);
  routeReviewForce = $state(false);
  routingHistoryOpen = $state(false);
  vpnToRemove = $state<VpnSummary | null>(null);
  vpnToConfigure = $state<VpnSummary | null>(null);
  vpnToOrganize = $state<VpnSummary | null>(null);
  groupManagerOpen = $state(false);
  debugSessionVpn = $state<VpnSummary | null>(null);
  diagnosticsOpen = $state(false);
  diagnosticPrefill = $state<DiagnosticPrefill | null>(null);
  logVpnName = $state('');
  logReason = $state('');
  showServiceLogs = $state(false);
  showWizard = $state(false);
  resourceSetupVpn = $state<VpnSummary | null>(null);
  transferMode = $state<TransferMode | null>(null);
  confirmation = $state<ConfirmationRequest | null>(null);
  applicationMenuOpen = $state(false);
  aboutOpen = $state(false);
  settingsOpen = $state(false);
  /** The connection whose "Update networks from VPN" review is open. */
  routeSyncConnection = $state<string | null>(null);

  openRoutes(vpn: VpnSummary, candidate: RouteCandidate | null = null) {
    this.returnToRouteOverlaps = false;
    this.routeCandidate = candidate;
    this.selectedVpn = vpn;
  }

  openRouteSyncReview(connection: string) {
    this.routeSyncConnection = connection;
  }

  editOverlappingRoutes(vpn: VpnSummary) {
    this.returnToRouteOverlaps = true;
    this.routeOverlapDialogOpen = false;
    this.selectedVpn = vpn;
  }

  closeRouteDialog() {
    this.selectedVpn = null;
    this.routeCandidate = null;
    if (this.returnToRouteOverlaps) {
      this.returnToRouteOverlaps = false;
      this.routeOverlapDialogOpen = true;
    }
  }

  openDiagnostics(vpn: VpnSummary, prefill: DiagnosticPrefill | null = null) {
    this.debugSessionVpn = vpn;
    this.diagnosticPrefill = prefill;
    this.diagnosticsOpen = true;
  }

  /**
   * Unmounts the diagnostics dialog. A closed dialog that stayed mounted kept its
   * `aria-modal` element in the page, which disabled the global shortcuts, and kept
   * its shell session open.
   */
  closeDiagnostics() {
    this.diagnosticsOpen = false;
    this.debugSessionVpn = null;
    this.diagnosticPrefill = null;
  }

  openLogs(vpn: VpnSummary) {
    this.logVpnName = vpn.id;
    this.logReason = '';
  }

  closeLogs() {
    this.logVpnName = '';
    this.logReason = '';
  }

  closeWizard() {
    this.showWizard = false;
    this.resourceSetupVpn = null;
  }

  confirm(next: ConfirmationRequest) {
    this.confirmation = next;
  }

  acceptConfirmation() {
    const action = this.confirmation?.action;
    this.confirmation = null;
    action?.();
  }
}

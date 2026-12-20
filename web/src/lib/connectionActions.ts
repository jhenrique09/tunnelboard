// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { FavoriteService, FavoriteServiceInput, RouteSyncMode, VpnSummary } from '#lib/api/types.ts';

export type LifecycleAction = 'start' | 'stop' | 'restart' | 'remove-container';
export type FavoriteServiceCommand = 'open' | 'copy';

/**
 * Everything a connection row and the connection details panel can ask for.
 *
 * The components decide which of these a connection allows; the implementation
 * decides how each is carried out.
 */
export interface ConnectionActions {
  select(vpn: VpnSummary): void;
  closeDetails(): void;
  lifecycle(vpn: VpnSummary, action: LifecycleAction): void;
  signIn(vpn: VpnSummary): void;
  cancel(vpn: VpnSummary): void;
  routes(vpn: VpnSummary): void;
  /** Open "Update networks from VPN" for this connection. */
  reviewRouteUpdates(vpn: VpnSummary): void;
  /** The explicit "Check now" of the networks a running VPN offers. */
  checkRouteUpdates(vpn: VpnSummary): void;
  /** Resolves to false when the mode was not saved, so the selector shows the stored one. */
  setRouteUpdateMode(vpn: VpnSummary, mode: RouteSyncMode): Promise<boolean>;
  logs(vpn: VpnSummary): void;
  debug(vpn: VpnSummary): void;
  configure(vpn: VpnSummary): void;
  organize(vpn: VpnSummary): void;
  finishSetup(vpn: VpnSummary): void;
  toggleFavorite(vpn: VpnSummary): void;
  remove(vpn: VpnSummary): void;
  /** Saves a favorite service; resolves to the failure message, or null once saved. */
  saveService(vpn: VpnSummary, service: FavoriteService | null, value: FavoriteServiceInput): Promise<string | null>;
  removeService(vpn: VpnSummary, service: FavoriteService): void;
  testService(vpn: VpnSummary, service: FavoriteService): void;
  runServiceAction(vpn: VpnSummary, service: FavoriteService, action: FavoriteServiceCommand): void;
  diagnoseService(vpn: VpnSummary, service: FavoriteService): void;
  convertLegacyServices(vpn: VpnSummary): void;
}

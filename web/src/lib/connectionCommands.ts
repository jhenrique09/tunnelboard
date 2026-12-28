// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { VpnSummary } from '#lib/api/types.ts';
import type { ConnectionActions } from '#lib/connectionActions.ts';
import { t } from '#lib/i18n.ts';
import { currentLifecycleAction, lifecycleActionEnabled, type LifecycleAvailability } from '#lib/lifecycleAction.ts';
import { needsResourceSetup } from '#lib/resourceSetup.ts';
import { canRemoveContainer, canRestart, isContainerRunning } from '#lib/vpnTypes.ts';

export type ConnectionCommandId =
  | 'sign-in'
  | 'cancel-sign-in'
  | 'recreate'
  | 'cancel'
  | 'stop'
  | 'start'
  | 'restart'
  | 'finish-setup'
  | 'edit'
  | 'favorite'
  | 'group'
  | 'logs'
  | 'debug'
  | 'remove-container'
  | 'remove-connection';

/**
 * The design system's context menu order: lifecycle; configuration and routes
 * (organization comes after configuration); logs, diagnostics, and debug;
 * runtime-only removal; connection removal.
 */
export type ConnectionCommandSection = 'lifecycle' | 'configuration' | 'inspection' | 'container-removal' | 'connection-removal';

export interface ConnectionCommand {
  id: ConnectionCommandId;
  section: ConnectionCommandSection;
  label: string;
  /** A second line that says what the command keeps or deletes. */
  hint?: string;
  enabled: boolean;
  /** Why the command is disabled, when that helps; shown as its tooltip. */
  disabledReason?: string;
  danger: boolean;
  run(actions: ConnectionActions, vpn: VpnSummary): void;
}

/**
 * Every command a connection offers, in menu order, with the same availability
 * rules as its row and details panel. Unavailable commands stay listed but
 * disabled when their presence explains something (edit, debug, restart).
 */
export function connectionCommands(vpn: VpnSummary, availability: LifecycleAvailability): ConnectionCommand[] {
  const { runtimeAvailable, routingAvailable, busy } = availability;
  const routingReason = routingAvailable ? undefined : t('error_host_routing_inactive');
  const commands: ConnectionCommand[] = [];
  const add = (command: Omit<ConnectionCommand, 'danger'> & { danger?: boolean }) =>
    commands.push({ danger: false, ...command });

  const lifecycle = currentLifecycleAction(vpn);
  const lifecycleEnabled = lifecycleActionEnabled(lifecycle, availability);
  switch (lifecycle.kind) {
    case 'sign-in':
      add({
        id: 'sign-in',
        section: 'lifecycle',
        label: lifecycle.challenge.gateway_certificate_sha256 ? t('card_review_certificate') : t('sign_in_action'),
        enabled: lifecycleEnabled,
        run: (actions, target) => actions.signIn(target)
      });
      add({ id: 'cancel-sign-in', section: 'lifecycle', label: t('sign_in_cancel'), enabled: lifecycleEnabled, run: (actions, target) => actions.cancel(target) });
      break;
    case 'recreate':
      add({ id: 'recreate', section: 'lifecycle', label: t('card_recreate'), enabled: lifecycleEnabled, disabledReason: routingReason, run: (actions, target) => actions.lifecycle(target, 'restart') });
      break;
    case 'cancel':
      add({ id: 'cancel', section: 'lifecycle', label: t('common_cancel'), enabled: lifecycleEnabled, run: (actions, target) => actions.cancel(target) });
      break;
    case 'stop':
      add({ id: 'stop', section: 'lifecycle', label: t('card_stop'), enabled: lifecycleEnabled, run: (actions, target) => actions.lifecycle(target, 'stop') });
      break;
    case 'start':
      add({ id: 'start', section: 'lifecycle', label: t('card_start'), enabled: lifecycleEnabled, disabledReason: routingReason, run: (actions, target) => actions.lifecycle(target, 'start') });
      break;
  }
  // Recreating is a restart already; offering both would list one action twice.
  if (lifecycle.kind !== 'recreate') {
    add({
      id: 'restart',
      section: 'lifecycle',
      label: t('card_restart'),
      enabled: runtimeAvailable && routingAvailable && !busy && canRestart(vpn),
      disabledReason: canRestart(vpn) ? routingReason : t('card_restart_running_only'),
      run: (actions, target) => actions.lifecycle(target, 'restart')
    });
  }

  if (needsResourceSetup(vpn.resource_setup.state)) {
    add({ id: 'finish-setup', section: 'configuration', label: t('resource_setup_finish'), enabled: !busy, run: (actions, target) => actions.finishSetup(target) });
  }
  add({
    id: 'edit',
    section: 'configuration',
    label: t('card_edit'),
    enabled: runtimeAvailable && !busy && vpn.status === 'stopped',
    disabledReason: vpn.status === 'stopped' ? undefined : t('card_stop_before_edit'),
    run: (actions, target) => actions.configure(target)
  });
  add({
    id: 'favorite',
    section: 'configuration',
    label: vpn.favorite ? t('organization_unfavorite') : t('organization_add_favorite'),
    enabled: !busy,
    run: (actions, target) => actions.toggleFavorite(target)
  });
  add({ id: 'group', section: 'configuration', label: t('organization_group_action'), enabled: !busy, run: (actions, target) => actions.organize(target) });

  add({ id: 'logs', section: 'inspection', label: t('card_view_logs'), enabled: runtimeAvailable && !busy, run: (actions, target) => actions.logs(target) });
  add({
    id: 'debug',
    section: 'inspection',
    label: t('card_debug'),
    enabled: runtimeAvailable && !busy && isContainerRunning(vpn),
    disabledReason: isContainerRunning(vpn) ? undefined : t('card_debug_running_only'),
    run: (actions, target) => actions.debug(target)
  });

  add({
    id: 'remove-container',
    section: 'container-removal',
    label: t('card_delete_container'),
    hint: t('card_delete_container_keeps'),
    enabled: runtimeAvailable && !busy && canRemoveContainer(vpn),
    danger: true,
    run: (actions, target) => actions.lifecycle(target, 'remove-container')
  });
  add({
    id: 'remove-connection',
    section: 'connection-removal',
    label: t('card_remove_connection'),
    hint: t('card_remove_connection_deletes'),
    enabled: runtimeAvailable && !busy,
    danger: true,
    run: (actions, target) => actions.remove(target)
  });
  return commands;
}

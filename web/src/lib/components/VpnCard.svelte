<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { FileText, FolderPlus, EllipsisVertical, KeyRound, PackageX, Pencil, Play, RotateCw, Route as RouteIcon, Square, Star, Stethoscope, Trash, Wrench, X } from '@lucide/svelte';
  import type { VpnSummary } from '#lib/api/types.ts';
  import type { ConnectionActions } from '#lib/connectionActions.ts';
  import {
    authPrompt,
    credentialLookupWarning,
    identityLabel,
    identityWarning,
    isReconnecting,
    pendingOperatorSignIn
  } from '#lib/vpnTypes.ts';
  import { formatMessage, formatRelativeDuration, t, type MessageId } from '#lib/i18n.ts';
  import { statusPresentation } from '#lib/statusPresentation.ts';
  import { currentLifecycleAction, lifecycleActionEnabled, needsHostRouting } from '#lib/lifecycleAction.ts';
  import { connectionCommands, type ConnectionCommandId } from '#lib/connectionCommands.ts';
  import { routeUpdateMark } from '#lib/routeSyncStatus.ts';
  import StatusIndicator from './StatusIndicator.svelte';
  import Menu from './Menu.svelte';
  import { isContextMenuKey } from '#lib/listNavigation.ts';

  let {
    vpn,
    now,
    selected = false,
    runtimeAvailable = true,
    routingAvailable = true,
    busy = false,
    cancelling = false,
    actions
  }: {
    vpn: VpnSummary;
    now: number;
    selected?: boolean;
    runtimeAvailable?: boolean;
    routingAvailable?: boolean;
    busy?: boolean;
    cancelling?: boolean;
    actions: ConnectionActions;
  } = $props();

  let menu = $state<ReturnType<typeof Menu>>();
  const markId = $props.id();
  const updateMark = $derived(routeUpdateMark(vpn));

  const statusMessages: Record<string, MessageId> = {
    connected: 'status_connected', connecting: 'status_connecting', auth_required: 'status_auth_required',
    untrusted: 'status_untrusted', degraded: 'status_degraded', failed: 'status_failed',
    stopped: 'status_stopped', unknown: 'status_unknown'
  };
  const operatorChallenge = $derived(pendingOperatorSignIn(vpn));
  const indicator = $derived(statusPresentation(vpn, runtimeAvailable));
  const lifecycle = $derived(currentLifecycleAction(vpn));
  const lifecycleEnabled = $derived(lifecycleActionEnabled(lifecycle, { runtimeAvailable, routingAvailable, busy, cancelling }));
  const routingBlock = $derived(
    !routingAvailable && needsHostRouting(lifecycle) ? t('error_host_routing_inactive') : undefined
  );
  const commandIcons: Record<ConnectionCommandId, typeof Play> = {
    'sign-in': KeyRound, 'cancel-sign-in': X, recreate: RotateCw, cancel: Square, stop: Square, start: Play,
    restart: RotateCw, 'finish-setup': Wrench, edit: Pencil, favorite: Star, group: FolderPlus,
    logs: FileText, debug: Stethoscope, 'remove-container': PackageX, 'remove-connection': Trash
  };
  const menuCommands = $derived(
    connectionCommands(vpn, { runtimeAvailable, routingAvailable, busy, cancelling }).map((command) => ({ ...command, icon: commandIcons[command.id] }))
  );

  function elapsed(timestamp: string | null): string {
    if (!timestamp) return '—';
    return formatRelativeDuration(Math.max(0, Math.floor((now - new Date(timestamp).getTime()) / 1000)));
  }

  // A row is one line: a container that is not the one TunnelBoard started shows a short
  // label there, and the full explanation in the tooltip and the details panel.
  function statusCopy(): string {
    if (!runtimeAvailable) return t('card_runtime_stopped');
    if (operatorChallenge) return authPrompt(operatorChallenge);
    if (vpn.status === 'connected') return t('card_connected_for', { duration: elapsed(vpn.connected_since) });
    if (identityLabel(vpn)) return identityLabel(vpn) ?? '';
    if (isReconnecting(vpn)) return formatMessage(vpn.driver_message_code, vpn.driver_message_arguments);
    if (vpn.operator_error_code) return formatMessage(vpn.operator_error_code, vpn.operator_error_arguments);
    return t(statusMessages[vpn.status] ?? 'status_unknown');
  }

  function statusDetail(): string {
    const label = statusCopy();
    return identityLabel(vpn) === label ? (identityWarning(vpn) ?? label) : label;
  }

  function routeCopy(): string {
    if (!vpn.routes.length) return t('card_no_routes');
    return vpn.routes_pending_apply
      ? t(vpn.routes.length === 1 ? 'card_routes_pending_one' : 'card_routes_pending_other', { count: vpn.routes.length })
      : t(vpn.routes.length === 1 ? 'card_routes_active_one' : 'card_routes_active_other', { count: vpn.routes.length });
  }
</script>

<article
  data-vpn-card
  class={{ selected }}
  oncontextmenu={(event) => {
    event.preventDefault();
    actions.select(vpn);
  }}
>
  <!-- Enter opens the details panel; Up and Down move between rows (ConnectionsWorkspace);
       the context-menu key or Shift+F10 opens the row menu. -->
  <button
    class="selection"
    data-connection-row
    aria-pressed={selected}
    onclick={() => actions.select(vpn)}
    onkeydown={(event) => {
      if (!isContextMenuKey(event)) return;
      event.preventDefault();
      void menu?.show('first');
    }}
  >
    <StatusIndicator presentation={indicator} />
    <span class="identity">
      <strong class="name" title={vpn.name}>{vpn.name}</strong>
      {#if vpn.favorite}<span class="favorite-mark" title={t('organization_favorite')}><Star size={11} strokeWidth={2} /></span>{/if}
      <small class="meta">{vpn.group ? `${vpn.group} · ${vpn.driver_label}` : vpn.driver_label}</small>
    </span>
    <span class={['state-label', indicator.tone]} title={statusDetail()}>{statusCopy()}</span>
    <small class="route-state" title={routeCopy()}>{routeCopy()}</small>
  </button>

  <div class="row-actions">
    <!-- Signing in and abandoning the attempt stay available while this connection's
         own start operation runs: that operation is what is waiting on them. -->
    <div class="lifecycle-actions">
      {#if lifecycle.kind === 'sign-in'}
        <button class="primary-action" disabled={!lifecycleEnabled} onclick={() => actions.signIn(vpn)}>{lifecycle.challenge.gateway_certificate_sha256 ? t('card_review_certificate') : t('sign_in_action')}</button>
        <button
          class="cancel-action"
          disabled={!lifecycleEnabled}
          aria-label={t('sign_in_cancel')}
          title={t('sign_in_cancel')}
          onclick={() => actions.cancel(vpn)}
        ><X size={15} /></button>
      {:else if lifecycle.kind === 'recreate'}
        <button class="primary-action" disabled={!lifecycleEnabled} title={routingBlock} onclick={() => actions.lifecycle(vpn, 'restart')}><RotateCw size={14} /> {t('card_recreate')}</button>
      {:else if lifecycle.kind === 'cancel'}
        <button class="primary-action" disabled={!lifecycleEnabled} onclick={() => actions.cancel(vpn)}><Square size={13} /> {t('common_cancel')}</button>
      {:else if lifecycle.kind === 'stop'}
        <button class="primary-action" disabled={!lifecycleEnabled} onclick={() => actions.lifecycle(vpn, 'stop')}><Square size={13} /> {t('card_stop')}</button>
      {:else if lifecycle.kind === 'start'}
        <button class="primary-action" disabled={!lifecycleEnabled} title={routingBlock} onclick={() => actions.lifecycle(vpn, 'start')}><Play size={14} /> {t('card_start')}</button>
      {:else}
        <button class="primary-action" disabled>{t(statusMessages[vpn.status] ?? 'status_unknown')}</button>
      {/if}
    </div>

    <button
      class="route-action"
      disabled={!runtimeAvailable || busy}
      aria-label={t('card_manage_routes')}
      aria-describedby={updateMark ? markId : undefined}
      title={updateMark ? `${t('card_manage_routes')} — ${updateMark.label}` : t('card_manage_routes')}
      onclick={() => actions.routes(vpn)}
    ><RouteIcon size={15} /> <span>{t('card_routes')}</span>{#if updateMark}<span class={['route-update-mark', updateMark.tone]} aria-hidden="true"></span><span class="visually-hidden" id={markId}>{updateMark.label}</span>{/if}</button>

    <Menu bind:this={menu} class="settings-menu" label={t('card_settings_for', { name: vpn.name })} title={t('card_settings')}>
      {#snippet trigger()}<EllipsisVertical size={16} />{/snippet}
      {#each menuCommands as command, index (command.id)}
        {#if index > 0 && command.section !== menuCommands[index - 1].section}<div class="menu-separator" role="separator"></div>{/if}
        <button
          class={['menu-item', { 'danger-item': command.danger }]}
          role="menuitem"
          tabindex="-1"
          disabled={!command.enabled}
          title={command.disabledReason}
          onclick={() => command.run(actions, vpn)}
        ><command.icon size={15} fill={command.id === 'favorite' && vpn.favorite ? 'currentColor' : 'none'} /> <span class="item-text">{command.label}{#if command.hint}<small>{command.hint}</small>{/if}</span></button>
      {/each}
    </Menu>
  </div>

  {#if credentialLookupWarning(vpn)}<p class="credential-warning">{credentialLookupWarning(vpn)}</p>{/if}
</article>

<style>
  /* One line per connection (decision I3): 44 px with 32 px controls. */
  /* A row is a subgrid of its list, so status, route state, and actions line up
     across rows. The list (ConnectionsWorkspace) owns the column sizes; the row
     takes every column but the last three for its selection button and those three
     for its actions: lifecycle, routes, and menu. */
  article { position: relative; display: grid; grid-column: 1 / -1; grid-template-columns: subgrid; align-items: center; row-gap: 0.75rem; min-height: 2.75rem; padding: 0.375rem 0.5rem 0.375rem 0.625rem; border-radius: 8px; background: transparent; }
  article:hover { background: var(--sunk); }
  article.selected { background: var(--card); box-shadow: 0 0 0 1px var(--line); }
  .selection { display: grid; min-width: 0; grid-column: 1 / -4; grid-template-columns: subgrid; align-items: center; min-height: 2rem; padding: 0; border: 0; color: var(--ink); background: transparent; text-align: left; }
  .identity { display: flex; min-width: 0; align-items: baseline; gap: 0.5rem; }
  /* The group and driver give way before the name does. */
  .name { min-width: 0; flex: 0 1 auto; overflow: hidden; font-size: 0.875rem; font-weight: 500; letter-spacing: -0.005em; text-overflow: ellipsis; white-space: nowrap; }
  .favorite-mark { display: inline-grid; width: 1.1rem; height: 1.1rem; flex: 0 0 auto; align-self: center; place-items: center; border: 1px solid color-mix(in srgb, var(--acc) 36%, var(--line)); border-radius: 50%; color: var(--acc); background: var(--acc-soft); }
  .meta { min-width: 0; flex: 0 1000 auto; overflow: hidden; color: var(--ink3); font-size: 0.75rem; text-overflow: ellipsis; white-space: nowrap; }
  .state-label { min-width: 0; overflow: hidden; color: var(--ink2); font-size: 0.8125rem; text-overflow: ellipsis; white-space: nowrap; }
  .state-label.info { color: var(--acc); }
  .state-label.success { color: var(--ok); }
  .state-label.warning { color: var(--warn); }
  .state-label.danger { color: var(--danger); }
  .route-state { min-width: 0; overflow: hidden; color: var(--ink3); font-size: 0.75rem; text-overflow: ellipsis; white-space: nowrap; }
  .row-actions { display: grid; grid-column: -4 / -1; grid-template-columns: subgrid; align-items: center; column-gap: 0.25rem; }
  /* Wide enough for every short label, and for Sign in with its cancel button, so a
     row that changes its action does not move the other rows' buttons. */
  .lifecycle-actions { display: flex; min-width: 6.625rem; gap: 0.25rem; }
  .lifecycle-actions .primary-action { flex: 1; }
  .primary-action, .route-action { display: inline-flex; height: 2rem; align-items: center; justify-content: center; gap: 0.4rem; padding: 0 0.72rem; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink); background: var(--card); font-size: 0.8rem; font-weight: 500; white-space: nowrap; }
  .primary-action:hover:not(:disabled), .route-action:hover:not(:disabled) { border-color: var(--ink3); }
  /* The route-update mark sits on the route action, so the row keeps its 44 px line and columns. */
  .route-action { position: relative; grid-column: 2; }
  .route-update-mark { position: absolute; top: -3px; right: -3px; width: 8px; height: 8px; border: 2px solid var(--card); border-radius: 50%; background: var(--acc); }
  .route-update-mark.warning { background: var(--warn); }
  .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  .cancel-action { display: inline-grid; width: 2rem; height: 2rem; flex: 0 0 auto; place-items: center; padding: 0; border: 1px solid var(--line2); border-radius: 8px; color: var(--ink2); background: var(--card); }
  .cancel-action:hover:not(:disabled) { border-color: var(--danger); color: var(--danger); }
  .menu-item { display: flex; min-height: 2rem; align-items: center; gap: 0.7rem; padding: 0.4rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink); background: transparent; font-size: 0.82rem; text-align: left; }
  .menu-item:hover:not(:disabled), .menu-item:focus-visible { background: var(--sunk); }
  .menu-item:focus-visible { outline: 2px solid var(--acc); outline-offset: -2px; }
  .menu-item:disabled { color: var(--ink3); }
  .menu-item.danger-item { color: var(--danger); }
  .menu-item :global(svg) { flex: 0 0 auto; }
  .item-text { display: grid; min-width: 0; }
  .item-text small { color: var(--ink3); font-size: 0.72rem; line-height: 1.3; white-space: nowrap; }
  .menu-separator { height: 1px; margin: 0.2rem 0.35rem; background: var(--line); }
  .credential-warning { grid-column: 1 / -1; margin: 0; padding: 0.55rem 0.7rem; border-radius: 8px; color: var(--warn); background: var(--sunk); font-size: 0.76rem; line-height: 1.4; }
  @media (max-width: 760px) { .route-state { display: none; } }
  @media (max-width: 520px) { article { padding-inline: 0.5rem; } .lifecycle-actions { display: none; } .route-action { width: 2rem; padding: 0; } .route-action span:not(.route-update-mark) { display: none; } }
</style>

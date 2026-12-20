// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';

import { organizedConnections } from './connectionSearch';
import type {
  AuthChallenge,
  AuthMethod,
  ContainerIdentity,
  DriverInfo,
  OperationRecord,
  VpnStatus,
  VpnSummary
} from './api/types';
import {
  authPrompt,
  canCancelConnecting,
  canRememberSignIn,
  credentialSaveNotices,
  canRecreate,
  canRemoveContainer,
  canRestart,
  canStart,
  canStop,
  connectionSetupStatus,
  credentialLookupWarning,
  formatCountdown,
  groupActionCounts,
  identityLabel,
  identityWarning,
  isBrowserSignIn,
  isContainerRunning,
  isReconnecting,
  gatewayFields,
  healthLabel,
  serviceUpdateCopy,
  hostRoutingGuidance,
  pendingOperatorSignIn,
  profileSelectionError,
  reconnectedVpnNames
} from './vpnTypes';

describe('driver-owned reconnection presentation', () => {
  const vpn = (
    status: VpnStatus,
    options: Partial<VpnSummary> = {}
  ) => ({
    id: 'alpha',
    name: 'alpha',
    status,
    driver_message_code: null,
    restart_count: 0,
    connected_since: null,
    ...options
  }) as VpnSummary;

  it('recognizes only the explicit reconnecting driver state', () => {
    expect(isReconnecting(vpn('degraded', {
      driver_message_code: 'driver.state.reconnecting'
    }))).toBe(true);
    expect(isReconnecting(vpn('degraded'))).toBe(false);
    expect(isReconnecting(vpn('connected', {
      driver_message_code: 'driver.state.reconnecting'
    }))).toBe(false);
  });

  it('reports recovery once after the visible reconnecting state', () => {
    const reconnecting = vpn('degraded', {
      driver_message_code: 'driver.state.reconnecting',
      restart_count: 1
    });
    const connected = vpn('connected', {
      restart_count: 1,
      connected_since: '2026-08-24T13:30:00Z'
    });

    expect(reconnectedVpnNames([reconnecting], [connected])).toEqual(['alpha']);
    expect(reconnectedVpnNames([connected], [connected])).toEqual([]);
  });

  it('detects a restart counter change completed between two UI snapshots', () => {
    const before = vpn('connected', {
      restart_count: 0,
      connected_since: '2026-08-24T13:20:00Z'
    });
    const after = vpn('connected', {
      restart_count: 1,
      connected_since: '2026-08-24T13:20:00Z'
    });

    expect(reconnectedVpnNames([before], [after])).toEqual(['alpha']);
    expect(reconnectedVpnNames([after], [after])).toEqual([]);
  });

  it('detects a new connection time when the intermediate state was not rendered', () => {
    const before = vpn('connected', {
      restart_count: 0,
      connected_since: '2026-08-24T13:20:00Z'
    });
    const after = vpn('connected', {
      restart_count: 0,
      connected_since: '2026-08-24T13:30:00Z'
    });

    expect(reconnectedVpnNames([before], [after])).toEqual(['alpha']);
  });

  it('does not call an ordinary first connection a reconnection', () => {
    const connected = vpn('connected', {
      connected_since: '2026-08-24T13:30:00Z'
    });

    expect(reconnectedVpnNames([], [connected])).toEqual([]);
    expect(reconnectedVpnNames([vpn('stopped')], [connected])).toEqual([]);
  });
});

describe('connection profile selection', () => {
  const openvpn = {
    label: 'OpenVPN',
    profile_suffix: '.ovpn'
  } as DriverInfo;

  it('rejects a mismatched extension before review', () => {
    expect(profileSelectionError(openvpn, 'connection.xml')).toBe(
      'Choose a .ovpn profile for OpenVPN.'
    );
    expect(profileSelectionError(openvpn, 'connection.OVPN')).toBeNull();
  });

  it('accepts only XML profiles for Azure', () => {
    const azure = {
      label: 'Azure VPN (Microsoft Entra ID)',
      profile_suffix: '.xml'
    } as DriverInfo;

    expect(profileSelectionError(azure, 'azurevpnconfig.XML')).toBeNull();
    expect(profileSelectionError(azure, 'connection.ovpn')).toBe(
      'Choose a .xml profile for Azure VPN (Microsoft Entra ID).'
    );
  });
});

describe('connection setup status', () => {
  const operation = (message_code: string, status = 'running') =>
    ({ message_code, message_arguments: {}, status }) as OperationRecord;

  it('hides image and container implementation details', () => {
    expect(connectionSetupStatus(operation('operation.image.building'))).toBe('Preparing connection');
    expect(connectionSetupStatus(operation('operation.image.importing'))).toBe('Preparing connection');
    expect(connectionSetupStatus(operation('operation.container.starting'))).toBe('Starting connection');
    expect(connectionSetupStatus(operation('operation.connection.testing'))).toBe('Checking connection');
  });

  it('reports no status for a step the operator cannot act on', () => {
    // Answering a challenge from the credential vault is not progress the operator
    // needs announced; null tells the caller to keep the previous status.
    expect(connectionSetupStatus(operation('operation.auth.stored_credentials'))).toBeNull();
  });

  it('still reports terminal outcomes for a suppressed step', () => {
    expect(
      connectionSetupStatus(operation('operation.auth.stored_credentials', 'succeeded'))
    ).toBe('Connection ready');
    expect(
      connectionSetupStatus(operation('operation.auth.stored_credentials', 'failed'))
    ).toBe('Setup stopped');
  });
});

describe('container health presentation', () => {
  it('never exposes raw runtime health identifiers', () => {
    expect(healthLabel('healthy')).toBe('Healthy');
    expect(healthLabel('unhealthy')).toBe('Unhealthy');
    expect(healthLabel('unexpected-runtime-value')).toBe('Unknown');
    expect(healthLabel(null)).toBe('—');
  });
});

describe('routing service guidance', () => {
  it('describes an outdated service as an update', () => {
    expect(serviceUpdateCopy('7', '8')).toBe('Update from version 7 to 8');
    expect(hostRoutingGuidance(true, true)).toEqual({
      message: 'Update the routing service before applying routes.',
      action: 'Open service update'
    });
  });
});

const fortinetDriver = {
  kind: 'fortinet',
  needs_profile: false,
  required_options: ['gateway']
} as unknown as DriverInfo;

describe('isBrowserSignIn', () => {
  it('covers every method whose answer is a browser redirect', () => {
    // The Entra sign-in is one of these. Treating only saml as such rendered an
    // empty form with a Sign in button that posted no answer, and the connection
    // rejected the request as malformed.
    expect(isBrowserSignIn('saml')).toBe(true);
    expect(isBrowserSignIn('oidc')).toBe(true);
    expect(isBrowserSignIn('device')).toBe(true);
  });

  it('leaves a method the operator types to the form', () => {
    for (const method of ['password', 'certificate', 'otp'] as const) {
      expect(isBrowserSignIn(method)).toBe(false);
    }
  });
});

describe('authPrompt', () => {
  const challenge = (method: AuthMethod, prompt_code = 'driver.auth.waiting') =>
    ({ method, prompt_code, prompt_arguments: {} }) as AuthChallenge;

  it('uses one UI-owned message for every browser sign-in', () => {
    for (const method of ['saml', 'oidc', 'device'] as const) {
      expect(authPrompt(challenge(method, 'driver.auth.waiting'))).toBe(
        'Complete sign-in in your browser.'
      );
    }
  });

  it('preserves gateway prompts for typed challenges', () => {
    expect(authPrompt(challenge('otp', 'driver.auth.otp_required'))).toBe(
      'The gateway is asking for a one-time code'
    );
  });
});

describe('gatewayFields', () => {
  it('asks Pangolin for its HTTPS server origin', () => {
    const driver = {
      kind: 'pangolin',
      needs_profile: false,
      required_options: ['endpoint']
    } as unknown as DriverInfo;
    expect(gatewayFields(driver, 'device')).toEqual([
      expect.objectContaining({ name: 'endpoint', required: true, kind: 'text' })
    ]);
  });

  it('defaults the gateway callback port only for Fortinet SAML', () => {
    expect(gatewayFields(fortinetDriver, 'password').some((field) => field.name === 'sso_port'))
      .toBe(false);
    const callback = gatewayFields(fortinetDriver, 'saml').find(
      (field) => field.name === 'sso_port'
    );
    expect(callback?.required).toBe(true);
    expect(callback?.defaultValue).toBe('8020');
  });

  it('offers the bounded Fortinet reconnect interval for every authentication method', () => {
    for (const authentication of ['password', 'saml'] as const) {
      const interval = gatewayFields(fortinetDriver, authentication).find(
        (field) => field.name === 'persistent_interval'
      );
      expect(interval).toEqual(
        expect.objectContaining({
          defaultValue: '5',
          minimum: 0,
          maximum: 60
        })
      );
    }
  });

  it('keeps the Fortinet certificate pin out of editable gateway fields', () => {
    expect(
      gatewayFields(fortinetDriver, 'saml').some((field) => field.name === 'trusted_cert')
    ).toBe(false);
  });
});

describe('start and stop availability', () => {
  const vpn = (
    status: VpnStatus,
    container_running: boolean,
    container_identity: ContainerIdentity = 'ours'
  ) => ({ status, container_running, container_identity }) as VpnSummary;

  it('offers only stop while the container is up', () => {
    // Including the states between: a container waiting for a sign-in is running,
    // so starting it again means nothing. Both buttons used to be enabled there.
    for (const status of ['connected', 'connecting', 'auth_required', 'degraded'] as const) {
      expect(canStart(vpn(status, true))).toBe(false);
      expect(canStop(vpn(status, true))).toBe(true);
    }
  });

  it('offers only start once it is stopped', () => {
    expect(canStart(vpn('stopped', false))).toBe(true);
    expect(canStop(vpn('stopped', false))).toBe(false);
  });

  it('offers start instead of a no-op stop after a failed container exits', () => {
    expect(canStart(vpn('failed', false))).toBe(true);
    expect(canStop(vpn('failed', false))).toBe(false);
  });

  it('offers stop and restart while a failed connection still has a live container', () => {
    expect(canStart(vpn('failed', true))).toBe(false);
    expect(canStop(vpn('failed', true))).toBe(true);
    expect(canRestart(vpn('failed', true))).toBe(true);
  });

  it('can stop a live container even when its driver reports stopped', () => {
    expect(canStart(vpn('stopped', true))).toBe(false);
    expect(canStop(vpn('stopped', true))).toBe(true);
  });

  it('offers start when the container has not been created yet', () => {
    expect(canStart(vpn('stopped', false, 'missing'))).toBe(true);
    expect(canStop(vpn('stopped', false, 'missing'))).toBe(false);
  });

  it('offers neither for a container TunnelBoard cannot identify as its own', () => {
    for (const identity of ['foreign_image', 'foreign_project', 'unknown'] as const) {
      for (const running of [true, false]) {
        expect(canStart(vpn('untrusted', running, identity))).toBe(false);
        expect(canStop(vpn('untrusted', running, identity))).toBe(false);
      }
    }
  });
});

describe('cancelling a connection attempt', () => {
  const challenge = { id: 'c'.repeat(22), method: 'oidc' } as AuthChallenge;
  const vpn = (
    status: VpnStatus,
    container_running: boolean,
    pending: AuthChallenge | null = null
  ) => ({
    status,
    container_running,
    container_identity: 'ours',
    challenge: pending,
    credentials_configured: false,
    automatic_credential_lookup_error: null
  }) as VpnSummary;

  it('offers cancel while a sign-in waits for the operator', () => {
    expect(canCancelConnecting(vpn('auth_required', true, challenge))).toBe(true);
  });

  it('offers cancel while the tunnel is still connecting', () => {
    expect(canCancelConnecting(vpn('connecting', true))).toBe(true);
    expect(canCancelConnecting(vpn('auth_required', true))).toBe(true);
  });

  it('has nothing to cancel once connected or stopped', () => {
    expect(canCancelConnecting(vpn('connected', true))).toBe(false);
    expect(canCancelConnecting(vpn('stopped', false))).toBe(false);
    expect(canCancelConnecting(vpn('connecting', false))).toBe(false);
  });
});

describe('running container actions', () => {
  const vpn = (
    container_running: boolean,
    container_identity: ContainerIdentity = 'ours'
  ) => ({ container_running, container_identity }) as VpnSummary;

  it('offers restart only while an eligible container process is running', () => {
    expect(canRestart(vpn(true))).toBe(true);
    expect(canRestart(vpn(false))).toBe(false);
    expect(canRestart(vpn(true, 'foreign_image'))).toBe(true);
    expect(canRestart(vpn(true, 'foreign_project'))).toBe(false);
  });

  it('offers recreation only for a container left on an older TunnelBoard image', () => {
    expect(canRecreate(vpn(true, 'foreign_image'))).toBe(true);
    expect(canRecreate(vpn(false, 'foreign_image'))).toBe(true);
    expect(canRecreate(vpn(true, 'ours'))).toBe(false);
    expect(canRecreate(vpn(true, 'foreign_project'))).toBe(false);
  });

  it('keeps debug restricted to a running container verified as ours', () => {
    expect(isContainerRunning(vpn(true))).toBe(true);
    expect(isContainerRunning(vpn(false))).toBe(false);
    expect(isContainerRunning(vpn(true, 'foreign_image'))).toBe(false);
  });
});

describe('formatCountdown', () => {
  it('reads as a sign-in window, not a number of seconds', () => {
    expect(formatCountdown(600)).toBe('10:00');
    expect(formatCountdown(65)).toBe('1:05');
    expect(formatCountdown(9)).toBe('0:09');
  });

  it('never counts past zero', () => {
    expect(formatCountdown(0)).toBe('0:00');
    expect(formatCountdown(-4)).toBe('0:00');
  });
});

describe('identityWarning', () => {
  const vpn = (container_identity: ContainerIdentity) =>
    ({ container_identity }) as VpnSummary;

  it('tells the operator to recreate a container left on an older image', () => {
    // The everyday case: rebuilding a driver leaves the existing container behind.
    expect(identityWarning(vpn('foreign_image'))).toContain('Recreate');
  });

  it('does not offer to recreate a container TunnelBoard never created', () => {
    const warning = identityWarning(vpn('foreign_project')) ?? '';
    expect(warning).toContain('did not create it');
    expect(warning).not.toContain('Recreate');
  });

  it('says nothing about a container that is ours or absent', () => {
    expect(identityWarning(vpn('ours'))).toBeNull();
    expect(identityWarning(vpn('missing'))).toBeNull();
  });
});

describe('identityLabel', () => {
  const vpn = (container_identity: ContainerIdentity) =>
    ({ container_identity }) as VpnSummary;

  it('names each finding in a few words, for a one-line row', () => {
    expect(identityLabel(vpn('foreign_image'))).toBe('Outdated image');
    expect(identityLabel(vpn('foreign_project'))).toBe('Not created by TunnelBoard');
    expect(identityLabel(vpn('unknown'))).toBe('Unidentified container');
  });

  it('is shorter than the explanation it stands for', () => {
    for (const identity of ['foreign_image', 'foreign_project', 'unknown'] as const) {
      expect((identityLabel(vpn(identity)) ?? '').length).toBeLessThanOrEqual(28);
      expect((identityLabel(vpn(identity)) ?? '').length).toBeLessThan((identityWarning(vpn(identity)) ?? '').length);
    }
  });

  it('says nothing about a container that is ours or absent', () => {
    expect(identityLabel(vpn('ours'))).toBeNull();
    expect(identityLabel(vpn('missing'))).toBeNull();
  });
});

describe('pendingOperatorSignIn', () => {
  const challenge = (method: AuthMethod) =>
    ({ id: 'c'.repeat(22), method, prompt_code: 'driver.auth.waiting', prompt_arguments: {}, expires_in: 300, client: 'a', interactive: true, fields: [], sign_in_url: null, callback_port: null, gateway_certificate_sha256: null }) as AuthChallenge;
  const vpn = (
    method: AuthMethod,
    credentials_configured: boolean,
    automatic_credential_lookup_error: VpnSummary['automatic_credential_lookup_error'] = null
  ) => ({
    challenge: challenge(method),
    credentials_configured,
    automatic_credential_lookup_error
  }) as VpnSummary;

  it('does not ask for a password the host answers from the store', () => {
    // The coordinator answers this one without anyone being asked; offering it invites
    // the operator to duplicate the work and to doubt their stored credential.
    expect(pendingOperatorSignIn(vpn('password', true))).toBeNull();
  });

  it('asks for a password when no credential is stored', () => {
    expect(pendingOperatorSignIn(vpn('password', false))).not.toBeNull();
  });

  it('asks again only after the stored password was rejected', () => {
    expect(pendingOperatorSignIn(vpn('password', true, 'rejected'))).not.toBeNull();
  });

  it('asks for a stored-password challenge that nothing on the host is answering', () => {
    // A reconnect that asks again, or a route reapply whose resume loop gave up, used
    // to leave the card on "connecting" with the sign-in hidden and no way to finish.
    expect(pendingOperatorSignIn(vpn('password', true, 'unattended'))).not.toBeNull();
    expect(credentialLookupWarning(vpn('password', true, 'unattended'))).toBeNull();
  });

  it('always asks for what only the operator can produce', () => {
    for (const method of ['otp', 'certificate', 'saml', 'oidc', 'device'] as const) {
      expect(pendingOperatorSignIn(vpn(method, true))).not.toBeNull();
    }
  });

  it('asks nothing when nothing is pending', () => {
    expect(pendingOperatorSignIn({ challenge: null } as VpnSummary)).toBeNull();
  });
});

describe('canRememberSignIn', () => {
  const challenge = (method: AuthMethod, fields: string[]) =>
    ({ method, fields }) as AuthChallenge;

  it('offers to save only a plain username and password', () => {
    expect(canRememberSignIn(challenge('password', ['username', 'password']))).toBe(true);
    expect(canRememberSignIn(challenge('password', ['password']))).toBe(false);
    expect(canRememberSignIn(challenge('otp', ['otp']))).toBe(false);
    expect(canRememberSignIn(challenge('certificate', ['passphrase']))).toBe(false);
  });
});

describe('credentialSaveNotices', () => {
  const vpn = (
    outcome: 'pending' | 'saved' | 'failed' | 'discarded' | null,
    sequence = 1
  ) => ({
    id: 'customer-a',
    name: 'customer-a',
    credential_save: outcome ? { outcome, sequence } : null
  }) as VpnSummary;

  it('treats the first loaded snapshot as the baseline', () => {
    expect(credentialSaveNotices(null, []).seen).toBeNull();
    const first = credentialSaveNotices(null, [vpn('saved', 4)]);
    expect(first.notices).toEqual([]);
    expect(credentialSaveNotices(first.seen, [vpn('saved', 4)]).notices).toEqual([]);
  });

  it('announces a save once it settles, however many snapshots it took', () => {
    const pending = credentialSaveNotices({}, [vpn('pending', 1)]);
    expect(pending.notices).toEqual([]);
    const saved = credentialSaveNotices(pending.seen, [vpn('saved', 2)]);
    expect(saved.notices).toEqual([{ name: 'customer-a', outcome: 'saved' }]);
    expect(credentialSaveNotices(saved.seen, [vpn('saved', 2)]).notices).toEqual([]);
  });

  it('reports a failed save and stays quiet about a discarded one', () => {
    expect(credentialSaveNotices({}, [vpn('failed', 3)]).notices).toEqual([
      { name: 'customer-a', outcome: 'failed' }
    ]);
    expect(credentialSaveNotices({}, [vpn('discarded', 3)]).notices).toEqual([]);
  });
});

describe('credentialLookupWarning', () => {
  it('offers recovery without exposing a backend or item reference', () => {
    const warning = credentialLookupWarning({ automatic_credential_lookup_error: 'not_found' } as VpnSummary) ?? '';
    expect(warning).toContain('one-time answer');
    expect(warning).toContain('replace');
    expect(warning).not.toContain('keyring');
    expect(warning).not.toContain('vpn_');
  });
});

describe('canRemoveContainer', () => {
  const vpn = (container_identity: ContainerIdentity) =>
    ({ container_identity }) as VpnSummary;

  it('has nothing to delete once the container is gone', () => {
    expect(canRemoveContainer(vpn('missing'))).toBe(false);
  });

  it('deletes our own container, on whatever image it is running', () => {
    expect(canRemoveContainer(vpn('ours'))).toBe(true);
    expect(canRemoveContainer(vpn('foreign_image'))).toBe(true);
  });

  it('does not offer to delete a container TunnelBoard never created', () => {
    expect(canRemoveContainer(vpn('foreign_project'))).toBe(false);
  });
});

describe('group action counts', () => {
  const member = (
    name: string,
    status: VpnStatus,
    container_running: boolean,
    favorite = false
  ) => ({
    id: name, name, status, container_running, favorite, group: 'Support',
    container_identity: 'ours'
  }) as VpnSummary;

  it('counts a favorite member like any other member of its group', () => {
    const members = [member('one', 'connected', true, true), member('two', 'stopped', false)];
    const support = organizedConnections(members, 'all', new Set(), new Set())
      .find((section) => section.key === 'group:support');
    expect(groupActionCounts(support?.members ?? [])).toEqual({ start: 1, stop: 1, restart: 1 });
  });

  it('counts a group whose members are all favorites', () => {
    const members = [member('one', 'stopped', false, true), member('two', 'stopped', false, true)];
    const support = organizedConnections(members, 'all', new Set(), new Set())
      .find((section) => section.key === 'group:support');
    expect(groupActionCounts(support?.members ?? [])).toEqual({ start: 2, stop: 0, restart: 0 });
  });

  it('gives the same counts under every status filter', () => {
    const members = [
      member('failing', 'failed', false),
      member('running', 'connected', true, true),
      member('idle', 'stopped', false)
    ];
    const attention = new Set(['failing']);
    const active = new Set(['running']);
    for (const filter of ['all', 'attention', 'active', 'idle'] as const) {
      const support = organizedConnections(members, filter, attention, active)
        .find((section) => section.key === 'group:support');
      expect(groupActionCounts(support?.members ?? [])).toEqual({ start: 2, stop: 1, restart: 1 });
    }
  });

  it('uses the row predicates, including for containers TunnelBoard did not start', () => {
    const members = [
      { ...member('previous-image', 'untrusted', true), container_identity: 'foreign_image' },
      { ...member('other-project', 'untrusted', true), container_identity: 'foreign_project' },
      member('idle', 'stopped', false)
    ] as VpnSummary[];
    expect(groupActionCounts(members)).toEqual({
      start: members.filter(canStart).length,
      stop: members.filter(canStop).length,
      restart: members.filter(canRestart).length
    });
    expect(groupActionCounts(members)).toEqual({ start: 1, stop: 0, restart: 1 });
  });
});

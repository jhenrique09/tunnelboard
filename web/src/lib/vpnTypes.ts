// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

// Presentation for the drivers the backend reports in GET /api/v1/drivers.
//
// Everything renderable arrives as data, so a backend that gains a driver is usable
// before the frontend is taught anything about it.
import type { AuthChallenge, AuthMethod, DriverInfo, OperationRecord, VpnStatus, VpnSummary } from '$lib/api/types';
import { formatMessage, isSilentOperationStep, t, type MessageId } from '$lib/i18n';

const AUTH_LABELS: Record<AuthMethod, MessageId> = {
  password: 'auth_password',
  certificate: 'auth_certificate',
  otp: 'auth_otp',
  saml: 'auth_saml',
  oidc: 'auth_oidc',
  device: 'auth_device'
};

const FIELD_LABELS: Record<string, MessageId> = {
  username: 'auth_field_username',
  password: 'auth_field_password',
  passphrase: 'auth_field_passphrase',
  otp: 'auth_field_otp'
};

/**
 * The methods completed in the operator's own browser rather than by typing a value.
 *
 * Mirrors BROWSER_METHODS in `tunnelboard/auth.py`: in both, the answer is a redirect the
 * gateway and the browser exchange between themselves, so the challenge carries no
 * field to render and there is nothing to submit. Treating only `saml` as such left
 * the Entra sign-in with an empty form and a Sign in button that posted no answer.
 */
const BROWSER_METHODS: ReadonlySet<AuthMethod> = new Set<AuthMethod>([
  'saml',
  'oidc',
  'device'
]);

export function isBrowserSignIn(method: AuthMethod): boolean {
  return BROWSER_METHODS.has(method);
}

/** User-facing challenge copy belongs to the UI, not to a container driver. */
export function authPrompt(challenge: AuthChallenge): string {
  if (isBrowserSignIn(challenge.method) && challenge.prompt_code === 'driver.auth.waiting') {
    return t('auth_browser_prompt');
  }
  return formatMessage(challenge.prompt_code, challenge.prompt_arguments);
}

/**
 * The statuses in which this connection's container is up.
 *
 * Start and Stop are one decision, and asking it as two narrower ones — "is it
 * connected" and "is it stopped" — left both enabled for everything in between: a
 * container waiting for a sign-in is neither. A failed connection keeps both, because
 * both are things an operator legitimately wants there: retry it, or tear down the
 * restart loop. A container TunnelBoard did not start is never acted on at all.
 */
const RUNNING_STATUSES: ReadonlySet<VpnStatus> = new Set<VpnStatus>([
  'connected',
  'connecting',
  'auth_required',
  'degraded'
]);

const RECONNECTING_MESSAGE_CODE = 'driver.state.reconnecting';

export function isReconnecting(vpn: VpnSummary): boolean {
  return (
    vpn.status === 'degraded' &&
    vpn.driver_message_code === RECONNECTING_MESSAGE_CODE
  );
}

/** Report each recovery once, including one completed between two UI snapshots. */
export function reconnectedVpnNames(
  previous: readonly VpnSummary[],
  current: readonly VpnSummary[]
): string[] {
  const previousById = new Map(previous.map((vpn) => [vpn.id, vpn]));
  return current
    .filter((vpn) => {
      const prior = previousById.get(vpn.id);
      if (vpn.status !== 'connected' || prior === undefined) return false;
      if (isReconnecting(prior)) return true;
      return (
        prior.status === 'connected' &&
        (
          vpn.restart_count > prior.restart_count ||
          vpn.connected_since !== prior.connected_since
        )
      );
    })
    .map((vpn) => vpn.name);
}

export function isContainerRunning(vpn: VpnSummary): boolean {
  return vpn.container_identity === 'ours' && vpn.container_running;
}

export function canRestart(vpn: VpnSummary): boolean {
  return (
    vpn.container_running &&
    (vpn.container_identity === 'ours' || vpn.container_identity === 'foreign_image')
  );
}

export function canRecreate(vpn: VpnSummary): boolean {
  return vpn.container_identity === 'foreign_image';
}

export function canStart(vpn: VpnSummary): boolean {
  return vpn.status !== 'untrusted' && !RUNNING_STATUSES.has(vpn.status);
}

export function canStop(vpn: VpnSummary): boolean {
  return vpn.status !== 'untrusted' && vpn.status !== 'stopped';
}

/**
 * Whether there is a container to delete, and whether it is ours to delete.
 *
 * `missing` is the whole point: after a delete there is nothing left, and offering the
 * action again invites an operation that can only report that it found nothing. A
 * container TunnelBoard never created is not ours to remove either — the host refuses it,
 * and the card says so instead of offering a button that fails.
 */
export function canRemoveContainer(vpn: VpnSummary): boolean {
  return (
    vpn.container_identity !== 'missing' && vpn.container_identity !== 'foreign_project'
  );
}

/**
 * A pending sign-in that actually needs the operator, or null.
 *
 * A configured password is answered by the host, so the transient challenge remains
 * hidden until the lookup fails or the driver explicitly rejects the stored answer.
 */
export function pendingOperatorSignIn(vpn: VpnSummary): AuthChallenge | null {
  const challenge = vpn.challenge;
  if (!challenge) return null;
  if (
    challenge.method === 'password' &&
    vpn.credentials_configured &&
    vpn.automatic_credential_lookup_error === null
  ) return null;
  return challenge;
}

export function credentialLookupWarning(vpn: VpnSummary): string | null {
  switch (vpn.automatic_credential_lookup_error) {
    case 'not_found':
      return t('credential_not_found');
    case 'corrupt':
      return t('credential_corrupt');
    case 'locked_or_denied':
      return t('credential_locked');
    case 'dependency_missing':
    case 'service_unavailable':
      return t('credential_unavailable');
    case 'operation_failed':
      return t('credential_failed');
    case 'rejected':
      return t('credential_rejected');
    default:
      return null;
  }
}

/**
 * What to tell the operator about a container that is not the one TunnelBoard started,
 * and what to do about it — which differs by case, and is the part they need.
 *
 * A stale image is the everyday one: rebuilding a driver leaves the running container
 * on the previous image, and recreating it is the whole fix. A container TunnelBoard never
 * created is not ours to recreate at all.
 */
export function identityWarning(vpn: VpnSummary): string | null {
  switch (vpn.container_identity) {
    case 'foreign_image':
      return t('identity_foreign_image');
    case 'foreign_project':
      return t('identity_foreign_project');
    case 'unknown':
      return t('identity_unknown');
    default:
      return null;
  }
}

/** `m:ss` for a sign-in window, which is minutes long and counted in seconds. */
export function formatCountdown(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const minutes = Math.floor(clamped / 60);
  return `${minutes}:${String(clamped % 60).padStart(2, '0')}`;
}

export function authLabel(method: AuthMethod): string {
  return AUTH_LABELS[method] ? t(AUTH_LABELS[method]) : method;
}

export function fieldLabel(name: string): string {
  return FIELD_LABELS[name] ? t(FIELD_LABELS[name]) : name;
}

export function healthLabel(value: string | null): string {
  const labels: Record<string, MessageId> = {
    healthy: 'health_healthy',
    unhealthy: 'health_unhealthy',
    starting: 'health_starting'
  };
  return value ? t(labels[value] ?? 'health_unknown') : '—';
}

export function isSecretField(name: string): boolean {
  return name === 'password' || name === 'passphrase';
}

/** The file picker filter for a driver that imports a profile. */
export function profileAccept(driver: DriverInfo | undefined): string {
  if (!driver?.profile_suffix) return '';
  if (driver.profile_suffix === '.ovpn') return '.ovpn,application/x-openvpn-profile';
  if (driver.profile_suffix === '.xml') return '.xml,text/xml,application/xml';
  return driver.profile_suffix;
}

/** Refuse a mismatched primary profile before the operator reaches review. */
export function profileSelectionError(
  driver: DriverInfo | undefined,
  filename: string
): string | null {
  const expected = driver?.profile_suffix?.toLowerCase();
  if (!expected || !filename) return null;
  const separator = filename.lastIndexOf('.');
  const extension = separator > 0 ? filename.slice(separator).toLowerCase() : '';
  return extension === expected
    ? null
    : t('profile_wrong_type', {
        extension: expected,
        driver: driver?.label ?? t('profile_this_connection')
      });
}

/**
 * Keep connection creation progress concise and free of runtime implementation
 * details. Returns null for a suppressed step, meaning the caller should leave the
 * status it is already showing in place.
 */
export function connectionSetupStatus(operation: OperationRecord | null): string | null {
  if (operation?.status === 'succeeded') return t('setup_ready');
  if (operation?.status === 'failed') return t('setup_stopped');
  if (!operation) return t('setup_preparing');
  if (isSilentOperationStep(operation.message_code)) return null;
  return formatMessage(operation.message_code, operation.message_arguments);
}

export function serviceUpdateCopy(
  installedVersion: unknown,
  expectedVersion: unknown
): string {
  return installedVersion && expectedVersion
    ? t('service_update_versions', {
        installed: String(installedVersion),
        expected: String(expectedVersion)
      })
    : t('service_update_required');
}

export function hostRoutingGuidance(
  resourcesReady: boolean,
  serviceUpdateRequired: boolean
): { message: string; action: string } {
  if (!resourcesReady) {
    return {
      message: t('routing_install_guidance'),
      action: t('routing_open_setup')
    };
  }
  if (serviceUpdateRequired) {
    return {
      message: t('routing_update_guidance'),
      action: t('routing_open_update')
    };
  }
  return {
    message: t('routing_setup_guidance'),
    action: t('routing_open_setup')
  };
}

/**
 * The gateway fields a driver needs, derived from what it declares. Required
 * options come from the driver itself; the rest are the ones this build knows how
 * to ask for, and an unknown driver simply renders none rather than guessing.
 */
export interface GatewayField {
  name: string;
  label: string;
  hint: string;
  required: boolean;
  kind: 'text' | 'number';
  placeholder?: string;
  defaultValue?: string;
  minimum?: number;
  maximum?: number;
  authentication?: readonly AuthMethod[];
}

type GatewayFieldDefinition = Omit<GatewayField, 'label' | 'hint'> & {
  label: MessageId;
  hint: MessageId;
};

const GATEWAY_FIELDS: Record<string, GatewayFieldDefinition[]> = {
  'pangolin': [
    {
      name: 'endpoint',
      label: 'gateway_pangolin_url',
      hint: 'gateway_pangolin_url_hint',
      required: true,
      kind: 'text',
      placeholder: 'https://pangolin.example.com'
    }
  ],
  'fortinet': [
    {
      name: 'gateway',
      label: 'gateway_hostname',
      hint: 'gateway_hostname_hint',
      required: true,
      kind: 'text',
      placeholder: 'vpn.example.com'
    },
    {
      name: 'port',
      label: 'gateway_port',
      hint: 'gateway_port_hint',
      required: false,
      kind: 'number',
      placeholder: '443'
    },
    {
      name: 'realm',
      label: 'gateway_realm',
      hint: 'gateway_realm_hint',
      required: false,
      kind: 'text'
    },
    {
      name: 'sso_port',
      label: 'gateway_sso_port',
      hint: 'gateway_sso_port_hint',
      required: true,
      kind: 'number',
      placeholder: '8020',
      defaultValue: '8020',
      authentication: ['saml']
    },
    {
      name: 'persistent_interval',
      label: 'gateway_reconnect_interval',
      hint: 'gateway_reconnect_interval_hint',
      required: true,
      kind: 'number',
      placeholder: '5',
      defaultValue: '5',
      minimum: 0,
      maximum: 60
    }
  ]
};

export function gatewayFields(
  driver: DriverInfo | undefined,
  authentication?: AuthMethod
): GatewayField[] {
  if (!driver || driver.needs_profile) return [];
  return (GATEWAY_FIELDS[driver.kind] ?? [])
    .filter(
      (field) =>
        !field.authentication ||
        (authentication !== undefined && field.authentication.includes(authentication))
    )
    .map((field) => ({ ...field, label: t(field.label), hint: t(field.hint) }));
}

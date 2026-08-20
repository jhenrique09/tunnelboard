// Presentation for the drivers the backend reports in GET /api/v1/drivers.
//
// Everything renderable arrives as data, so a backend that gains a driver is usable
// before the frontend is taught anything about it.
import type { AuthChallenge, AuthMethod, DriverInfo, OperationRecord, VpnStatus, VpnSummary } from '$lib/api/types';

const AUTH_LABELS: Record<AuthMethod, string> = {
  password: 'Username and password',
  certificate: 'Certificate only',
  otp: 'Password and one-time code',
  saml: 'Single sign-on in your browser',
  oidc: 'Microsoft account in your browser',
  device: 'Device authorization in your browser'
};

const FIELD_LABELS: Record<string, string> = {
  username: 'Username',
  password: 'Password',
  passphrase: 'Certificate passphrase',
  otp: 'One-time code'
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
  if (isBrowserSignIn(challenge.method)) return 'Complete the sign-in in your browser';
  return challenge.prompt || 'The gateway is asking you to sign in.';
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

export function isContainerRunning(vpn: VpnSummary): boolean {
  return vpn.container_identity === 'ours' && vpn.container_running;
}

export function canRestart(vpn: VpnSummary): boolean {
  return (
    vpn.container_running &&
    (vpn.container_identity === 'ours' || vpn.container_identity === 'foreign_image')
  );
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
 * Suppress only the exact password challenge whose bounded vault lookup is active.
 * A configured reference alone is insufficient: its item may be missing, corrupt,
 * locked, or denied, in which case the operator must still see the live challenge.
 */
export function pendingOperatorSignIn(vpn: VpnSummary): AuthChallenge | null {
  const challenge = vpn.challenge;
  if (!challenge) return null;
  if (challenge.method === 'password' && vpn.automatic_credential_lookup_pending) return null;
  return challenge;
}

export function credentialLookupWarning(vpn: VpnSummary): string | null {
  switch (vpn.automatic_credential_lookup_error) {
    case 'not_found':
      return 'The stored credential item is missing. Enter a one-time answer, replace the stored credentials, or remove the stale reference.';
    case 'corrupt':
      return 'The stored credential item is invalid. Enter a one-time answer, then replace or remove it.';
    case 'locked_or_denied':
      return 'The credential vault is locked or access was cancelled. Unlock or authorize it, retry, or enter a one-time answer.';
    case 'dependency_missing':
    case 'service_unavailable':
      return 'Secure credential storage is unavailable. Restore the operating-system vault service or enter a one-time answer.';
    case 'operation_failed':
      return 'The credential vault could not load this item. Retry or enter a one-time answer.';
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
      return 'This container is running an older driver image. Restart it to replace it with the one TunnelBoard built.';
    case 'foreign_project':
      return 'A container is using this connection\'s name but TunnelBoard did not create it. It is never inspected or sent credentials; remove it outside TunnelBoard.';
    case 'unknown':
      return 'This container could not be identified, so it is never inspected or sent credentials.';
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
  return AUTH_LABELS[method] ?? method;
}

export function fieldLabel(name: string): string {
  return FIELD_LABELS[name] ?? name;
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
    : `Choose a ${expected} profile for ${driver?.label ?? 'this connection'}.`;
}

/** Keep connection creation progress concise and free of runtime implementation details. */
export function connectionSetupStatus(operation: OperationRecord | null): string {
  if (operation?.status === 'succeeded') return 'Connection ready';
  if (operation?.status === 'failed') return 'Setup stopped';
  switch (operation?.step) {
    case 'starting_container':
      return 'Starting connection';
    case 'testing_connection':
      return 'Checking connection';
    case 'waiting_for_credential_store':
      return 'Saving sign-in';
    default:
      return 'Preparing connection';
  }
}

export function helperUpdateCopy(
  installedVersion: unknown,
  expectedVersion: unknown
): string {
  return installedVersion && expectedVersion
    ? `Update from version ${String(installedVersion)} to ${String(expectedVersion)}`
    : 'A helper update is required';
}

export function hostRoutingGuidance(
  binaryReady: boolean,
  helperUpdateRequired: boolean
): { message: string; action: string } {
  if (!binaryReady) {
    return {
      message: 'Install sing-box, then set up the routing service before applying routes.',
      action: 'Open service setup'
    };
  }
  if (helperUpdateRequired) {
    return {
      message: 'Update the routing helper before applying routes.',
      action: 'Open helper update'
    };
  }
  return {
    message: 'Set up or start the host routing service before applying routes.',
    action: 'Open service setup'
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

const GATEWAY_FIELDS: Record<string, GatewayField[]> = {
  'pangolin': [
    {
      name: 'endpoint',
      label: 'Pangolin server URL',
      hint: 'The HTTPS URL used by your organization, without a login path.',
      required: true,
      kind: 'text',
      placeholder: 'https://pangolin.company.example'
    }
  ],
  'fortinet': [
    {
      name: 'gateway',
      label: 'Gateway host name',
      hint: 'The SSL VPN gateway, without a scheme or a path.',
      required: true,
      kind: 'text',
      placeholder: 'vpn.company.example'
    },
    {
      name: 'port',
      label: 'Gateway port',
      hint: 'Usually 443.',
      required: false,
      kind: 'number',
      placeholder: '443'
    },
    {
      name: 'realm',
      label: 'Realm',
      hint: 'Only if your gateway uses one.',
      required: false,
      kind: 'text'
    },
    {
      name: 'sso_port',
      label: 'Single sign-on callback port',
      hint:
        'Defaults to 8020. Change it only when the gateway advertises another callback port.',
      required: true,
      kind: 'number',
      placeholder: '8020',
      defaultValue: '8020',
      authentication: ['saml']
    },
    {
      name: 'persistent_interval',
      label: 'Reconnect interval',
      hint:
        'Seconds between reconnect attempts. Use 0 to disable; the allowed range is 0 to 60 seconds.',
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
  return (GATEWAY_FIELDS[driver.kind] ?? []).filter(
    (field) =>
      !field.authentication ||
      (authentication !== undefined && field.authentication.includes(authentication))
  );
}

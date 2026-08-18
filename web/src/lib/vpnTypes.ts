// Presentation for the drivers the backend reports in GET /api/v1/drivers.
//
// Everything renderable arrives as data, so a backend that gains a driver is usable
// before the frontend is taught anything about it.
import type { AuthMethod, DriverInfo, VpnStatus, VpnSummary } from '$lib/api/types';

const AUTH_LABELS: Record<AuthMethod, string> = {
  password: 'Username and password',
  certificate: 'Certificate only',
  otp: 'Password and one-time code',
  saml: 'Single sign-on in your browser',
  oidc: 'Microsoft account in your browser'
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
 * Mirrors BROWSER_METHODS in `vpnhub/auth.py`: in both, the answer is a redirect the
 * gateway and the browser exchange between themselves, so the challenge carries no
 * field to render and there is nothing to submit. Treating only `saml` as such left
 * the Entra sign-in with an empty form and a Sign in button that posted no answer.
 */
const BROWSER_METHODS: ReadonlySet<AuthMethod> = new Set<AuthMethod>(['saml', 'oidc']);

export function isBrowserSignIn(method: AuthMethod): boolean {
  return BROWSER_METHODS.has(method);
}

/**
 * The statuses in which this connection's container is up.
 *
 * Start and Stop are one decision, and asking it as two narrower ones — "is it
 * connected" and "is it stopped" — left both enabled for everything in between: a
 * container waiting for a sign-in is neither. A failed connection keeps both, because
 * both are things an operator legitimately wants there: retry it, or tear down the
 * restart loop. A container VPN Hub did not start is never acted on at all.
 */
const RUNNING_STATUSES: ReadonlySet<VpnStatus> = new Set<VpnStatus>([
  'connected',
  'connecting',
  'auth_required',
  'degraded'
]);

export function canStart(vpn: VpnSummary): boolean {
  return vpn.status !== 'foreign' && !RUNNING_STATUSES.has(vpn.status);
}

export function canStop(vpn: VpnSummary): boolean {
  return vpn.status !== 'foreign' && vpn.status !== 'stopped';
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
}

const GATEWAY_FIELDS: Record<string, GatewayField[]> = {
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
      name: 'trusted_cert',
      label: 'Trusted certificate digest',
      hint:
        'Many corporate gateways are not in the public CA store. The first attempt ' +
        'prints the digest to trust; paste it here.',
      required: false,
      kind: 'text'
    },
    {
      name: 'sso_port',
      label: 'Single sign-on callback port',
      hint:
        'Required for single sign-on. The gateway dictates this port and redirects ' +
        'your browser to it; read it from the gateway rather than choosing one.',
      required: false,
      kind: 'number',
      placeholder: '8020'
    }
  ]
};

export function gatewayFields(driver: DriverInfo | undefined): GatewayField[] {
  if (!driver || driver.needs_profile) return [];
  return GATEWAY_FIELDS[driver.kind] ?? [];
}

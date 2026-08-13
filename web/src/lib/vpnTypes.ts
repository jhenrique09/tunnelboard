// Presentation for the tunnel types the backend reports in supported_vpn_types.
// An unknown type still renders and still selects, so a backend that gains one is
// usable before the frontend is taught its name.
const TYPE_LABELS: Record<string, string> = {
  openvpn: 'OpenVPN'
};

const TYPE_PROFILE_ACCEPT: Record<string, string> = {
  openvpn: '.ovpn,application/x-openvpn-profile'
};

export function typeLabel(value: string): string {
  return TYPE_LABELS[value] ?? value;
}

export function profileAccept(value: string): string {
  return TYPE_PROFILE_ACCEPT[value] ?? '';
}

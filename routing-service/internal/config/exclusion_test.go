// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withExclusions returns the Linux fixture (routed 10.20.0.0/24 and alias
// 10.20.0.8 through customer-a) with the given route_exclude_address value.
func withExclusions(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	replaced := strings.Replace(string(raw), `"stack": "gvisor"}]`, `"stack": "gvisor", "route_exclude_address": `+string(encoded)+`}]`, 1)
	if replaced == string(raw) {
		t.Fatal("fixture inbound was not found")
	}
	return []byte(replaced)
}

func TestTransportExclusionAcceptsPublicHosts(t *testing.T) {
	for _, value := range [][]string{
		{"203.0.113.10/32"},
		{"2001:db8::10/128"},
		{"203.0.113.10/32", "198.51.100.7/32", "2001:db8::10/128"},
	} {
		if _, err := Validate(withExclusions(t, value)); err != nil {
			t.Fatalf("%v rejected: %v", value, err)
		}
	}
}

func TestTransportExclusionIsOptional(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(raw); err != nil {
		t.Fatal(err)
	}
}

func TestTransportExclusionRejections(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  string
	}{
		{"empty-list", []string{}, "omitted when empty"},
		{"not-a-list", "203.0.113.10/32", "must be a list"},
		{"non-string", []any{1}, "must contain strings"},
		{"bare-address", []string{"203.0.113.10"}, "invalid host prefix"},
		{"ipv4-network", []string{"203.0.113.0/24"}, "only /32 and /128"},
		{"ipv4-short-prefix", []string{"203.0.113.10/31"}, "only /32 and /128"},
		{"ipv6-network", []string{"2001:db8::/64"}, "only /32 and /128"},
		{"ipv6-non-canonical", []string{"2001:0db8::10/128"}, "invalid host prefix"},
		{"ipv4-mapped-ipv6", []string{"::ffff:203.0.113.10/128"}, "only /32 and /128"},
		{"ipv6-zone", []string{"fe80::1%en0/128"}, "invalid host prefix"},
		{"unspecified-ipv4", []string{"0.0.0.0/32"}, "public unicast"},
		{"this-network", []string{"0.1.2.3/32"}, "public unicast"},
		{"loopback-ipv4", []string{"127.0.0.1/32"}, "public unicast"},
		{"loopback-ipv6", []string{"::1/128"}, "public unicast"},
		{"unspecified-ipv6", []string{"::/128"}, "public unicast"},
		{"private-10", []string{"10.1.2.3/32"}, "public unicast"},
		{"private-172", []string{"172.16.5.4/32"}, "public unicast"},
		{"private-192", []string{"192.168.1.1/32"}, "public unicast"},
		{"cgnat", []string{"100.64.0.1/32"}, "public unicast"},
		{"cgnat-upper", []string{"100.127.255.254/32"}, "public unicast"},
		{"link-local-ipv4", []string{"169.254.1.1/32"}, "public unicast"},
		{"link-local-ipv6", []string{"fe80::1/128"}, "public unicast"},
		{"multicast-ipv4", []string{"224.0.0.251/32"}, "public unicast"},
		{"multicast-ipv6", []string{"ff02::fb/128"}, "public unicast"},
		{"reserved-ipv4", []string{"240.0.0.1/32"}, "public unicast"},
		{"broadcast", []string{"255.255.255.255/32"}, "public unicast"},
		{"fakeip-ipv4", []string{"198.18.0.1/32"}, "public unicast"},
		{"fakeip-ipv4-upper", []string{"198.19.255.254/32"}, "public unicast"},
		{"fakeip-ipv6", []string{"fc00::1/128"}, "public unicast"},
		{"unique-local-ipv6", []string{"fd00::1/128"}, "public unicast"},
		{"ipv6-outside-global-unicast", []string{"64:ff9b::cb00:710a/128"}, "public unicast"},
		{"duplicate", []string{"203.0.113.10/32", "203.0.113.10/32"}, "duplicate"},
		{"routed-cidr", []string{"10.20.0.9/32"}, "public unicast"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := Validate(withExclusions(t, test.value))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected rejection containing %q, got %v", test.want, err)
			}
		})
	}
}

func TestTransportExclusionRejectsMoreThanTheLimit(t *testing.T) {
	values := make([]string, 0, MaxTransportExclusions+1)
	for index := 0; index <= MaxTransportExclusions; index++ {
		values = append(values, fmt.Sprintf("203.0.113.%d/32", index+1))
	}
	if _, err := Validate(withExclusions(t, values[:MaxTransportExclusions])); err != nil {
		t.Fatalf("limit itself rejected: %v", err)
	}
	_, err := Validate(withExclusions(t, values))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("limit was not enforced: %v", err)
	}
}

// A public address routed through a VPN, or used as an alias target, must never
// leave through the physical interface because it also belongs to a gateway.
func TestTransportExclusionRejectsPublicRoutedDestinations(t *testing.T) {
	raw := withExclusions(t, []string{"203.0.113.10/32"})
	routed := strings.Replace(string(raw), `"ip_cidr": ["10.20.0.0/24"]`, `"ip_cidr": ["10.20.0.0/24", "203.0.113.0/24"]`, 1)
	if _, err := Validate([]byte(routed)); err == nil || !strings.Contains(err.Error(), "routed VPN destination") {
		t.Fatalf("routed CIDR overlap was accepted: %v", err)
	}
	exact := strings.Replace(string(raw), `"ip_cidr": ["10.20.0.0/24"]`, `"ip_cidr": ["10.20.0.0/24", "203.0.113.10/32"]`, 1)
	if _, err := Validate([]byte(exact)); err == nil || !strings.Contains(err.Error(), "routed VPN destination") {
		t.Fatalf("routed host overlap was accepted: %v", err)
	}
	alias := strings.Replace(
		strings.Replace(string(raw), `"ip_cidr": ["10.20.0.0/24"]`, `"ip_cidr": ["10.20.0.0/24", "203.0.113.0/28"]`, 1),
		`"override_address": "10.20.0.8"`, `"override_address": "203.0.113.10"`, 1,
	)
	if _, err := Validate([]byte(alias)); err == nil {
		t.Fatal("alias target overlap was accepted")
	}
	ipv6 := strings.Replace(
		string(withExclusions(t, []string{"2001:db8::10/128"})),
		`"ip_cidr": ["10.20.0.0/24"]`, `"ip_cidr": ["10.20.0.0/24", "2001:db8::/64"]`, 1,
	)
	if _, err := Validate([]byte(ipv6)); err == nil || !strings.Contains(err.Error(), "routed VPN destination") {
		t.Fatalf("routed IPv6 overlap was accepted: %v", err)
	}
}

func TestTransportExclusionOwnershipChecksAliasTargets(t *testing.T) {
	address := netip.MustParseAddr("203.0.113.10")
	routed := routedDestinations{overrides: []netip.Addr{address}}
	err := validateExclusionOwnership([]netip.Prefix{netip.PrefixFrom(address, 32)}, routed)
	if err == nil || !strings.Contains(err.Error(), "local alias") {
		t.Fatalf("alias target overlap was accepted: %v", err)
	}
}

func TestTransportExclusionRejectsTheTUNRange(t *testing.T) {
	raw := withExclusions(t, []string{"203.0.113.10/32"})
	public := strings.Replace(string(raw), `"address": ["172.19.0.1/30"]`, `"address": ["203.0.113.9/30"]`, 1)
	if _, err := Validate([]byte(public)); err == nil || !strings.Contains(err.Error(), "TUN address range") {
		t.Fatalf("TUN range overlap was accepted: %v", err)
	}
}

func TestExcludableAddressTable(t *testing.T) {
	for _, text := range []string{"203.0.113.10", "198.51.100.1", "8.8.8.8", "2001:db8::1", "2606:4700::1111"} {
		if !ExcludableAddress(netip.MustParseAddr(text)) {
			t.Fatalf("%s should be excludable", text)
		}
	}
	for _, text := range []string{"100.64.0.0", "198.18.0.0", "fc00::", "fc00:0:3fff::1", "::ffff:203.0.113.10"} {
		if ExcludableAddress(netip.MustParseAddr(text)) {
			t.Fatalf("%s should not be excludable", text)
		}
	}
}

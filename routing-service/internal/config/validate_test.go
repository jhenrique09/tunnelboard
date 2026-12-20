// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConformanceCorpus(t *testing.T) {
	for _, accepted := range corpusFiles(t, "accepted") {
		t.Run("accept/"+filepath.Base(accepted), func(t *testing.T) {
			raw, err := os.ReadFile(accepted)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := Validate(raw)
			if err != nil {
				t.Fatalf("fixture rejected: %v", err)
			}
			if len(metadata.SHA256) != 64 || metadata.TUNAddress == "" || metadata.ResolverAddress == "" || metadata.Controller == "" {
				t.Fatalf("incomplete metadata: %#v", metadata)
			}
			if metadata.TUNAddress != "172.19.0.1" {
				t.Fatalf("unexpected TUN address: %s", metadata.TUNAddress)
			}
			if metadata.ResolverAddress != "172.19.0.2" {
				t.Fatalf("unexpected virtual DNS endpoint: %s", metadata.ResolverAddress)
			}
		})
	}
	for _, rejected := range corpusFiles(t, "rejected") {
		t.Run("reject/"+filepath.Base(rejected), func(t *testing.T) {
			raw, err := os.ReadFile(rejected)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Validate(raw); err == nil {
				t.Fatal("fixture was accepted")
			}
		})
	}
}

func corpusFiles(t *testing.T, kind string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "conformance", kind, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("could not load %s corpus: %v", kind, err)
	}
	return files
}

func TestValidationRejectsTrailingJSON(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(append(raw, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
}

func TestValidationReturnsStableErrorCode(t *testing.T) {
	_, err := Validate([]byte(`{"unexpected":true}`))
	validation, ok := err.(*ValidationError)
	if !ok || validation.Code != "invalid_config" || !strings.Contains(validation.Message, "unsupported fields") {
		t.Fatalf("unexpected error: %#v", err)
	}
}

func TestValidationRequiresASeparateVirtualDNSEndpoint(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "172.19.0.1/30", "172.19.0.1/32", 1))
	if _, err := Validate(raw); err == nil || !strings.Contains(err.Error(), "no DNS endpoint") {
		t.Fatalf("unexpected validation result: %v", err)
	}
}

func TestResolverDomainsExcludePublicBootstrapRules(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(
		string(raw),
		`"rules": [{"action": "route", "server": "dns-public"}]`,
		`"rules": [{"domain": ["gateway.example"], "action": "route", "server": "dns-public"}, {"action": "route", "server": "dns-public"}]`,
		1,
	))
	metadata, err := Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata.ResolverDomains) != 0 {
		t.Fatalf("public bootstrap rules entered resolver policy: %#v", metadata.ResolverDomains)
	}
}

func TestResolverDomainsIncludeTunnelDNSRules(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata.ResolverDomains) != 1 || metadata.ResolverDomains[0] != "internal.example" {
		t.Fatalf("unexpected tunnel resolver domains: %#v", metadata.ResolverDomains)
	}
}

func TestResolverDomainsIncludeStandaloneLocalAliases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(
		string(raw),
		`"rules": [{"action": "route", "server": "dns-public"}]`,
		`"rules": [{"domain": ["database.internal"], "action": "route", "server": "dns-vpn-domains"}, {"action": "route", "server": "dns-public"}]`,
		1,
	))
	raw = []byte(strings.Replace(
		string(raw),
		`"servers": [{"path": "/dns-query", "server": "1.1.1.1", "server_port": 443, "tag": "dns-public", "type": "https"}]`,
		`"servers": [{"path": "/dns-query", "server": "1.1.1.1", "server_port": 443, "tag": "dns-public", "type": "https"}, {"type": "fakeip", "tag": "dns-vpn-domains", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}]`,
		1,
	))
	metadata, err := Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata.ResolverDomains) != 1 || metadata.ResolverDomains[0] != "database.internal" {
		t.Fatalf("local alias did not enter resolver policy: %#v", metadata.ResolverDomains)
	}
}

func TestSOCKSTransportValidation(t *testing.T) {
	cases := []struct {
		name     string
		fields   string
		accepted bool
	}{
		{"legacy-tcp", `"network":"tcp"`, true},
		{"uot-v2", `"udp_over_tcp":{"enabled":true,"version":2}`, true},
		{"native-udp", `"network":"udp"`, false},
		{"implicit-native-udp", "", false},
		{"uot-boolean", `"udp_over_tcp":true`, false},
		{"uot-null", `"udp_over_tcp":null`, false},
		{"uot-disabled", `"udp_over_tcp":{"enabled":false,"version":2}`, false},
		{"uot-v1", `"udp_over_tcp":{"enabled":true,"version":1}`, false},
		{"uot-version-missing", `"udp_over_tcp":{"enabled":true}`, false},
		{"uot-version-string", `"udp_over_tcp":{"enabled":true,"version":"2"}`, false},
		{"uot-unknown-option", `"udp_over_tcp":{"enabled":true,"version":2,"extra":true}`, false},
		{"uot-network", `"network":"tcp","udp_over_tcp":{"enabled":true,"version":2}`, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fields := ""
			if test.fields != "" {
				fields = "," + test.fields
			}
			raw := `[{"type":"direct","tag":"direct"},{"type":"socks","tag":"customer-a","server":"127.0.0.1","server_port":1081,"version":"5"` + fields + `}]`
			decoder := json.NewDecoder(strings.NewReader(raw))
			decoder.UseNumber()
			var outbounds any
			if err := decoder.Decode(&outbounds); err != nil {
				t.Fatal(err)
			}
			_, err := validateOutbounds(outbounds)
			if (err == nil) != test.accepted {
				t.Fatalf("accepted=%v, error=%v", test.accepted, err)
			}
		})
	}
}

func TestValidationDescribesParkableSelectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-unavailable-page.json"))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.UnavailablePage != "127.0.0.1:9091" {
		t.Fatalf("unexpected page address: %q", metadata.UnavailablePage)
	}
	if metadata.Selectors["vpn-customer-a"] != "socks-customer-a" || metadata.Selectors["vpn-customer-b"] != "socks-customer-b" || len(metadata.Selectors) != 2 {
		t.Fatalf("unexpected selectors: %#v", metadata.Selectors)
	}
	first := metadata.Destinations["vpn-customer-a"]
	for _, name := range []string{"internal.example.org", "Internal.Example.Org.", "web.apps.example.org", "database.customer-a.example"} {
		if !first.ContainsDomain(name) {
			t.Fatalf("%s is not routed through customer-a", name)
		}
	}
	for _, name := range []string{"apps.example.org", "portal.example.net", "example.org", ""} {
		if first.ContainsDomain(name) {
			t.Fatalf("%q must not be routed through customer-a", name)
		}
	}
	if !first.ContainsAddress(netip.MustParseAddr("10.20.30.40")) || first.ContainsAddress(netip.MustParseAddr("10.30.0.1")) {
		t.Fatal("customer-a addresses are wrong")
	}
	second := metadata.Destinations["vpn-customer-b"]
	if !second.ContainsDomain("portal.example.net") || !second.ContainsAddress(netip.MustParseAddr("10.30.4.5")) || second.ContainsAddress(netip.MustParseAddr("10.20.0.1")) {
		t.Fatal("customer-b destinations are wrong")
	}
}

func TestValidationWithoutSelectorsHasNoPage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := Validate(raw)
	if err != nil || metadata.UnavailablePage != "" || metadata.Selectors != nil {
		t.Fatalf("unexpected metadata: %#v, %v", metadata, err)
	}
}

func TestDuplicateMembersAreRejectedAtEveryDepth(t *testing.T) {
	for _, document := range []string{
		`{"log": {}, "log": {}}`,
		`{"a": {"b": [{"c": 1, "C": 2}]}}`,
		`[{"x": [1, {"y": 1, "y": 2}]}]`,
	} {
		if err := rejectDuplicateKeys([]byte(document)); !errors.Is(err, errDuplicateKey) {
			t.Fatalf("duplicate accepted in %s: %v", document, err)
		}
	}
	if err := rejectDuplicateKeys([]byte(`{"a": {"b": 1}, "c": [{"b": 1}, {"b": 2}], "d": "b"}`)); err != nil {
		t.Fatalf("distinct members rejected: %v", err)
	}
}

func TestTheControllerSecretIsValidatedAndNeverReported(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-controller-secret.json"))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.ControllerSecret != "Q2xhc2gtc2VjcmV0LWZvci10ZXN0cw_-~" {
		t.Fatalf("unexpected secret: %q", metadata.ControllerSecret)
	}
	encoded, err := json.Marshal(metadata)
	if err != nil || strings.Contains(string(encoded), metadata.ControllerSecret) {
		t.Fatalf("the secret leaked into reported metadata: %s %v", encoded, err)
	}
	base, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	if metadata, err := Validate(base); err != nil || metadata.ControllerSecret != "" {
		t.Fatalf("a configuration without a secret must keep validating: %#v %v", metadata, err)
	}
	for _, secret := range []string{"\x7f", "tab\there", "é"} {
		if validControllerSecret(secret) {
			t.Fatalf("secret %q accepted", secret)
		}
	}
}

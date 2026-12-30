// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package platform

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/service"
)

type fakeWindowsDNSRunner struct {
	requests []windowsDNSRequest
	results  map[string]windowsDNSResult
	errors   map[string]error
}

func TestWindowsDNSUsesOwnedNRPTRulesAndTheTunnelInterface(t *testing.T) {
	if !strings.Contains(windowsDNSScript, "Set-DnsClientServerAddress -InterfaceIndex") {
		t.Fatal("Windows resolver does not configure DNS through the resolved tunnel interface")
	}
	if !strings.Contains(windowsDNSScript, "$attempts = if ($wait) { 50 } else { 1 }") || !strings.Contains(windowsDNSScript, "Start-Sleep -Milliseconds 100") {
		t.Fatal("Windows resolver does not wait for DNS Client to register the tunnel interface")
	}
	if strings.Contains(windowsDNSScript, "Add-DnsClientNrptRule") || strings.Contains(windowsDNSScript, "Remove-DnsClientNrptRule") {
		t.Fatal("Windows resolver still depends on the failing NRPT WMI mutation methods")
	}
	for _, expected := range []string{"Dnscache\\Parameters\\DnsPolicyConfig", "GenericDNSServers", "ConfigOptions", "MultiString", "$offset += 50"} {
		if !strings.Contains(windowsDNSScript, expected) {
			t.Fatalf("Windows resolver registry rules omit %s", expected)
		}
	}
	if !strings.Contains(windowsDNSScript, "Assert-ServiceIdentity") || !strings.Contains(windowsDNSScript, "S-1-5-18") {
		t.Fatal("Windows resolver mutations do not verify the routing service identity")
	}
	if !strings.Contains(windowsDNSScript, "Get-RequestedDomains") || !strings.Contains(windowsDNSScript, "$null -ne $_") {
		t.Fatal("Windows resolver does not normalize an omitted domain list")
	}
	for marker, expected := range map[string]string{
		"remove_rules":    "remove TunnelBoard NRPT rules",
		"reset_interface": "reset the tunnel interface",
		"wait_interface":  "inspect the tunnel interface",
		"set_interface":   "configure the tunnel interface",
		"write_rules":     "write TunnelBoard NRPT rules",
		"verify_rules":    "verify TunnelBoard NRPT rules",
		"clear_cache":     "clear its cache",
	} {
		err := windowsDNSOperationError("TUNNELBOARD_DNS_OPERATION_FAILED:" + marker + ":native_error")
		if !strings.Contains(err.Error(), expected) {
			t.Fatalf("unexpected %s diagnostic: %v", marker, err)
		}
	}
	if err := windowsDNSOperationError("TUNNELBOARD_DNS_OPERATION_FAILED:write_rules:access_denied"); !errors.Is(err, errWindowsNRPTAccessDenied) {
		t.Fatalf("NRPT access denial was not classified: %v", err)
	}
	if err := windowsDNSOperationError("TUNNELBOARD_DNS_SERVICE_IDENTITY_INVALID"); !errors.Is(err, errWindowsDNSServiceIdentity) {
		t.Fatalf("routing service identity failure was not classified: %v", err)
	}
	if !strings.Contains(windowsDNSScript, "0x80041003") || !strings.Contains(windowsDNSScript, "PermissionDenied") {
		t.Fatal("WMI access denial is not classified from its native error metadata")
	}
	detailed := windowsDNSOperationError("TUNNELBOARD_DNS_OPERATION_FAILED:write_rules:native_error:InvokeMethodOnNull,Microsoft.PowerShell.Commands.ForEachObjectCommand")
	if !strings.Contains(detailed.Error(), "InvokeMethodOnNull") {
		t.Fatalf("safe Windows DNS failure detail was discarded: %v", detailed)
	}
	if !strings.Contains(windowsDNSScript, "if (-not (Wait-EffectiveConfiguration))") || !strings.Contains(windowsDNSScript, "-notmatch '^WIN32 9572\\b'") {
		t.Fatal("Windows resolver does not wait for the DNS client to read a complete NRPT rule")
	}
	corrupted := windowsDNSOperationError("TUNNELBOARD_DNS_OPERATION_FAILED:verify_rules:native_error:WIN32_9572,Get-DnsClientNrptPolicy")
	if !strings.Contains(corrupted.Error(), "WIN32_9572") {
		t.Fatalf("Windows DNS error code was discarded: %v", corrupted)
	}
	unsafe := windowsDNSOperationError("TUNNELBOARD_DNS_OPERATION_FAILED:write_rules:native_error:path=C:\\sensitive")
	if strings.Contains(unsafe.Error(), "sensitive") {
		t.Fatalf("unsafe Windows DNS failure detail was exposed: %v", unsafe)
	}
}

func TestWindowsClearForgetsTheDNSServerOfARemovedAdapter(t *testing.T) {
	_, clear, found := strings.Cut(windowsDNSScript, "'clear' {")
	if !found {
		t.Fatal("Windows resolver has no clear action")
	}
	clear, _, _ = strings.Cut(clear, "'apply' {")
	forget := strings.Index(clear, "Clear-RemovedInterfaceDNS")
	if forget < 0 || forget > strings.Index(clear, "Clear-DnsClientCache") {
		t.Fatal("clear does not forget the removed adapter's DNS server before flushing the cache")
	}
	for _, expected := range []string{
		`Services\Tcpip\Parameters\Interfaces'`,
		"GetValue('NameServer') -eq $request.resolver_address",
	} {
		if !strings.Contains(windowsDNSScript, expected) {
			t.Fatalf("removed-adapter cleanup omits %s", expected)
		}
	}
}

func TestWindowsDNSRequestPreservesAnEmptyDomainList(t *testing.T) {
	raw, err := json.Marshal(windowsDNSRequest{Action: "apply", Domains: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"domains":[]`) {
		t.Fatalf("empty Windows resolver domains were omitted: %s", raw)
	}
}

func TestWindowsResolverReportsDelayedInterfaceRegistration(t *testing.T) {
	runner := &fakeWindowsDNSRunner{
		results: map[string]windowsDNSResult{},
		errors:  map[string]error{"apply": errWindowsDNSInterfaceUnavailable},
	}
	resolver := newWindowsResolver(runner)

	err := resolver.Apply(windowsMetadata())
	var resolverError *service.ResolverError
	if !errors.As(err, &resolverError) || resolverError.Code != "resolver_unavailable" || !strings.Contains(resolverError.Message, "register") {
		t.Fatalf("unexpected interface registration failure: %#v", err)
	}
}

func (runner *fakeWindowsDNSRunner) Run(request windowsDNSRequest) (windowsDNSResult, error) {
	runner.requests = append(runner.requests, request)
	if err := runner.errors[request.Action]; err != nil {
		return windowsDNSResult{}, err
	}
	return runner.results[request.Action], nil
}

func windowsMetadata() serviceconfig.Metadata {
	return serviceconfig.Metadata{
		ResolverDomains: []string{"internal.example"},
		ResolverAddress: "172.19.0.2",
		InterfaceName:   "tunnelboard0",
	}
}

func TestWindowsResolverAppliesChecksAndClearsOwnedDNSState(t *testing.T) {
	runner := &fakeWindowsDNSRunner{results: map[string]windowsDNSResult{
		"apply":  {PolicyState: "available", Ready: true},
		"status": {PolicyState: "available", Ready: true},
		"clear":  {PolicyState: "available"},
	}}
	resolver := newWindowsResolver(runner)
	metadata := windowsMetadata()

	if err := resolver.Apply(metadata); err != nil {
		t.Fatal(err)
	}
	if !resolver.Ready(metadata) {
		t.Fatal("applied Windows resolver was not ready")
	}
	if err := resolver.Clear(); err != nil {
		t.Fatal(err)
	}

	if len(runner.requests) != 3 {
		t.Fatalf("unexpected requests: %#v", runner.requests)
	}
	apply := runner.requests[0]
	if apply.Action != "apply" || apply.InterfaceName != "tunnelboard0" || apply.ResolverAddress != "172.19.0.2" || len(apply.Domains) != 1 {
		t.Fatalf("unexpected apply request: %#v", apply)
	}
	clear := runner.requests[2]
	if clear.Action != "clear" || clear.ResolverAddress != "172.19.0.2" {
		t.Fatalf("owned resolver state was not identified during cleanup: %#v", clear)
	}
}

func TestWindowsResolverChecksDNSCapabilityBeforeDomainsAreConfigured(t *testing.T) {
	runner := &fakeWindowsDNSRunner{results: map[string]windowsDNSResult{
		"apply":  {PolicyState: "available", Ready: true},
		"status": {PolicyState: "available", Ready: true},
		"clear":  {PolicyState: "available"},
	}}
	resolver := newWindowsResolver(runner)
	metadata := windowsMetadata()
	metadata.ResolverDomains = nil

	if err := resolver.Apply(metadata); err != nil {
		t.Fatal(err)
	}
	if !resolver.Ready(metadata) {
		t.Fatal("Windows DNS capability was not checked before aliases were configured")
	}
	if err := resolver.Clear(); err != nil {
		t.Fatal(err)
	}
	if len(runner.requests) != 3 || runner.requests[0].Action != "apply" || runner.requests[1].Action != "status" || runner.requests[2].Action != "clear" {
		t.Fatalf("Windows DNS capability lifecycle was not exercised: %#v", runner.requests)
	}
}

func TestWindowsResolverReportsPolicyFailureWithoutPretendingToBeReady(t *testing.T) {
	runner := &fakeWindowsDNSRunner{
		results: map[string]windowsDNSResult{},
		errors:  map[string]error{"apply": errWindowsNRPTPolicy},
	}
	resolver := newWindowsResolver(runner)

	err := resolver.Apply(windowsMetadata())
	var policyError *service.ResolverError
	if !errors.As(err, &policyError) || policyError.Code != "resolver_policy" {
		t.Fatalf("unexpected policy failure: %#v", err)
	}
	if resolver.Ready(windowsMetadata()) {
		t.Fatal("failed Windows policy was reported ready")
	}
	if err := resolver.Clear(); err != nil {
		t.Fatal(err)
	}
	if len(runner.requests) != 2 || runner.requests[1].Action != "clear" || runner.requests[1].InterfaceName != "tunnelboard0" {
		t.Fatalf("partial resolver application was not cleaned: %#v", runner.requests)
	}
}

func TestWindowsResolverKeepsNRPTAccessDenialSeparateFromPolicy(t *testing.T) {
	runner := &fakeWindowsDNSRunner{
		results: map[string]windowsDNSResult{},
		errors:  map[string]error{"apply": errWindowsNRPTAccessDenied},
	}
	resolver := newWindowsResolver(runner)

	err := resolver.Apply(windowsMetadata())
	var permissionError *service.ResolverError
	if !errors.As(err, &permissionError) || permissionError.Code != "resolver_permission" || !strings.Contains(permissionError.Message, "denied") {
		t.Fatalf("unexpected NRPT access failure: %#v", err)
	}
}

func TestWindowsResolverReportsInvalidServiceIdentityAsPermissionFailure(t *testing.T) {
	runner := &fakeWindowsDNSRunner{
		results: map[string]windowsDNSResult{},
		errors:  map[string]error{"apply": errWindowsDNSServiceIdentity},
	}
	resolver := newWindowsResolver(runner)

	err := resolver.Apply(windowsMetadata())
	var permissionError *service.ResolverError
	if !errors.As(err, &permissionError) || permissionError.Code != "resolver_permission" || !strings.Contains(permissionError.Remediation, "repair") {
		t.Fatalf("unexpected routing service identity failure: %#v", err)
	}
}

func TestWindowsResolverDoesNotTouchDNSBeforeManagingState(t *testing.T) {
	runner := &fakeWindowsDNSRunner{results: map[string]windowsDNSResult{}}
	resolver := newWindowsResolver(runner)

	if err := resolver.Clear(); err != nil {
		t.Fatal(err)
	}
	if len(runner.requests) != 0 {
		t.Fatalf("fresh resolver changed Windows DNS state: %#v", runner.requests)
	}
}

func TestWindowsResolverExposesReadOnlyPolicyAvailability(t *testing.T) {
	runner := &fakeWindowsDNSRunner{results: map[string]windowsDNSResult{
		"probe": {PolicyState: "blocked"},
	}}
	resolver := newWindowsResolver(runner)

	if state := resolver.PolicyState(); state != "blocked" {
		t.Fatalf("unexpected policy state: %s", state)
	}
	if len(runner.requests) != 1 || runner.requests[0].Action != "probe" {
		t.Fatalf("policy inspection was not read-only: %#v", runner.requests)
	}
}

func TestWindowsDNSPolicyProbeUsesTheNativeReadOnlySurface(t *testing.T) {
	result, err := (powershellDNSRunner{}).Run(windowsDNSRequest{Action: "probe"})
	if err != nil {
		t.Fatal(err)
	}
	if result.PolicyState != "available" && result.PolicyState != "blocked" && result.PolicyState != "unavailable" {
		t.Fatalf("unexpected policy state: %s", result.PolicyState)
	}
}

func TestWindowsResolverClearsRulesLeftByAnEarlierDaemon(t *testing.T) {
	runner := &fakeWindowsDNSRunner{results: map[string]windowsDNSResult{}}
	resolver := newWindowsResolver(runner)
	if err := resolver.ClearStale(windowsMetadata()); err != nil {
		t.Fatal(err)
	}
	if len(runner.requests) != 1 || runner.requests[0].Action != "clear" || runner.requests[0].InterfaceName != "tunnelboard0" || runner.requests[0].ResolverAddress != "172.19.0.2" || runner.requests[0].Uninstall {
		t.Fatalf("stale rules were not cleared: %#v", runner.requests)
	}
	var _ service.StaleResolver = resolver
}

func TestWindowsUninstallClearsRulesAsAnAdministrator(t *testing.T) {
	runner := &fakeWindowsDNSRunner{results: map[string]windowsDNSResult{}}
	if err := clearForUninstall(runner); err != nil {
		t.Fatal(err)
	}
	if len(runner.requests) != 1 || runner.requests[0].Action != "clear" || !runner.requests[0].Uninstall {
		t.Fatalf("uninstall did not clear owned rules: %#v", runner.requests)
	}
	if !strings.Contains(windowsDNSScript, "Assert-ServiceIdentity ([bool]$request.uninstall)") || !strings.Contains(windowsDNSScript, "Assert-ServiceIdentity $false") {
		t.Fatal("only the uninstall clear may run as an elevated administrator")
	}
	if !strings.Contains(windowsDNSScript, "WindowsBuiltInRole]::Administrator") {
		t.Fatal("the uninstall clear does not check administrator membership")
	}
}

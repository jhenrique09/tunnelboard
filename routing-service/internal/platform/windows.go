// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/service"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsPipe = `\\.\pipe\TunnelBoardRoutingService`

func init() {
	// Resolve the system directory from Windows rather than assuming C:\Windows.
	if directory, err := windows.GetSystemDirectory(); err == nil && filepath.IsAbs(directory) {
		install.WindowsSystemDirectory = directory
	}
}

func windowsPowerShell() string {
	return install.WindowsTool(`WindowsPowerShell\v1.0\powershell.exe`)
}

const windowsDNSScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$ownedDisplayName = 'TunnelBoard Routing Service'
$ownedComment = 'Managed by TunnelBoard Routing Service'
$domainPolicyPath = 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig'
$localPolicyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$interfacesPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'

function Get-PolicyState {
    if (-not (Get-Command Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue) -or
        -not (Get-Command Set-DnsClientServerAddress -ErrorAction SilentlyContinue)) {
        return 'unavailable'
    }
    if (Test-Path -LiteralPath $domainPolicyPath) {
        return 'blocked'
    }
    return 'available'
}

function Assert-ServiceIdentity([bool]$allowAdministrator) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($null -ne $identity.User -and $identity.User.Value -eq 'S-1-5-18') {
        return
    }
    if ($allowAdministrator -and ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        return
    }
    throw 'TUNNELBOARD_DNS_SERVICE_IDENTITY_INVALID'
}

function Get-RequestedDomains {
    return @($request.domains | Where-Object { $null -ne $_ })
}

function Get-FailureCode($record) {
    $identifier = [string]$record.FullyQualifiedErrorId
    $category = [string]$record.CategoryInfo.Category
    if ($identifier -match 'WIN32 5|0x80041003' -or $category -eq 'PermissionDenied') {
        return 'access_denied'
    }
    if ($identifier -match 'WIN32 87') {
        return 'invalid_parameter'
    }
    if ($identifier -match 'WIN32 183') {
        return 'already_exists'
    }
    return 'native_error'
}

function Get-FailureDetail($record) {
    $identifier = ([string]$record.FullyQualifiedErrorId) -replace '^WIN32 ', 'WIN32_'
    if ($identifier -match '^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)?$') {
        return $identifier
    }
    return 'unavailable'
}

function Get-OwnedRules {
    if (-not (Test-Path -LiteralPath $localPolicyPath)) {
        return @()
    }
    return @(Get-ChildItem -LiteralPath $localPolicyPath -ErrorAction Stop | Where-Object {
        $_.GetValue('DisplayName') -eq $ownedDisplayName -and $_.GetValue('Comment') -eq $ownedComment
    })
}

function Remove-OwnedRules {
    foreach ($rule in @(Get-OwnedRules)) {
        Remove-Item -LiteralPath $rule.PSPath -Recurse -Force -ErrorAction Stop
    }
}

function Add-OwnedRules {
    $domains = @(Get-RequestedDomains)
    if ($domains.Count -eq 0) {
        return
    }
    New-Item -Path $localPolicyPath -Force -ErrorAction Stop | Out-Null
    for ($offset = 0; $offset -lt $domains.Count; $offset += 50) {
        $last = [Math]::Min($offset + 49, $domains.Count - 1)
        $namespaces = [string[]]@($domains[$offset..$last] | ForEach-Object { '.' + $_.Trim('.') })
        $ruleName = '{' + [Guid]::NewGuid().ToString() + '}'
        $rulePath = Join-Path $localPolicyPath $ruleName
        New-Item -Path $rulePath -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -LiteralPath $rulePath -Name 'DisplayName' -PropertyType String -Value $ownedDisplayName -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -LiteralPath $rulePath -Name 'Comment' -PropertyType String -Value $ownedComment -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -LiteralPath $rulePath -Name 'Version' -PropertyType DWord -Value 1 -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -LiteralPath $rulePath -Name 'Name' -PropertyType MultiString -Value $namespaces -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -LiteralPath $rulePath -Name 'GenericDNSServers' -PropertyType String -Value $request.resolver_address -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -LiteralPath $rulePath -Name 'ConfigOptions' -PropertyType DWord -Value 8 -Force -ErrorAction Stop | Out-Null
    }
}

function Find-InterfaceDNS([bool]$wait) {
    if (-not $request.interface_name) {
        return $null
    }
    $attempts = if ($wait) { 50 } else { 1 }
    for ($attempt = 0; $attempt -lt $attempts; $attempt++) {
        $configuration = Get-DnsClientServerAddress -InterfaceAlias $request.interface_name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $configuration) {
            return $configuration
        }
        if ($wait) {
            Start-Sleep -Milliseconds 100
        }
    }
    return $null
}

# sing-box removes its adapter when it stops, before the rules are cleared, but Windows
# can keep the TCP/IP settings of a removed adapter. Other VPN clients read the DNS
# servers of every interface listed there and would keep using the stopped tunnel's
# resolver. The address belongs to the tunnel's own subnet, so only its entry matches.
function Clear-RemovedInterfaceDNS {
    if (-not $request.resolver_address) {
        return
    }
    foreach ($interface in @(Get-ChildItem -LiteralPath $interfacesPath -ErrorAction SilentlyContinue)) {
        if ([string]$interface.GetValue('NameServer') -eq $request.resolver_address) {
            Set-ItemProperty -LiteralPath $interface.PSPath -Name 'NameServer' -Value '' -ErrorAction SilentlyContinue
        }
    }
}

function Test-InterfaceDNS {
    if (-not $request.resolver_address) {
        return $false
    }
    $configuration = Find-InterfaceDNS $false
    return $null -ne $configuration -and @($configuration.ServerAddresses) -contains $request.resolver_address
}

function Test-EffectiveRules {
    foreach ($domain in @(Get-RequestedDomains)) {
        $namespace = '.' + $domain.Trim('.')
        $effective = @(Get-DnsClientNrptPolicy -Effective -Namespace $namespace -ErrorAction Stop)
        $matches = @($effective | Where-Object { @($_.NameServers) -contains $request.resolver_address })
        if ($matches.Count -eq 0) {
            return $false
        }
    }
    return $true
}

# The DNS client reloads its policy table while the values of a rule are still being
# written. Until it reads the finished rule it reports a corrupted table (WIN32 9572)
# or a policy without the rule, so neither answer is final at first.
function Wait-EffectiveConfiguration {
    for ($attempt = 0; $attempt -lt 25; $attempt++) {
        if ($attempt -gt 0) {
            Start-Sleep -Milliseconds 200
        }
        $failure = $null
        try {
            if ((Test-InterfaceDNS) -and (Test-EffectiveRules)) {
                return $true
            }
        } catch {
            if ([string]$_.FullyQualifiedErrorId -notmatch '^WIN32 9572\b') {
                throw
            }
            $failure = $_
        }
    }
    if ($null -ne $failure) {
        throw $failure
    }
    return $false
}

$operation = 'probe'
try {
    $policyState = Get-PolicyState
    switch ($request.action) {
        'probe' {
        }
        'clear' {
            Assert-ServiceIdentity ([bool]$request.uninstall)
            $operation = 'remove_rules'
            Remove-OwnedRules
            $operation = 'reset_interface'
            $configuration = Find-InterfaceDNS $false
            if ($null -ne $configuration -and @($configuration.ServerAddresses) -contains $request.resolver_address) {
                Set-DnsClientServerAddress -InterfaceIndex $configuration.InterfaceIndex -ResetServerAddresses -ErrorAction Stop
            }
            Clear-RemovedInterfaceDNS
            $operation = 'clear_cache'
            Clear-DnsClientCache -ErrorAction Stop
        }
        'apply' {
            Assert-ServiceIdentity $false
            if (@(Get-RequestedDomains).Count -gt 0 -and $policyState -ne 'available') {
                throw 'TUNNELBOARD_NRPT_POLICY_BLOCKED'
            }
            $operation = 'remove_rules'
            Remove-OwnedRules
            $operation = 'wait_interface'
            $configuration = Find-InterfaceDNS $true
            if ($null -eq $configuration) {
                throw 'TUNNELBOARD_DNS_INTERFACE_UNAVAILABLE'
            }
            $operation = 'set_interface'
            Set-DnsClientServerAddress -InterfaceIndex $configuration.InterfaceIndex -ServerAddresses @($request.resolver_address) -ErrorAction Stop
            $operation = 'write_rules'
            Add-OwnedRules
            $operation = 'verify_rules'
            if (-not (Wait-EffectiveConfiguration)) {
                throw 'TUNNELBOARD_NRPT_POLICY_BLOCKED'
            }
            $operation = 'clear_cache'
            Clear-DnsClientCache -ErrorAction Stop
        }
        'status' {
        }
        default {
            throw 'TUNNELBOARD_DNS_INVALID_ACTION'
        }
    }
    $operation = 'verify_rules'
    $ready = (Test-InterfaceDNS) -and (Test-EffectiveRules)
    [pscustomobject]@{
        policy_state = $policyState
        ready = $ready
    } | ConvertTo-Json -Compress
} catch {
    if ($_.Exception.Message -eq 'TUNNELBOARD_NRPT_POLICY_BLOCKED') {
        [Console]::Error.Write('TUNNELBOARD_NRPT_POLICY_BLOCKED')
    } elseif ($_.Exception.Message -eq 'TUNNELBOARD_DNS_INTERFACE_UNAVAILABLE') {
        [Console]::Error.Write('TUNNELBOARD_DNS_INTERFACE_UNAVAILABLE')
    } elseif ($_.Exception.Message -eq 'TUNNELBOARD_DNS_SERVICE_IDENTITY_INVALID') {
        [Console]::Error.Write('TUNNELBOARD_DNS_SERVICE_IDENTITY_INVALID')
    } else {
        [Console]::Error.Write('TUNNELBOARD_DNS_OPERATION_FAILED:' + $operation + ':' + (Get-FailureCode $_) + ':' + (Get-FailureDetail $_))
    }
    exit 1
}`

// windowsDirectory resolves one machine-wide root that privileged artefacts are
// written to. It deliberately never reads the environment: the installer runs
// elevated from an unprivileged caller, so an inherited %ProgramFiles% or
// %ProgramData% would let that caller choose where a LocalSystem service
// executable is installed from and which directory an uninstall deletes. The
// known-folder API answers from machine state that only an administrator can
// change; the system Windows directory supplies the volume if even that fails.
func windowsDirectory(folderID *windows.KNOWNFOLDERID, name, fallback string) string {
	if path, err := windows.KnownFolderPath(folderID, windows.KF_FLAG_DEFAULT); err == nil && filepath.IsAbs(path) {
		return path
	}
	if systemRoot, err := windows.GetSystemWindowsDirectory(); err == nil {
		if volume := filepath.VolumeName(systemRoot); volume != "" {
			return filepath.Join(volume+`\`, name)
		}
	}
	return fallback
}

func DefaultLayout() Layout {
	programFiles := windowsDirectory(windows.FOLDERID_ProgramFiles, "Program Files", `C:\Program Files`)
	programData := windowsDirectory(windows.FOLDERID_ProgramData, "ProgramData", `C:\ProgramData`)
	bin := filepath.Join(programFiles, "TunnelBoard", "RoutingService")
	root := filepath.Join(programData, "TunnelBoard", "RoutingService")
	logs := filepath.Join(programData, "TunnelBoard", "Logs")
	return Layout{
		ServiceExecutable: filepath.Join(bin, "tunnelboard-routing-service.exe"), SingBoxExecutable: filepath.Join(bin, "sing-box.exe"),
		Config: filepath.Join(root, "config.json"), State: filepath.Join(root, "state.json"), Runtime: filepath.Join(root, "runtime"),
		SingBoxLog: filepath.Join(logs, "sing-box.log"), ServiceLog: filepath.Join(logs, "routing-service.log"),
		Marker: filepath.Join(root, "installation.json"), Endpoint: windowsPipe,
	}
}

type windowsDNSRequest struct {
	Action          string   `json:"action"`
	InterfaceName   string   `json:"interface_name,omitempty"`
	ResolverAddress string   `json:"resolver_address,omitempty"`
	Domains         []string `json:"domains"`
	// Uninstall lets an elevated administrator, not only the service, remove
	// owned rules while the routing service is being removed.
	Uninstall bool `json:"uninstall,omitempty"`
}

type windowsDNSResult struct {
	PolicyState string `json:"policy_state"`
	Ready       bool   `json:"ready"`
}

type windowsDNSRunner interface {
	Run(windowsDNSRequest) (windowsDNSResult, error)
}

type powershellDNSRunner struct{}

var errWindowsNRPTPolicy = errors.New("Windows policy prevents local NRPT rules")
var errWindowsDNSInterfaceUnavailable = errors.New("the Windows DNS client did not register the tunnel interface in time")
var errWindowsNRPTAccessDenied = errors.New("Windows denied access to local NRPT rules")
var errWindowsDNSServiceIdentity = errors.New("the Windows DNS client helper is not running as the routing service")

func windowsDNSOperationError(stderr string) error {
	if strings.Contains(stderr, "TUNNELBOARD_NRPT_POLICY_BLOCKED") {
		return errWindowsNRPTPolicy
	}
	if strings.Contains(stderr, "TUNNELBOARD_DNS_INTERFACE_UNAVAILABLE") {
		return errWindowsDNSInterfaceUnavailable
	}
	if strings.Contains(stderr, "TUNNELBOARD_DNS_SERVICE_IDENTITY_INVALID") {
		return errWindowsDNSServiceIdentity
	}
	if strings.Contains(stderr, "TUNNELBOARD_DNS_OPERATION_FAILED:write_rules:access_denied") ||
		strings.Contains(stderr, "TUNNELBOARD_DNS_OPERATION_FAILED:add_rule:access_denied") {
		return errWindowsNRPTAccessDenied
	}
	operations := map[string]string{
		"remove_rules":    "the Windows DNS client could not remove TunnelBoard NRPT rules",
		"reset_interface": "the Windows DNS client could not reset the tunnel interface",
		"wait_interface":  "the Windows DNS client could not inspect the tunnel interface",
		"set_interface":   "the Windows DNS client could not configure the tunnel interface",
		"write_rules":     "the Windows DNS client could not write TunnelBoard NRPT rules",
		"verify_rules":    "the Windows DNS client could not verify TunnelBoard NRPT rules",
		"clear_cache":     "the Windows DNS client could not clear its cache",
		"probe":           "the Windows DNS client policy probe failed",
	}
	for operation, message := range operations {
		marker := "TUNNELBOARD_DNS_OPERATION_FAILED:" + operation + ":"
		if offset := strings.Index(stderr, marker); offset >= 0 {
			diagnostic := strings.TrimSpace(stderr[offset+len(marker):])
			if separator := strings.IndexAny(diagnostic, "\r\n "); separator >= 0 {
				diagnostic = diagnostic[:separator]
			}
			parts := strings.SplitN(diagnostic, ":", 2)
			code := parts[0]
			if code == "access_denied" || code == "invalid_parameter" || code == "already_exists" || code == "native_error" {
				if len(parts) == 2 && parts[1] != "unavailable" && safeWindowsDNSDetail(parts[1]) {
					return fmt.Errorf("%s (%s; %s)", message, code, parts[1])
				}
				return fmt.Errorf("%s (%s)", message, code)
			}
			return errors.New(message)
		}
	}
	return errors.New("the Windows DNS client operation failed")
}

func safeWindowsDNSDetail(value string) bool {
	if value == "" || len(value) > 160 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("_.,-", character) {
			continue
		}
		return false
	}
	return true
}

func (powershellDNSRunner) Run(request windowsDNSRequest) (windowsDNSResult, error) {
	raw, err := json.Marshal(request)
	if err != nil {
		return windowsDNSResult{}, err
	}
	command := exec.Command(
		windowsPowerShell(),
		"-NoLogo",
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		windowsDNSScript,
	)
	command.Stdin = bytes.NewReader(raw)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	var output []byte
	err = withoutThreadImpersonation(func() error {
		var commandErr error
		output, commandErr = command.Output()
		return commandErr
	})
	if err != nil {
		if stderr.Len() == 0 {
			return windowsDNSResult{}, fmt.Errorf("the Windows DNS client helper could not start with the routing service identity: %w", err)
		}
		return windowsDNSResult{}, windowsDNSOperationError(stderr.String())
	}
	if len(output) > 64*1024 {
		return windowsDNSResult{}, errors.New("the Windows DNS client returned too much data")
	}
	var result windowsDNSResult
	if err := json.Unmarshal(output, &result); err != nil {
		return windowsDNSResult{}, errors.New("the Windows DNS client returned an invalid response")
	}
	if result.PolicyState != "available" && result.PolicyState != "blocked" && result.PolicyState != "unavailable" {
		return windowsDNSResult{}, errors.New("the Windows DNS client returned an invalid policy state")
	}
	return result, nil
}

type windowsResolver struct {
	mutex           sync.Mutex
	runner          windowsDNSRunner
	active          bool
	dirty           bool
	interfaceName   string
	resolverAddress string
	domains         []string
}

func NewResolver() *windowsResolver { return newWindowsResolver(powershellDNSRunner{}) }
func newWindowsResolver(runner windowsDNSRunner) *windowsResolver {
	return &windowsResolver{runner: runner}
}
func (*windowsResolver) Mode() string { return "windows-nrpt" }
func (resolver *windowsResolver) PolicyState() string {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	result, err := resolver.runner.Run(windowsDNSRequest{Action: "probe"})
	if err != nil {
		return "unavailable"
	}
	return result.PolicyState
}
func (resolver *windowsResolver) Apply(metadata serviceconfig.Metadata) error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	resolver.interfaceName = metadata.InterfaceName
	resolver.resolverAddress = metadata.ResolverAddress
	resolver.domains = append([]string(nil), metadata.ResolverDomains...)
	resolver.dirty = true
	result, err := resolver.runner.Run(windowsDNSRequest{
		Action:          "apply",
		InterfaceName:   resolver.interfaceName,
		ResolverAddress: resolver.resolverAddress,
		Domains:         resolver.domains,
	})
	if err != nil {
		resolver.active = false
	}
	if errors.Is(err, errWindowsNRPTPolicy) {
		return &service.ResolverError{
			Code:        "resolver_policy",
			Message:     "Windows DNS policy prevents TunnelBoard from activating domain-based routes",
			Remediation: "Ask the system administrator to allow local NRPT rules, or use only IP and CIDR routes.",
			Cause:       err,
		}
	}
	if errors.Is(err, errWindowsDNSInterfaceUnavailable) {
		return &service.ResolverError{
			Code:        "resolver_unavailable",
			Message:     "Windows DNS Client did not register the tunnel interface in time",
			Remediation: "Retry route activation after Windows finishes registering the tunnel interface.",
			Cause:       err,
		}
	}
	if errors.Is(err, errWindowsNRPTAccessDenied) {
		return &service.ResolverError{
			Code:        "resolver_permission",
			Message:     "Windows denied the routing service permission to create local NRPT rules",
			Remediation: "Verify the installed routing service identity, then repair or update the service and retry.",
			Cause:       err,
		}
	}
	if errors.Is(err, errWindowsDNSServiceIdentity) {
		return &service.ResolverError{
			Code:        "resolver_permission",
			Message:     "The routing service could not run Windows DNS operations with its system identity",
			Remediation: "Update or repair the routing service, then retry route activation.",
			Cause:       err,
		}
	}
	if err != nil {
		return err
	}
	if !result.Ready {
		return errors.New("the Windows DNS client did not accept the TunnelBoard resolver")
	}
	resolver.active = true
	return nil
}
func (resolver *windowsResolver) Clear() error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if !resolver.dirty {
		resolver.resetLocked()
		return nil
	}
	_, err := resolver.runner.Run(windowsDNSRequest{
		Action:          "clear",
		InterfaceName:   resolver.interfaceName,
		ResolverAddress: resolver.resolverAddress,
	})
	if err != nil {
		return err
	}
	resolver.resetLocked()
	return nil
}

// ClearStale removes owned NRPT rules and the tunnel DNS server that an earlier
// daemon may have left after an unclean exit. The in-memory dirty flag cannot
// know about them, so the service runs this once when it starts.
func (resolver *windowsResolver) ClearStale(previous serviceconfig.Metadata) error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	_, err := resolver.runner.Run(windowsDNSRequest{
		Action:          "clear",
		InterfaceName:   previous.InterfaceName,
		ResolverAddress: previous.ResolverAddress,
	})
	if err != nil {
		return err
	}
	resolver.resetLocked()
	return nil
}

// clearForUninstall removes every owned NRPT rule whether or not the service
// still runs, as the elevated uninstaller.
func clearForUninstall(runner windowsDNSRunner) error {
	_, err := runner.Run(windowsDNSRequest{Action: "clear", Uninstall: true})
	return err
}

func (resolver *windowsResolver) resetLocked() {
	resolver.active = false
	resolver.dirty = false
	resolver.interfaceName = ""
	resolver.resolverAddress = ""
	resolver.domains = nil
}
func (resolver *windowsResolver) Ready(metadata serviceconfig.Metadata) bool {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if !resolver.active || resolver.interfaceName != metadata.InterfaceName || resolver.resolverAddress != metadata.ResolverAddress {
		return false
	}
	result, err := resolver.runner.Run(windowsDNSRequest{
		Action:          "status",
		InterfaceName:   metadata.InterfaceName,
		ResolverAddress: metadata.ResolverAddress,
		Domains:         metadata.ResolverDomains,
	})
	return err == nil && result.Ready
}

func requireRoot() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("routing service installation requires an elevated process")
	}
	return nil
}

func InstallService(options InstallOptions) (resultErr error) {
	if err := requireRoot(); err != nil {
		return err
	}
	ownerSID, err := windows.StringToSid(options.Owner)
	if err != nil || ownerSID.String() != options.Owner {
		return errors.New("routing service owner SID is invalid")
	}
	if err := ValidateWindowsOwnerSession(options.OwnerSessionID); err != nil {
		return err
	}
	catalogue, err := ValidateInstallOptions(options)
	if err != nil {
		return err
	}
	if catalogue.RoutingService.Authenticode == "verified" {
		if err := verifyAuthenticode(options.SourceService); err != nil {
			return errors.New("the staged routing service Authenticode signature is invalid")
		}
	}
	layout := DefaultLayout()
	installed := false
	if _, markerErr := os.Lstat(layout.Marker); markerErr == nil {
		marker, readErr := ReadMarker(layout.Marker)
		if readErr != nil {
			return errors.New("the routing service target is occupied without a valid ownership marker")
		}
		if marker.Owner != options.Owner {
			return errors.New("the routing service is owned by another desktop user")
		}
		installed = true
	} else if !errors.Is(markerErr, os.ErrNotExist) {
		return markerErr
	} else if err := refuseUnownedTargets(layout.ServiceExecutable, layout.SingBoxExecutable); err != nil {
		return err
	}
	// ProgramData lets every user create and read subdirectories. Replace the
	// inherited security before anything privileged is written, so a directory a
	// standard user created in advance loses that user's ownership and access.
	if err := protectWindowsDirectories(layout); err != nil {
		return fmt.Errorf("protect the routing service directories: %w", err)
	}
	transaction, err := install.BeginFileTransaction(
		filepath.Join(filepath.Dir(layout.Marker), ".transactions"),
		layout.ServiceExecutable,
		layout.SingBoxExecutable,
		layout.Marker,
	)
	if err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			resultErr = transaction.Commit()
			return
		}
		_ = windowsCommand(install.WindowsTool("sc.exe"), "stop", install.WindowsService)
		rollbackErr := transaction.Abort()
		if installed {
			rollbackErr = errors.Join(rollbackErr, windowsChecked(install.WindowsTool("sc.exe"), "start", install.WindowsService))
			if previous, markerErr := ReadMarker(layout.Marker); markerErr == nil {
				rollbackErr = errors.Join(rollbackErr, waitForService(layout, previous, 20*time.Second))
			} else {
				rollbackErr = errors.Join(rollbackErr, markerErr)
			}
		} else {
			_ = windowsCommand(install.WindowsTool("sc.exe"), "delete", install.WindowsService)
		}
		resultErr = errors.Join(resultErr, rollbackErr)
	}()
	if installed {
		_ = windowsCommand(install.WindowsTool("sc.exe"), "stop", install.WindowsService)
		if err := waitForWindowsServiceStopped(20 * time.Second); err != nil {
			return err
		}
	}
	if err := install.CopyProtected(options.SourceService, layout.ServiceExecutable); err != nil {
		return err
	}
	if err := install.CopyProtected(options.SourceSingBox, layout.SingBoxExecutable); err != nil {
		return err
	}
	for _, directory := range []string{filepath.Dir(layout.Config), layout.Runtime, filepath.Dir(layout.SingBoxLog)} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return err
		}
	}
	marker := currentMarker(options.Owner, options.OwnerSessionID, catalogue)
	rawMarker, _ := json.Marshal(marker)
	if err := state.AtomicWrite(layout.Marker, append(rawMarker, '\n'), 0o600); err != nil {
		return err
	}
	for _, command := range install.WindowsRegistrationCommands(layout.ServiceExecutable, options.Owner, installed) {
		if err := windowsChecked(command[0], command[1:]...); err != nil {
			return err
		}
	}
	serviceSID, err := windowsServiceSID()
	if err != nil {
		return errors.New("the routing service SID could not be resolved")
	}
	for _, command := range install.WindowsACLCommands(serviceSID, filepath.Dir(layout.ServiceExecutable)) {
		if err := windowsChecked(command[0], command[1:]...); err != nil {
			return err
		}
	}
	// Now that the service SID exists, grant it in the protected DACLs.
	if err := protectWindowsDirectories(layout); err != nil {
		return fmt.Errorf("protect the routing service directories: %w", err)
	}
	start := install.WindowsStartCommand()
	if err := windowsChecked(start[0], start[1:]...); err != nil {
		return err
	}
	return waitForService(layout, marker, 20*time.Second)
}

// protectWindowsDirectories gives the state and log directories a protected
// DACL for SYSTEM, Administrators and the service, owned by Administrators.
func protectWindowsDirectories(layout Layout) error {
	for _, directory := range []string{filepath.Dir(layout.Marker), filepath.Dir(layout.ServiceLog)} {
		if err := state.ProtectDirectory(directory, state.AdministratorsAndService); err != nil {
			return err
		}
	}
	return nil
}

func verifyAuthenticode(path string) error {
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file := &windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: path16,
	}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
	}
	verifyErr := windows.WinVerifyTrustEx(
		windows.InvalidHWND,
		&windows.WINTRUST_ACTION_GENERIC_VERIFY_V2,
		data,
	)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(
		windows.InvalidHWND,
		&windows.WINTRUST_ACTION_GENERIC_VERIFY_V2,
		data,
	)
	return verifyErr
}

func UninstallService(owner string) error {
	return uninstallService(owner, true)
}

// UninstallPackage removes an installation that left its protected marker, for
// the per-machine uninstaller, which may be authorized by a different
// administrator. It is
// best effort: every step runs even when an earlier one failed, failures are
// reported on stderr, and the package removal is never blocked, because a
// failing MSI custom action would leave the whole product installed.
func UninstallPackage() error {
	layout := DefaultLayout()
	if _, err := os.Lstat(layout.Marker); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := uninstallService("", false); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: the TunnelBoard routing service was not removed completely:", err)
	}
	return nil
}

func uninstallService(owner string, enforceOwner bool) error {
	if err := requireRoot(); err != nil {
		return err
	}
	layout := DefaultLayout()
	marker, markerErr := ReadMarker(layout.Marker)
	if enforceOwner {
		if markerErr != nil {
			return markerErr
		}
		if marker.Owner != owner {
			return errors.New("the routing service is owned by another desktop user")
		}
	}
	_, _ = requestEndpoint(layout.Endpoint, protocol.Request{Action: "stop"})
	_ = windowsCommand(install.WindowsTool("sc.exe"), "stop", install.WindowsService)
	// The stop request clears the resolver only when the service still runs.
	// Remove owned NRPT rules regardless, so none outlives the service; a
	// failure is reported but never blocks the uninstall.
	if err := clearForUninstall(powershellDNSRunner{}); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: TunnelBoard NRPT rules could not be removed:", err)
	}
	var result error
	if err := deleteWindowsService(); err != nil {
		result = errors.Join(result, err)
	} else {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if gone, err := windowsServiceGone(); err != nil || gone {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	if err := os.RemoveAll(filepath.Dir(layout.Marker)); err != nil {
		result = errors.Join(result, err)
	}
	for _, path := range append([]string{layout.ServiceExecutable, layout.SingBoxExecutable}, uninstalledLogs(layout)...) {
		_ = os.Remove(path)
	}
	// Program Files\TunnelBoard also holds the MSI's application folder, which
	// is still present here and is removed by the MSI itself.
	removeEmptyDirectories(
		filepath.Dir(layout.ServiceExecutable),
		filepath.Dir(filepath.Dir(layout.ServiceExecutable)),
		filepath.Dir(layout.SingBoxLog),
		filepath.Dir(filepath.Dir(layout.Marker)),
	)
	return result
}

// serviceAlreadyGone reports a service that another uninstall, or an
// administrator, already deleted, which an idempotent uninstall treats as done.
func serviceAlreadyGone(err error) bool {
	return errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) || errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE)
}

func deleteWindowsService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open Windows service manager: %w", err)
	}
	defer manager.Disconnect()
	serviceHandle, err := manager.OpenService(install.WindowsService)
	if serviceAlreadyGone(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open routing service: %w", err)
	}
	defer serviceHandle.Close()
	if err := serviceHandle.Delete(); err != nil && !serviceAlreadyGone(err) {
		return fmt.Errorf("delete routing service: %w", err)
	}
	return nil
}

func windowsServiceGone() (bool, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer manager.Disconnect()
	serviceHandle, err := manager.OpenService(install.WindowsService)
	if serviceAlreadyGone(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	serviceHandle.Close()
	return false, nil
}

func windowsChecked(executable string, arguments ...string) error {
	command := exec.Command(executable, arguments...)
	command.Stdin = nil
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("native service operation failed: %s", strings.TrimSpace(string(output)))
	}
	return nil
}
func windowsCommand(executable string, arguments ...string) error {
	command := exec.Command(executable, arguments...)
	command.Stdin = nil
	command.Stdout = nil
	command.Stderr = nil
	return command.Run()
}

func waitForWindowsServiceState(timeout time.Duration, probe func() (svc.State, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		current, err := probe()
		if err != nil {
			return err
		}
		if current == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("the routing service did not stop before its update")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func waitForWindowsServiceStopped(timeout time.Duration) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open Windows service manager: %w", err)
	}
	defer manager.Disconnect()
	serviceHandle, err := manager.OpenService(install.WindowsService)
	if err != nil {
		return fmt.Errorf("open routing service: %w", err)
	}
	defer serviceHandle.Close()
	return waitForWindowsServiceState(timeout, func() (svc.State, error) {
		status, queryErr := serviceHandle.Query()
		return status.State, queryErr
	})
}

var impersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

func withLockedOSThread(work func() error) error {
	// Windows impersonation belongs to the current OS thread. A goroutine must not
	// migrate until RevertToSelf has restored the privileged service identity.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return work()
}

func withoutThreadImpersonation(work func() error) error {
	return withLockedOSThread(func() error {
		if err := windows.RevertToSelf(); err != nil {
			return fmt.Errorf("restore routing service process identity: %w", err)
		}
		return work()
	})
}

func verifyPipeClient(handle windows.Handle, owner string, sessionID uint32) error {
	return withLockedOSThread(func() (resultErr error) {
		result, _, callError := impersonateNamedPipeClient.Call(uintptr(handle))
		if result == 0 {
			return callError
		}
		defer func() {
			resultErr = errors.Join(resultErr, windows.RevertToSelf())
		}()
		var token windows.Token
		if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); err != nil {
			return err
		}
		defer token.Close()
		user, err := token.GetTokenUser()
		if err != nil || user.User.Sid.String() != owner {
			return errors.New("named-pipe client owner does not match the installation owner")
		}
		var current uint32
		var returned uint32
		if err := windows.GetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&current)), uint32(unsafe.Sizeof(current)), &returned); err != nil {
			return err
		}
		if !WindowsPipeSessionAllowed(sessionID, current) {
			return errors.New("named-pipe client belongs to another desktop session")
		}
		return nil
	})
}

func windowsServiceSID() (string, error) {
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+install.WindowsService)
	if err != nil {
		return "", err
	}
	return serviceSID.String(), nil
}

func windowsPipeSecurityDescriptor(owner, serviceSID string) string {
	return "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;" + serviceSID + ")(A;;GA;;;" + owner + ")"
}

func newPipe(owner, serviceSID string) (windows.Handle, error) {
	if _, err := windows.StringToSid(owner); err != nil {
		return windows.InvalidHandle, err
	}
	if _, err := windows.StringToSid(serviceSID); err != nil {
		return windows.InvalidHandle, err
	}
	descriptor, err := windows.SecurityDescriptorFromString(windowsPipeSecurityDescriptor(owner, serviceSID))
	if err != nil {
		return windows.InvalidHandle, err
	}
	attributes := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	name, err := windows.UTF16PtrFromString(windowsPipe)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, windows.PIPE_UNLIMITED_INSTANCES, protocol.MaxMessageBytes, protocol.MaxMessageBytes, 5000, attributes)
}

func recoverableWindowsPipeAcceptError(err error) bool {
	return errors.Is(err, windows.ERROR_OPERATION_ABORTED) || errors.Is(err, windows.ERROR_NO_DATA)
}

func dispatchWindowsPipeClient(ctx context.Context, semaphore chan struct{}, clients *sync.WaitGroup, work func()) bool {
	select {
	case semaphore <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	clients.Add(1)
	go func() {
		defer clients.Done()
		defer func() { <-semaphore }()
		work()
	}()
	return true
}

func serveEndpoint(ctx context.Context, owner string, engine *service.Engine) error {
	marker, err := ReadMarker(DefaultLayout().Marker)
	if err != nil || marker.Owner != owner {
		return errors.New("routing service owner does not match its protected marker")
	}
	serviceSID, err := windowsServiceSID()
	if err != nil {
		return errors.New("routing service SID could not be resolved for its endpoint")
	}
	semaphore := make(chan struct{}, 16)
	var clients sync.WaitGroup
	defer clients.Wait()
	go func() { <-ctx.Done(); _, _ = requestEndpoint(windowsPipe, protocol.Request{Action: "ping"}) }()
	for ctx.Err() == nil {
		handle, err := newPipe(owner, serviceSID)
		if err != nil {
			return err
		}
		err = windows.ConnectNamedPipe(handle, nil)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			windows.CloseHandle(handle)
			if ctx.Err() != nil {
				return nil
			}
			if recoverableWindowsPipeAcceptError(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		clientHandle := handle
		if !dispatchWindowsPipeClient(ctx, semaphore, &clients, func() {
			handlePipeClient(ctx, clientHandle, owner, marker.OwnerSessionID, engine)
		}) {
			windows.CloseHandle(clientHandle)
			return nil
		}
	}
	return nil
}

func handlePipeClient(ctx context.Context, pipe windows.Handle, owner string, sessionID uint32, engine *service.Engine) {
	file := os.NewFile(uintptr(pipe), windowsPipe)
	if file == nil {
		windows.CloseHandle(pipe)
		return
	}
	defer file.Close()
	defer windows.DisconnectNamedPipe(pipe)
	if credentialErr := verifyPipeClient(pipe, owner, sessionID); credentialErr != nil {
		_ = protocol.Write(file, protocol.Failure("unauthorized", "the routing service client is not authorized", "Run TunnelBoard as the user that installed the routing service."))
		_ = windows.FlushFileBuffers(pipe)
		return
	}
	// A synchronous pipe read has no deadline; cancel it so an idle client
	// cannot hold a slot or keep the service from stopping.
	request, readErr := readBounded(requestReadTimeout, func() (protocol.Request, error) {
		return protocol.Read(file)
	}, func() {
		_ = windows.CancelIoEx(pipe, nil)
		_ = windows.DisconnectNamedPipe(pipe)
	})
	if readErr != nil {
		_ = protocol.Write(file, protocol.Failure("invalid_request", "the routing service request is invalid", "Retry with a compatible TunnelBoard build."))
	} else {
		_ = protocol.Write(file, engine.Handle(ctx, request))
	}
	_ = windows.FlushFileBuffers(pipe)
}

func requestEndpoint(endpoint string, request protocol.Request) (protocol.Response, error) {
	name, err := windows.UTF16PtrFromString(endpoint)
	if err != nil {
		return protocol.Response{}, err
	}
	var handle windows.Handle
	deadline := time.Now().Add(3 * time.Second)
	for {
		handle, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil || time.Now().After(deadline) || !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return protocol.Response{}, err
	}
	file := os.NewFile(uintptr(handle), endpoint)
	if file == nil {
		windows.CloseHandle(handle)
		return protocol.Response{}, errors.New("routing service pipe handle is invalid")
	}
	defer file.Close()
	payload, err := json.Marshal(request)
	if err != nil {
		return protocol.Response{}, err
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(payload)))
	if _, err := file.Write(append(prefix[:], payload...)); err != nil {
		return protocol.Response{}, err
	}
	var responsePrefix [4]byte
	if _, err := io.ReadFull(file, responsePrefix[:]); err != nil {
		return protocol.Response{}, err
	}
	size := binary.BigEndian.Uint32(responsePrefix[:])
	if size == 0 || size > protocol.MaxMessageBytes {
		return protocol.Response{}, errors.New("routing service returned an invalid response size")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(file, raw); err != nil {
		return protocol.Response{}, err
	}
	var response protocol.Response
	if err := json.Unmarshal(raw, &response); err != nil {
		return protocol.Response{}, err
	}
	return response, nil
}

type scmService struct {
	owner  string
	engine *service.Engine
}

func windowsServiceExit(err error, fallback uint32) (bool, uint32) {
	var errno syscall.Errno
	if errors.As(err, &errno) && errno != 0 {
		return false, uint32(errno)
	}
	return true, fallback
}

func (serviceRuntime *scmService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	// Service-specific initialization belongs after StartServiceCtrlDispatcher has
	// connected this process to SCM; resolver work before svc.Run triggers error 1053.
	changes <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	ctx, cancel := context.WithCancel(context.Background())
	// Every exit from this method releases the context, including the one where the
	// endpoint goroutine finishes on its own. The stop branch still cancels
	// explicitly, because there it is the signal that ends that goroutine rather
	// than cleanup after it.
	defer cancel()
	// Re-apply the protected security on every start, in case an update or a
	// repair recreated a directory with the inherited ProgramData entries.
	if err := protectWindowsDirectories(DefaultLayout()); err != nil {
		return windowsServiceExit(err, 1003)
	}
	if err := serviceRuntime.engine.Initialize(ctx); err != nil {
		return windowsServiceExit(err, 1001)
	}
	done := make(chan error, 1)
	go func() { done <- ServeUntilCancelled(ctx, serviceRuntime.owner, serviceRuntime.engine) }()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				_, _ = serviceRuntime.engine.Stop()
				<-done
				return false, 0
			}
		case err := <-done:
			if err != nil {
				return windowsServiceExit(err, 1002)
			}
			return false, 0
		}
	}
}

func RunService(_ context.Context, owner string, engine *service.Engine) error {
	return svc.Run(install.WindowsService, &scmService{owner: owner, engine: engine})
}

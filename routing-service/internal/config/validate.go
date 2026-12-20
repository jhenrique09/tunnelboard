// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

type Metadata struct {
	SHA256          string   `json:"config_sha256"`
	ResolverDomains []string `json:"resolver_domains"`
	TUNAddress      string   `json:"tun_address"`
	ResolverAddress string   `json:"resolver_address"`
	Controller      string   `json:"controller"`
	InterfaceName   string   `json:"interface_name"`
}

// MaxTransportExclusions bounds route_exclude_address. On macOS every excluded
// host splits the auto-route ranges into up to 32 IPv4 or 128 IPv6 routes, so the
// limit also bounds the routing table the TUN installs.
const MaxTransportExclusions = 32

// Excluded transport endpoints leave the host through the physical interface, so
// only single public unicast hosts qualify. Private, shared, benchmarking/FakeIP,
// loopback, link-local, multicast and reserved space never may.
var rejectedExclusionNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fc00::/18"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// IPv6 global unicast space as allocated by IANA.
var globalUnicastIPv6 = netip.MustParsePrefix("2000::/3")

func invalid(message string) error {
	return &ValidationError{Code: "invalid_config", Message: message}
}

func object(value any, field string) (map[string]any, error) {
	result, ok := value.(map[string]any)
	if !ok {
		return nil, invalid(field + " must be an object")
	}
	return result, nil
}

func array(value any, field string) ([]any, error) {
	result, ok := value.([]any)
	if !ok {
		return nil, invalid(field + " must be a list")
	}
	return result, nil
}

func keys(document map[string]any, field string, allowed ...string) error {
	wanted := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		wanted[key] = true
	}
	var unexpected []string
	for key := range document {
		if !wanted[key] {
			unexpected = append(unexpected, key)
		}
	}
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		return invalid(fmt.Sprintf("%s contains unsupported fields: %s", field, strings.Join(unexpected, ", ")))
	}
	return nil
}

func stringValue(value any) (string, bool) {
	result, ok := value.(string)
	return result, ok && result != ""
}

func integer(value any) (int, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.Atoi(number.String())
	return parsed, err == nil
}

func loopback(value any) bool {
	host, ok := value.(string)
	if !ok {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

func domain(value any) (string, error) {
	raw, ok := value.(string)
	if !ok {
		return "", invalid("routed domains must be strings")
	}
	normalized := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if normalized == "" || len(normalized) > 253 {
		return "", invalid("routed domain is invalid")
	}
	for _, label := range strings.Split(normalized, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", invalid("routed domain is invalid")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", invalid("routed domain is invalid")
			}
		}
	}
	return normalized, nil
}

func stringList(value any, field string) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	if single, ok := value.(string); ok {
		return []string{single}, nil
	}
	values, ok := value.([]any)
	if !ok {
		return nil, invalid(field + " must contain strings")
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		entry, ok := value.(string)
		if !ok {
			return nil, invalid(field + " must contain strings")
		}
		result = append(result, entry)
	}
	return result, nil
}

func Validate(raw []byte) (Metadata, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return Metadata{}, invalid("sing-box configuration is not valid JSON")
	}
	if decoder.More() {
		return Metadata{}, invalid("sing-box configuration contains trailing JSON")
	}
	config, err := object(decoded, "configuration")
	if err != nil {
		return Metadata{}, err
	}
	if err := keys(config, "configuration", "log", "dns", "inbounds", "outbounds", "route", "experimental"); err != nil {
		return Metadata{}, err
	}
	if err := validateLog(config["log"]); err != nil {
		return Metadata{}, err
	}
	tunAddress, resolverAddress, interfaceName, exclusions, err := validateInbound(config["inbounds"])
	if err != nil {
		return Metadata{}, err
	}
	outboundTags, socksTags, err := validateOutbounds(config["outbounds"])
	if err != nil {
		return Metadata{}, err
	}
	dnsTags, resolverDomains, err := validateDNS(config["dns"], socksTags)
	if err != nil {
		return Metadata{}, err
	}
	routed, err := validateRoute(config["route"], outboundTags, socksTags, dnsTags)
	if err != nil {
		return Metadata{}, err
	}
	if err := validateExclusionOwnership(exclusions, routed); err != nil {
		return Metadata{}, err
	}
	controller, err := validateExperimental(config["experimental"])
	if err != nil {
		return Metadata{}, err
	}
	digest := sha256.Sum256(raw)
	return Metadata{
		SHA256: hex.EncodeToString(digest[:]), ResolverDomains: resolverDomains,
		TUNAddress: tunAddress, ResolverAddress: resolverAddress,
		Controller: controller, InterfaceName: interfaceName,
	}, nil
}

func validateLog(value any) error {
	document, err := object(value, "log")
	if err != nil {
		return err
	}
	return keys(document, "log", "level", "timestamp")
}

func validateInbound(value any) (string, string, string, []netip.Prefix, error) {
	values, err := array(value, "inbounds")
	if err != nil || len(values) != 1 {
		return "", "", "", nil, invalid("configuration must contain exactly one TUN inbound")
	}
	inbound, err := object(values[0], "inbounds[0]")
	if err != nil {
		return "", "", "", nil, err
	}
	if err := keys(inbound, "inbounds[0]", "type", "tag", "interface_name", "address", "mtu", "auto_route", "strict_route", "stack", "route_exclude_address"); err != nil {
		return "", "", "", nil, err
	}
	if inbound["type"] != "tun" || inbound["auto_route"] != true || inbound["strict_route"] != true {
		return "", "", "", nil, invalid("the privileged inbound must be a strict auto-routed TUN")
	}
	name := ""
	if rawName := inbound["interface_name"]; rawName != nil {
		if rawName != "tunnelboard0" {
			return "", "", "", nil, invalid("the TUN interface name must be tunnelboard0")
		}
		name = "tunnelboard0"
	}
	addresses, err := array(inbound["address"], "inbounds[0].address")
	if err != nil || len(addresses) == 0 {
		return "", "", "", nil, invalid("the TUN inbound requires at least one address")
	}
	tun := ""
	resolver := ""
	var tunPrefixes []netip.Prefix
	for _, value := range addresses {
		raw, ok := value.(string)
		prefix, parseErr := netip.ParsePrefix(raw)
		if !ok || parseErr != nil {
			return "", "", "", nil, invalid("the TUN inbound contains an invalid address")
		}
		candidate := prefix.Addr().Next()
		if !candidate.IsValid() || !prefix.Contains(candidate) {
			return "", "", "", nil, invalid("the TUN address range has no DNS endpoint")
		}
		if resolver == "" || candidate.Is4() {
			tun = prefix.Addr().String()
			resolver = candidate.String()
		}
		tunPrefixes = append(tunPrefixes, prefix.Masked())
	}
	exclusions, err := validateTransportExclusions(inbound, tunPrefixes)
	if err != nil {
		return "", "", "", nil, err
	}
	return tun, resolver, name, exclusions, nil
}

// validateTransportExclusions accepts only the canonical form the generator emits:
// a non-empty, bounded list of distinct public unicast /32 or /128 host prefixes.
func validateTransportExclusions(inbound map[string]any, tunPrefixes []netip.Prefix) ([]netip.Prefix, error) {
	raw, present := inbound["route_exclude_address"]
	if !present {
		return nil, nil
	}
	values, err := array(raw, "inbounds[0].route_exclude_address")
	if err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, invalid("route_exclude_address must be omitted when empty")
	}
	if len(values) > MaxTransportExclusions {
		return nil, invalid(fmt.Sprintf("route_exclude_address exceeds %d transport endpoints", MaxTransportExclusions))
	}
	seen := map[netip.Prefix]bool{}
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			return nil, invalid("route_exclude_address must contain strings")
		}
		prefix, parseErr := netip.ParsePrefix(text)
		if parseErr != nil || prefix.String() != text {
			return nil, invalid("route_exclude_address contains an invalid host prefix")
		}
		address := prefix.Addr()
		if address.Zone() != "" || address.Is4In6() || prefix.Bits() != address.BitLen() {
			return nil, invalid("route_exclude_address accepts only /32 and /128 host prefixes")
		}
		if !ExcludableAddress(address) {
			return nil, invalid("route_exclude_address accepts only public unicast hosts")
		}
		for _, tunPrefix := range tunPrefixes {
			if tunPrefix.Contains(address) {
				return nil, invalid("route_exclude_address must not contain the TUN address range")
			}
		}
		if seen[prefix] {
			return nil, invalid("route_exclude_address contains a duplicate host")
		}
		seen[prefix] = true
		result = append(result, prefix)
	}
	return result, nil
}

// ExcludableAddress reports whether one host may bypass the TUN as a VPN transport
// endpoint. The Python generator applies the same table before emitting it.
func ExcludableAddress(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" || address.Is4In6() {
		return false
	}
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() ||
		address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	if address.Is6() && !globalUnicastIPv6.Contains(address) {
		return false
	}
	for _, network := range rejectedExclusionNetworks {
		if network.Contains(address) {
			return false
		}
	}
	return true
}

// validateExclusionOwnership refuses to let a destination routed through a VPN, or
// the target of a local alias, bypass the TUN because it shares a gateway address.
func validateExclusionOwnership(exclusions []netip.Prefix, routed routedDestinations) error {
	for _, exclusion := range exclusions {
		address := exclusion.Addr()
		for _, prefix := range routed.prefixes {
			if prefix.Contains(address) {
				return invalid("route_exclude_address overlaps a routed VPN destination")
			}
		}
		for _, override := range routed.overrides {
			if override == address {
				return invalid("route_exclude_address overlaps a local alias address")
			}
		}
	}
	return nil
}

func validateOutbounds(value any) (map[string]bool, map[string]bool, error) {
	values, err := array(value, "outbounds")
	if err != nil || len(values) == 0 {
		return nil, nil, invalid("configuration requires restricted outbounds")
	}
	tags := map[string]bool{}
	socks := map[string]bool{}
	for index, value := range values {
		field := fmt.Sprintf("outbounds[%d]", index)
		outbound, err := object(value, field)
		if err != nil {
			return nil, nil, err
		}
		kind, _ := outbound["type"].(string)
		switch kind {
		case "direct":
			err = keys(outbound, field, "type", "tag")
		case "socks":
			err = keys(outbound, field, "type", "tag", "server", "server_port", "version", "network", "udp_over_tcp")
			if err == nil && !loopback(outbound["server"]) {
				err = invalid("privileged SOCKS outbounds must use loopback")
			}
			port, ok := integer(outbound["server_port"])
			if err == nil && (!ok || port < 1 || port > 65535) {
				err = invalid("privileged SOCKS outbound port is invalid")
			}
			if err == nil {
				err = validateSOCKSTransport(outbound)
			}
		default:
			err = invalid("unsupported privileged outbound type")
		}
		if err != nil {
			return nil, nil, err
		}
		tag, ok := stringValue(outbound["tag"])
		if !ok || tags[tag] {
			return nil, nil, invalid("outbound tags must be unique non-empty strings")
		}
		tags[tag] = true
		if kind == "socks" {
			socks[tag] = true
		}
	}
	if !tags["direct"] {
		return nil, nil, invalid("the direct outbound is required")
	}
	return tags, socks, nil
}

// Both supported forms use the existing loopback TCP listener. Native SOCKS UDP
// relays and arbitrary UoT options are outside the privileged configuration contract.
func validateSOCKSTransport(outbound map[string]any) error {
	if outbound["version"] != "5" {
		return invalid("only SOCKS5 outbounds are supported")
	}
	raw, hasUoT := outbound["udp_over_tcp"]
	if !hasUoT {
		if outbound["network"] != "tcp" {
			return invalid("SOCKS5 requires TCP or UDP-over-TCP v2")
		}
		return nil
	}
	if _, hasNetwork := outbound["network"]; hasNetwork {
		return invalid("UDP-over-TCP outbounds must omit the network restriction")
	}
	uot, err := object(raw, "udp_over_tcp")
	if err != nil {
		return err
	}
	if err := keys(uot, "udp_over_tcp", "enabled", "version"); err != nil {
		return err
	}
	version, validVersion := integer(uot["version"])
	if uot["enabled"] != true || !validVersion || version != 2 {
		return invalid("UDP-over-TCP must be enabled with version 2")
	}
	return nil
}

func validateDNS(value any, socks map[string]bool) (map[string]bool, []string, error) {
	dns, err := object(value, "dns")
	if err != nil {
		return nil, nil, err
	}
	if err = keys(dns, "dns", "servers", "rules", "final", "strategy"); err != nil {
		return nil, nil, err
	}
	servers, err := array(dns["servers"], "dns.servers")
	if err != nil || len(servers) == 0 {
		return nil, nil, invalid("DNS servers are required")
	}
	tags := map[string]bool{}
	managedResolverTags := map[string]bool{}
	for index, value := range servers {
		field := fmt.Sprintf("dns.servers[%d]", index)
		server, err := object(value, field)
		if err != nil {
			return nil, nil, err
		}
		kind, _ := server["type"].(string)
		switch kind {
		case "https":
			err = keys(server, field, "type", "tag", "server", "server_port", "path")
		case "hosts":
			err = keys(server, field, "type", "tag", "predefined")
			if _, ok := server["predefined"].(map[string]any); err == nil && !ok {
				err = invalid("the local alias DNS server is invalid")
			}
		case "tcp":
			err = keys(server, field, "type", "tag", "server", "server_port", "detour")
			if detour, _ := server["detour"].(string); err == nil && !socks[detour] {
				err = invalid("internal DNS must detour through a VPN SOCKS outbound")
			}
		case "fakeip":
			err = keys(server, field, "type", "tag", "inet4_range", "inet6_range")
			if err == nil && (server["inet4_range"] != "198.18.0.0/15" || server["inet6_range"] != "fc00::/18") {
				err = invalid("the FakeIP DNS ranges are invalid")
			}
		default:
			err = invalid("unsupported privileged DNS server type")
		}
		if err != nil {
			return nil, nil, err
		}
		tag, ok := stringValue(server["tag"])
		if !ok || tags[tag] {
			return nil, nil, invalid("DNS server tags must be unique non-empty strings")
		}
		tags[tag] = true
		if kind != "https" {
			managedResolverTags[tag] = true
		}
	}
	final, _ := dns["final"].(string)
	if !tags[final] {
		return nil, nil, invalid("the final DNS server is not defined")
	}
	rules, err := array(dns["rules"], "dns.rules")
	if err != nil {
		return nil, nil, err
	}
	domains := map[string]bool{}
	for index, value := range rules {
		rule, err := object(value, fmt.Sprintf("dns.rules[%d]", index))
		if err != nil {
			return nil, nil, err
		}
		server, _ := rule["server"].(string)
		if !managedResolverTags[server] {
			continue
		}
		for _, key := range []string{"domain", "domain_suffix"} {
			entries, err := stringList(rule[key], fmt.Sprintf("dns.rules[%d].%s", index, key))
			if err != nil {
				return nil, nil, err
			}
			for _, entry := range entries {
				normalized, err := domain(entry)
				if err != nil {
					return nil, nil, err
				}
				domains[normalized] = true
			}
		}
	}
	result := make([]string, 0, len(domains))
	for domain := range domains {
		result = append(result, domain)
	}
	sort.Strings(result)
	return tags, result, nil
}

// routedDestinations is what the route policy sends through a VPN SOCKS outbound
// by address: routed CIDRs and local alias override targets.
type routedDestinations struct {
	prefixes  []netip.Prefix
	overrides []netip.Addr
}

func validateRoute(value any, tags, socks, dnsTags map[string]bool) (routedDestinations, error) {
	var none routedDestinations
	route, err := object(value, "route")
	if err != nil {
		return none, err
	}
	if err = keys(route, "route", "rules", "final", "default_domain_resolver", "auto_detect_interface"); err != nil {
		return none, err
	}
	final, _ := route["final"].(string)
	if !tags[final] {
		return none, invalid("the final route outbound is not defined")
	}
	resolver, _ := route["default_domain_resolver"].(string)
	if !dnsTags[resolver] {
		return none, invalid("the default domain resolver is not defined")
	}
	if route["auto_detect_interface"] != true {
		return none, invalid("automatic host interface detection is required")
	}
	rules, err := array(route["rules"], "route.rules")
	if err != nil {
		return none, err
	}
	routed := map[string][]netip.Prefix{}
	type override struct {
		outbound string
		address  netip.Addr
	}
	var overrides []override
	for index, value := range rules {
		field := fmt.Sprintf("route.rules[%d]", index)
		rule, err := object(value, field)
		if err != nil {
			return none, err
		}
		if err = keys(rule, field, "action", "domain", "domain_suffix", "ip_cidr", "ip_is_private", "method", "network", "outbound", "override_address", "port", "protocol"); err != nil {
			return none, err
		}
		action, _ := rule["action"].(string)
		if action != "sniff" && action != "hijack-dns" && action != "route" && action != "reject" {
			return none, invalid("unsupported route action")
		}
		outbound, _ := rule["outbound"].(string)
		if outbound != "" && !tags[outbound] {
			return none, invalid("route rule references an unknown outbound")
		}
		cidrs, err := stringList(rule["ip_cidr"], field+".ip_cidr")
		if err != nil {
			return none, err
		}
		for _, cidr := range cidrs {
			prefix, parseErr := netip.ParsePrefix(cidr)
			if parseErr != nil {
				return none, invalid("route rule contains an invalid IP network")
			}
			if socks[outbound] {
				routed[outbound] = append(routed[outbound], prefix)
			}
		}
		if raw := rule["override_address"]; raw != nil {
			if action != "route" || !socks[outbound] {
				return none, invalid("address overrides require a routed loopback SOCKS outbound")
			}
			domains, err := stringList(rule["domain"], field+".domain")
			if err != nil || len(domains) != 1 || rule["domain_suffix"] != nil {
				return none, invalid("address overrides require one exact domain")
			}
			address, parseErr := netip.ParseAddr(fmt.Sprint(raw))
			if parseErr != nil {
				return none, invalid("route address override must be a literal IP")
			}
			overrides = append(overrides, override{outbound, address})
		}
	}
	for _, item := range overrides {
		owned := false
		for _, prefix := range routed[item.outbound] {
			if prefix.Contains(item.address) {
				owned = true
				break
			}
		}
		if !owned {
			return none, invalid("route address override is not owned by its SOCKS outbound")
		}
	}
	all := routedDestinations{}
	for _, prefixes := range routed {
		all.prefixes = append(all.prefixes, prefixes...)
	}
	for _, item := range overrides {
		all.overrides = append(all.overrides, item.address)
	}
	return all, nil
}

func validateExperimental(value any) (string, error) {
	experimental, err := object(value, "experimental")
	if err != nil {
		return "", err
	}
	if err = keys(experimental, "experimental", "cache_file", "clash_api"); err != nil {
		return "", err
	}
	cache, err := object(experimental["cache_file"], "experimental.cache_file")
	if err != nil {
		return "", err
	}
	if err = keys(cache, "experimental.cache_file", "enabled", "path", "store_fakeip"); err != nil {
		return "", err
	}
	if cache["enabled"] != true || cache["path"] != "cache.db" || cache["store_fakeip"] != true {
		return "", invalid("the persistent FakeIP cache is invalid")
	}
	clash, err := object(experimental["clash_api"], "experimental.clash_api")
	if err != nil {
		return "", err
	}
	if err = keys(clash, "experimental.clash_api", "external_controller"); err != nil {
		return "", err
	}
	controller, ok := clash["external_controller"].(string)
	if !ok {
		return "", invalid("the local API controller is invalid")
	}
	host, portText, err := net.SplitHostPort(controller)
	if err != nil || !loopback(host) {
		return "", invalid("the privileged local API must bind to loopback")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", invalid("the local API controller port is invalid")
	}
	return controller, nil
}

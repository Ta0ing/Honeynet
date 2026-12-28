package sense

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// PlatformControlEndpoints describes control-plane, relay, BGP, and edge_lite
// tunnel endpoints that must be excluded from port.scan false positives.
type PlatformControlEndpoints struct {
	ServerURLs        []string
	RelayEndpoints    []string
	BGPPeerIPs        []string
	BGPPorts          []int
	EdgeTunnelAddrs   []string
	TrustedProxyCIDRs []string
	ExtraPorts        []int
}

var ErrUnsupported = errors.New("passive scan sensing is not supported on this platform")

func DefaultConfig() protocol.SenseConfig {
	return protocol.SenseConfig{
		TCPEnabled: true, UDPEnabled: true, DistinctPorts: 10,
		WindowSeconds: 10, CooldownSeconds: 60,
	}
}

func NormalizeConfig(value protocol.SenseConfig) (protocol.SenseConfig, error) {
	value.Interface = strings.TrimSpace(value.Interface)
	if len(value.Interface) > 64 {
		return value, errors.New("interface must not exceed 64 bytes")
	}
	if !value.TCPEnabled && !value.UDPEnabled {
		if value.Enabled {
			return value, errors.New("at least one of TCP or UDP sensing must be enabled")
		}
		value.TCPEnabled, value.UDPEnabled = true, true
	}
	if value.DistinctPorts == 0 {
		value.DistinctPorts = 10
	}
	if value.DistinctPorts < 3 || value.DistinctPorts > 1024 {
		return value, errors.New("distinct_ports must be between 3 and 1024")
	}
	if value.WindowSeconds == 0 {
		value.WindowSeconds = 10
	}
	if value.WindowSeconds < 1 || value.WindowSeconds > 300 {
		return value, errors.New("window_seconds must be between 1 and 300")
	}
	if value.CooldownSeconds == 0 {
		value.CooldownSeconds = 60
	}
	if value.CooldownSeconds < 1 || value.CooldownSeconds > 86400 {
		return value, errors.New("cooldown_seconds must be between 1 and 86400")
	}
	originalPorts := append([]int(nil), value.ExcludedPorts...)
	if len(originalPorts) > 4096 {
		return value, errors.New("excluded_ports must not contain more than 4096 entries")
	}
	ports := make(map[int]struct{}, len(originalPorts))
	value.ExcludedPorts = make([]int, 0, len(originalPorts))
	for _, port := range originalPorts {
		if port < 1 || port > 65535 {
			return value, errors.New("excluded_ports contains an invalid port")
		}
		ports[port] = struct{}{}
	}
	for port := range ports {
		value.ExcludedPorts = append(value.ExcludedPorts, port)
	}
	sort.Ints(value.ExcludedPorts)
	originalCIDRs := append([]string(nil), value.IgnoredCIDRs...)
	if len(originalCIDRs) > 256 {
		return value, errors.New("ignored_cidrs must not contain more than 256 entries")
	}
	ignored := make(map[string]struct{}, len(originalCIDRs))
	value.IgnoredCIDRs = make([]string, 0, len(originalCIDRs))
	for _, raw := range originalCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if len(raw) > 128 {
			return value, errors.New("ignored_cidrs contains an entry longer than 128 bytes")
		}
		cidr, err := canonicalIgnoredCIDR(raw)
		if err != nil {
			return value, errors.New("ignored_cidrs contains an invalid CIDR")
		}
		ignored[cidr] = struct{}{}
	}
	for cidr := range ignored {
		value.IgnoredCIDRs = append(value.IgnoredCIDRs, cidr)
	}
	sort.Strings(value.IgnoredCIDRs)
	return value, nil
}

// MergeControlEndpoints returns a normalized SenseConfig whose IgnoredCIDRs and
// ExcludedPorts incorporate Server, Relay, BGP, trusted proxy, and edge_lite
// tunnel control endpoints without mutating the input config.
func MergeControlEndpoints(value protocol.SenseConfig, endpoints PlatformControlEndpoints) (protocol.SenseConfig, error) {
	merged := value
	merged.ExcludedPorts = append([]int(nil), value.ExcludedPorts...)
	merged.IgnoredCIDRs = append([]string(nil), value.IgnoredCIDRs...)

	addHostPort := func(raw string, defaultPort int) {
		host, port := parseControlEndpoint(raw)
		if cidr, err := canonicalIgnoredCIDR(host); err == nil {
			merged.IgnoredCIDRs = append(merged.IgnoredCIDRs, cidr)
		}
		if port > 0 && port <= 65535 {
			merged.ExcludedPorts = append(merged.ExcludedPorts, port)
		} else if defaultPort > 0 && defaultPort <= 65535 {
			merged.ExcludedPorts = append(merged.ExcludedPorts, defaultPort)
		}
	}

	for _, rawURL := range endpoints.ServerURLs {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			continue
		}
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
			defaultPort := 0
			switch strings.ToLower(parsed.Scheme) {
			case "https":
				defaultPort = 443
			case "http":
				defaultPort = 80
			}
			addHostPort(parsed.Host, defaultPort)
			continue
		}
		addHostPort(trimmed, 0)
	}
	for _, relay := range endpoints.RelayEndpoints {
		addHostPort(relay, 0)
	}
	if len(endpoints.BGPPeerIPs) > 0 {
		if len(endpoints.BGPPorts) == 0 {
			merged.ExcludedPorts = append(merged.ExcludedPorts, 179)
		}
		for _, peer := range endpoints.BGPPeerIPs {
			addHostPort(peer, 0)
		}
	}
	for _, bgpPort := range endpoints.BGPPorts {
		if bgpPort > 0 && bgpPort <= 65535 {
			merged.ExcludedPorts = append(merged.ExcludedPorts, bgpPort)
		}
	}
	for _, tunnel := range endpoints.EdgeTunnelAddrs {
		addHostPort(tunnel, 0)
	}
	for _, proxyCIDR := range endpoints.TrustedProxyCIDRs {
		if trimmed := strings.TrimSpace(proxyCIDR); trimmed != "" {
			merged.IgnoredCIDRs = append(merged.IgnoredCIDRs, trimmed)
		}
	}
	for _, port := range endpoints.ExtraPorts {
		if port > 0 && port <= 65535 {
			merged.ExcludedPorts = append(merged.ExcludedPorts, port)
		}
	}
	return NormalizeConfig(merged)
}

func canonicalIgnoredCIDR(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			return "", err
		}
		return network.String(), nil
	}
	clean := strings.Trim(raw, "[]")
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return "", errors.New("invalid IP or CIDR")
	}
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits).String(), nil
}

func parseControlEndpoint(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if strings.Contains(raw, "/") {
		return raw, 0
	}
	if host, portText, err := net.SplitHostPort(raw); err == nil {
		port, convErr := strconv.Atoi(portText)
		if convErr == nil {
			return host, port
		}
		return host, 0
	}
	return raw, 0
}

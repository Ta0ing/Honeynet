package steering

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const MaxCandidatePreviewHosts = 1024

const (
	ReasonProtectedAddress      = "protected_address"
	ReasonKnownActiveAsset      = "known_active_asset"
	ReasonPassivelyObservedHost = "passively_observed_host"
	ReasonCoverageBusinessIP    = "coverage_business_ip"
	ReasonNodeInterfaceIP       = "node_interface_ip"
	ReasonServerControlIP       = "server_control_ip"
	ReasonTrustedProxy          = "trusted_proxy"
	ReasonActiveDarkIPLease     = "active_darkip_lease"
	ReasonReservedOrNonUnicast  = "reserved_non_unicast"
	ReasonNetworkOrBroadcast    = "network_or_broadcast"
)

var (
	ipv4ThisNetwork  = netip.MustParsePrefix("0.0.0.0/8")
	ipv4FutureClassE = netip.MustParsePrefix("240.0.0.0/4")
	ipv4Broadcast    = netip.MustParseAddr("255.255.255.255")
)

// ParseCanonicalHostIP validates a single global-unicast IPv4 or IPv6 host
// address (also accepting /32 for IPv4 or /128 for IPv6) and rejects subnet
// CIDRs, zones, IPv4-mapped IPv6, loopback, link-local, multicast or reserved.
func ParseCanonicalHostIP(raw string) (netip.Addr, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return netip.Addr{}, errors.New("IP 地址不能为空")
	}
	var addr netip.Addr
	if strings.Contains(text, "/") {
		pfx, err := netip.ParsePrefix(text)
		if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() {
			return netip.Addr{}, errors.New("仅允许单个主机 IP（或 /32、/128），不允许网段")
		}
		if (pfx.Addr().Is4() && pfx.Bits() != 32) || (pfx.Addr().Is6() && pfx.Bits() != 128) {
			return netip.Addr{}, errors.New("仅允许单个主机 IP（或 /32、/128），不允许网段")
		}
		addr = pfx.Addr()
	} else {
		parsed, err := netip.ParseAddr(text)
		if err != nil {
			return netip.Addr{}, errors.New("请输入有效的 IPv4 或 IPv6 主机地址")
		}
		addr = parsed
	}
	if !IsUsableUnicastHost(addr) {
		return netip.Addr{}, errors.New("禁止使用回环、链路本地、组播、广播或保留地址")
	}
	return addr, nil
}

// IsUsableUnicastHost reports whether addr is a global-unicast host IP
// (including RFC 1918 / RFC 4193 / CGNAT private unicast, excluding reserved).
func IsUsableUnicastHost(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return false
	}
	if addr.Is4() {
		if addr == ipv4Broadcast || ipv4ThisNetwork.Contains(addr) || ipv4FutureClassE.Contains(addr) {
			return false
		}
	}
	return true
}

// ParseCanonicalPrefix parses and masks a single CIDR prefix.
func ParseCanonicalPrefix(raw string) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() || pfx.Masked() != pfx {
		return netip.Prefix{}, errors.New("请输入规范的 IPv4 或 IPv6 CIDR 网段，例如 192.0.2.0/24")
	}
	if pfx.Bits() == 0 {
		return netip.Prefix{}, errors.New("禁止配置 /0 全网段")
	}
	return pfx, nil
}

// ParseAddrOrPrefixList normalizes mixed host IPs and CIDR prefixes into a
// canonically sorted, deduplicated slice of masked prefixes.
func ParseAddrOrPrefixList(entries []string, maxItems int) ([]netip.Prefix, []string, error) {
	if maxItems > 0 && len(entries) > maxItems {
		return nil, nil, fmt.Errorf("地址或网段条目数不能超过 %d 项", maxItems)
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	for i, raw := range entries {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		if strings.Contains(text, "/") {
			pfx, err := netip.ParsePrefix(text)
			if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() || pfx.Bits() == 0 {
				return nil, nil, fmt.Errorf("第 %d 项网段格式无效", i+1)
			}
			prefixes = append(prefixes, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() {
			return nil, nil, fmt.Errorf("第 %d 项 IP 地址无效", i+1)
		}
		bits := 128
		if addr.Is4() {
			bits = 32
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
	}
	slices.SortFunc(prefixes, comparePrefixes)
	prefixes = slices.Compact(prefixes)
	formatted := make([]string, len(prefixes))
	for i, pfx := range prefixes {
		if (pfx.Addr().Is4() && pfx.Bits() == 32) || (pfx.Addr().Is6() && pfx.Bits() == 128) {
			formatted[i] = pfx.Addr().String()
		} else {
			formatted[i] = pfx.String()
		}
	}
	return prefixes, formatted, nil
}

// ParseUnicastAddrOrPrefixList parses, validates and canonicalizes a list of
// usable unicast host IPs or subnet CIDRs (rejecting loopback, link-local,
// multicast, unspecified or reserved ranges). Single-host /32 and /128 entries
// are formatted as canonical host IPs; shorter prefixes as masked CIDRs.
func ParseUnicastAddrOrPrefixList(entries []string, maxItems int) ([]netip.Prefix, []string, error) {
	if maxItems > 0 && len(entries) > maxItems {
		return nil, nil, fmt.Errorf("地址条目数量超过上限 (%d)", maxItems)
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	for i, raw := range entries {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		if strings.Contains(text, "/") {
			pfx, err := ParseCanonicalPrefix(text)
			if err != nil {
				return nil, nil, fmt.Errorf("第 %d 项网段无效：%w", i+1, err)
			}
			addr := pfx.Addr()
			if !addr.IsGlobalUnicast() || (addr.Is4() && (ipv4ThisNetwork.Contains(addr) || ipv4FutureClassE.Contains(addr) || addr == ipv4Broadcast)) {
				return nil, nil, fmt.Errorf("第 %d 项网段不能使用回环、链路本地、组播或保留地址", i+1)
			}
			prefixes = append(prefixes, pfx)
			continue
		}
		addr, err := ParseCanonicalHostIP(text)
		if err != nil {
			return nil, nil, fmt.Errorf("第 %d 项地址无效：%w", i+1, err)
		}
		bits := 128
		if addr.Is4() {
			bits = 32
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
	}
	slices.SortFunc(prefixes, comparePrefixes)
	prefixes = slices.Compact(prefixes)
	formatted := make([]string, len(prefixes))
	for i, pfx := range prefixes {
		if (pfx.Addr().Is4() && pfx.Bits() == 32) || (pfx.Addr().Is6() && pfx.Bits() == 128) {
			formatted[i] = pfx.Addr().String()
		} else {
			formatted[i] = pfx.String()
		}
	}
	return prefixes, formatted, nil
}

// ValidateUpstream validates a target honeypot upstream ("host:port" or HTTP(S) URL).
func ValidateUpstream(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" || len(text) > 255 || strings.ContainsAny(text, " \t\r\n\"'\\;") {
		return "", errors.New("目标蜜罐上游地址无效")
	}
	if strings.HasPrefix(text, "http://") || strings.HasPrefix(text, "https://") {
		u, err := url.Parse(text)
		if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", errors.New("目标蜜罐上游 URL 不能包含账号、查询参数或片段")
		}
		if portText := u.Port(); portText != "" {
			if port, err := strconv.Atoi(portText); err != nil || port < 1 || port > 65535 {
				return "", errors.New("目标蜜罐上游端口必须在 1-65535 之间")
			}
		}
		return strings.TrimRight(text, "/"), nil
	}
	host, portText, err := net.SplitHostPort(text)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", errors.New("目标蜜罐上游须为 host:port 或 http(s)://host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("目标蜜罐上游端口必须在 1-65535 之间")
	}
	return net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port)), nil
}

// ExtractURLHostIP extracts a literal IP from an HTTP/HTTPS/SOCKS URL without DNS I/O.
func ExtractURLHostIP(rawURL string) (netip.Addr, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.IsValid() || addr.Is4In6() {
		return netip.Addr{}, false
	}
	return addr.WithZone(""), true
}

type guardRule struct {
	prefix netip.Prefix
	reason string
}

// ProtectedSet evaluates the fail-closed union of addresses and prefixes that
// must never be diverted in WAF traction or claimed as Dark IPs.
type ProtectedSet struct {
	coreRules  []guardRule // applies to BOTH WAF traction and Dark-IP migration
	assetRules []guardRule // applies additionally to Dark-IP migration
}

// ProtectedInputs gathers control-plane addresses for one network domain.
type ProtectedInputs struct {
	ServerURLs             []string
	DomainProtected        []string
	TrustedProxyCIDRs      []string
	NodeAddresses          []string // IP, PublicIP, PrivateIPs, PublicIPs, Interface CIDRs/IPs
	CoverageAddresses      []string
	KnownActiveAddrs       []string
	ActiveDarkIPLeases     []string
	PassivelyObservedAddrs []string
}

// BuildProtectedSet compiles ProtectedInputs into a deterministic ProtectedSet.
func BuildProtectedSet(in ProtectedInputs) *ProtectedSet {
	ps := &ProtectedSet{}
	for _, rawURL := range in.ServerURLs {
		if addr, ok := ExtractURLHostIP(rawURL); ok {
			ps.addCoreAddr(addr, ReasonServerControlIP)
		}
	}
	ps.addEntries(&ps.coreRules, in.DomainProtected, ReasonProtectedAddress)
	ps.addEntries(&ps.coreRules, in.TrustedProxyCIDRs, ReasonTrustedProxy)
	ps.addHostOrInterfaceEntries(&ps.coreRules, in.NodeAddresses, ReasonNodeInterfaceIP)

	ps.addEntries(&ps.assetRules, in.CoverageAddresses, ReasonCoverageBusinessIP)
	ps.addEntries(&ps.assetRules, in.KnownActiveAddrs, ReasonKnownActiveAsset)
	ps.addEntries(&ps.assetRules, in.ActiveDarkIPLeases, ReasonActiveDarkIPLease)
	ps.addEntries(&ps.assetRules, in.PassivelyObservedAddrs, ReasonPassivelyObservedHost)
	return ps
}

// AddPassivelyObservedHosts records zero-scan passively observed live host IPs
// so Dark-IP candidate previews exclude active hosts without probing the network.
func (ps *ProtectedSet) AddPassivelyObservedHosts(entries []string) {
	if ps == nil || len(entries) == 0 {
		return
	}
	ps.addEntries(&ps.assetRules, entries, ReasonPassivelyObservedHost)
}

func (ps *ProtectedSet) addCoreAddr(addr netip.Addr, reason string) {
	if !addr.IsValid() || addr.Is4In6() {
		return
	}
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	ps.coreRules = append(ps.coreRules, guardRule{prefix: netip.PrefixFrom(addr.WithZone(""), bits), reason: reason})
}

func (ps *ProtectedSet) addEntries(dst *[]guardRule, entries []string, reason string) {
	for _, raw := range entries {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		if strings.Contains(text, "/") {
			if pfx, err := netip.ParsePrefix(text); err == nil && !pfx.Addr().Is4In6() && pfx.Bits() > 0 {
				*dst = append(*dst, guardRule{prefix: pfx.Masked(), reason: reason})
			}
			continue
		}
		if addr, err := netip.ParseAddr(text); err == nil && !addr.Is4In6() {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			*dst = append(*dst, guardRule{prefix: netip.PrefixFrom(addr.WithZone(""), bits), reason: reason})
		}
	}
}

// Interface CIDRs like "192.0.2.10/24" protect the node's own host IP
// ("192.0.2.10/32"), not the entire /24 subnet where unused Dark IPs live!
func (ps *ProtectedSet) addHostOrInterfaceEntries(dst *[]guardRule, entries []string, reason string) {
	for _, raw := range entries {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		var addr netip.Addr
		if strings.Contains(text, "/") {
			if pfx, err := netip.ParsePrefix(text); err == nil {
				addr = pfx.Addr()
			}
		} else {
			addr, _ = netip.ParseAddr(text)
		}
		if addr.IsValid() && !addr.Is4In6() && !addr.IsUnspecified() {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			*dst = append(*dst, guardRule{prefix: netip.PrefixFrom(addr.WithZone(""), bits), reason: reason})
		}
	}
}

// CheckTraction verifies whether addr is protected from WAF L7 diversion.
func (ps *ProtectedSet) CheckTraction(addr netip.Addr) (bool, string) {
	if !IsUsableUnicastHost(addr) {
		return true, ReasonReservedOrNonUnicast
	}
	if ps == nil {
		return false, ""
	}
	for _, rule := range ps.coreRules {
		if rule.prefix.Contains(addr) {
			return true, rule.reason
		}
	}
	return false, ""
}

// CheckDarkIP verifies whether addr is protected or already occupied for Dark-IP migration.
func (ps *ProtectedSet) CheckDarkIP(addr netip.Addr) (bool, string) {
	if blocked, reason := ps.CheckTraction(addr); blocked {
		return true, reason
	}
	if ps == nil {
		return false, ""
	}
	for _, rule := range ps.assetRules {
		if rule.prefix.Contains(addr) {
			return true, rule.reason
		}
	}
	return false, ""
}

// ProtectedCIDRStrings returns canonical deduplicated CIDR prefixes (e.g.
// "192.0.2.1/32", "198.51.100.0/24") for Agent guardrails and PBR bypass rules.
func (ps *ProtectedSet) ProtectedCIDRStrings() []string {
	if ps == nil {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(ps.coreRules)+len(ps.assetRules))
	for _, r := range ps.coreRules {
		prefixes = append(prefixes, r.prefix.Masked())
	}
	for _, r := range ps.assetRules {
		if r.reason != ReasonActiveDarkIPLease {
			prefixes = append(prefixes, r.prefix.Masked())
		}
	}
	slices.SortFunc(prefixes, comparePrefixes)
	prefixes = slices.Compact(prefixes)
	out := make([]string, len(prefixes))
	for i, pfx := range prefixes {
		out[i] = pfx.String()
	}
	return out
}

// ExcludedIP explains why one address in a preview range was excluded.
type ExcludedIP struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
}

// CandidatePreview is the zero-scan Dark-IP set-subtraction result.
type CandidatePreview struct {
	CIDR       string       `json:"cidr"`
	Candidates []string     `json:"candidates"`
	Excluded   []ExcludedIP `json:"excluded"`
}

// PreviewDarkIPCandidates computes unused candidate Dark IPs from an authorized
// CIDR minus protected, active, coverage and node addresses (zero active scan).
func PreviewDarkIPCandidates(rawCIDR string, domainCIDRs []netip.Prefix, guard *ProtectedSet) (CandidatePreview, error) {
	pfx, err := ParseCanonicalPrefix(rawCIDR)
	if err != nil {
		return CandidatePreview{}, err
	}
	if len(domainCIDRs) > 0 && !prefixContainedByAny(pfx, domainCIDRs) {
		return CandidatePreview{}, errors.New("请求网段不在当前网络域的授权 CIDR 范围内")
	}
	maxBits := 128
	if pfx.Addr().Is4() {
		maxBits = 32
	}
	hostBits := maxBits - pfx.Bits()
	if hostBits > 10 {
		return CandidatePreview{}, fmt.Errorf("单次候选计算最多支持 %d 个地址（IPv4 请使用 /22 至 /32，IPv6 请使用 /118 至 /128）", MaxCandidatePreviewHosts)
	}
	totalSlots := 1 << hostBits
	out := CandidatePreview{
		CIDR:       pfx.String(),
		Candidates: make([]string, 0, totalSlots),
		Excluded:   make([]ExcludedIP, 0),
	}
	cur := pfx.Addr()
	for idx := 0; idx < totalSlots && cur.IsValid() && pfx.Contains(cur); idx++ {
		if isSubnetBoundary(pfx, cur) {
			out.Excluded = append(out.Excluded, ExcludedIP{IP: cur.String(), Reason: ReasonNetworkOrBroadcast})
		} else if blocked, reason := guard.CheckDarkIP(cur); blocked {
			out.Excluded = append(out.Excluded, ExcludedIP{IP: cur.String(), Reason: reason})
		} else {
			out.Candidates = append(out.Candidates, cur.String())
		}
		cur = cur.Next()
	}
	return out, nil
}

func isSubnetBoundary(pfx netip.Prefix, addr netip.Addr) bool {
	if addr.Is4() && pfx.Bits() < 31 {
		b := addr.As4()
		mask := ^uint32(0) >> pfx.Bits()
		host := binary.BigEndian.Uint32(b[:]) & mask
		return host == 0 || host == mask
	}
	if addr.Is6() && pfx.Bits() < 127 {
		// Subnet-router anycast address (all-zero host bits in RFC 4291).
		return addr == pfx.Masked().Addr()
	}
	return false
}

func prefixContainedByAny(target netip.Prefix, containers []netip.Prefix) bool {
	for _, c := range containers {
		if c.Addr().Is4() == target.Addr().Is4() && c.Bits() <= target.Bits() && c.Contains(target.Addr()) {
			return true
		}
	}
	return false
}

func comparePrefixes(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmpInt(a.Bits(), b.Bits())
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

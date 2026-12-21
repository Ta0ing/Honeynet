package steering

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	VendorHuaweiVRP  = "huawei_vrp"
	VendorH3CComware = "h3c_comware"
	VendorCiscoIOSXE = "cisco_ios_xe"
	VendorVyOSFRR    = "vyos_frr"
	VendorLinuxPBR   = "linux_pbr"

	DefaultRouteTableID = 58900
	DefaultRulePriority = 18900
	DefaultRouteTag     = 58900
)

var (
	identPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_./:-]{1,48}$`)
)

// DeviceMeta holds strictly validated router/PBR configuration parameters.
type DeviceMeta struct {
	VRF              string `json:"vrf,omitempty"`
	IngressInterface string `json:"ingress_interface,omitempty"`
	ACLID            string `json:"acl_id,omitempty"`
	PolicyName       string `json:"policy_name,omitempty"`
	RouteTableID     int    `json:"route_table_id,omitempty"`
	RulePriority     int    `json:"rule_priority,omitempty"`
	RouteTag         int    `json:"route_tag,omitempty"`
}

// SupportedVendors lists all declarative network device platforms.
func SupportedVendors() []string {
	return []string{VendorHuaweiVRP, VendorH3CComware, VendorCiscoIOSXE, VendorVyOSFRR, VendorLinuxPBR}
}

// SupportedDarkIPModes lists all supported Dark-IP steering modes.
func SupportedDarkIPModes() []string {
	return []string{protocol.DarkIPModeL3Sinkhole, protocol.DarkIPModeL3PBR, protocol.DarkIPModeL2Claim}
}

// ValidateDeviceMeta normalizes and strictly validates DeviceMeta against CLI injection.
func ValidateDeviceMeta(vendor, mode string, meta DeviceMeta) (DeviceMeta, error) {
	if !slices.Contains(SupportedVendors(), vendor) {
		return DeviceMeta{}, errors.New("不支持的网络设备类型")
	}
	if !slices.Contains(SupportedDarkIPModes(), mode) {
		return DeviceMeta{}, errors.New("不支持的空闲 IP 牵引模式")
	}
	meta.VRF = strings.TrimSpace(meta.VRF)
	if meta.VRF != "" && !identPattern.MatchString(meta.VRF) {
		return DeviceMeta{}, errors.New("VRF/VPN-Instance 名称仅允许 1-32 位字母、数字及 _.-")
	}
	meta.IngressInterface = strings.TrimSpace(meta.IngressInterface)
	if meta.IngressInterface != "" && !ifacePattern.MatchString(meta.IngressInterface) {
		return DeviceMeta{}, errors.New("入向接口名称格式无效")
	}
	meta.ACLID = strings.TrimSpace(meta.ACLID)
	if meta.ACLID == "" {
		if vendor == VendorHuaweiVRP || vendor == VendorH3CComware {
			meta.ACLID = "3900"
		} else {
			meta.ACLID = "HONEYNET_DARKIP"
		}
	}
	if !identPattern.MatchString(meta.ACLID) {
		return DeviceMeta{}, errors.New("ACL 编号或名称格式无效")
	}
	meta.PolicyName = strings.TrimSpace(meta.PolicyName)
	if meta.PolicyName == "" {
		meta.PolicyName = "HONEYNET_PBR"
	}
	if !identPattern.MatchString(meta.PolicyName) {
		return DeviceMeta{}, errors.New("策略名称仅允许 1-32 位字母、数字及 _.-")
	}
	if meta.RouteTableID == 0 {
		meta.RouteTableID = DefaultRouteTableID
	}
	if meta.RouteTableID < 1 || meta.RouteTableID > 65299 || meta.RouteTableID == 253 || meta.RouteTableID == 254 || meta.RouteTableID == 255 {
		return DeviceMeta{}, errors.New("路由表编号必须在 1-65299 之间且不得占用系统保留表 (253/254/255)")
	}
	if meta.RulePriority == 0 {
		meta.RulePriority = DefaultRulePriority
	}
	if meta.RulePriority < 100 || meta.RulePriority > 32700 {
		return DeviceMeta{}, errors.New("策略路由优先级必须在 100-32700 之间")
	}
	if meta.RouteTag == 0 {
		meta.RouteTag = DefaultRouteTag
	}
	if meta.RouteTag < 1 || meta.RouteTag > 65535 {
		return DeviceMeta{}, errors.New("路由标记 (Tag) 必须在 1-65535 之间")
	}
	return meta, nil
}

// DeviceRenderInput defines one Dark-IP lease command generation request.
type DeviceRenderInput struct {
	LeaseID        string
	Vendor         string
	Mode           string
	DarkIP         string
	NextHopIP      string
	Meta           DeviceMeta
	ProtectedCIDRs []string
	Guard          *ProtectedSet
}

// DeviceCommandPair holds paired deterministic Apply + Rollback configs and SHA-256 digests.
type DeviceCommandPair struct {
	Vendor               string `json:"vendor"`
	Mode                 string `json:"mode"`
	ApplyCommands        string `json:"apply_commands"`
	RollbackCommands     string `json:"rollback_commands"`
	ApplyDigest          string `json:"apply_digest"`
	RollbackDigest       string `json:"rollback_digest"`
	ProtectedBypassCount int    `json:"protected_bypass_count"`
}

// RenderDeviceCommands generates deterministic paired Apply and Rollback commands,
// failing closed on protected addresses and emitting protected bypass rules BEFORE redirects.
func RenderDeviceCommands(in DeviceRenderInput) (DeviceCommandPair, error) {
	meta, err := ValidateDeviceMeta(in.Vendor, in.Mode, in.Meta)
	if err != nil {
		return DeviceCommandPair{}, err
	}
	darkAddr, err := ParseCanonicalHostIP(in.DarkIP)
	if err != nil {
		return DeviceCommandPair{}, fmt.Errorf("空闲 IP 无效: %w", err)
	}
	nextHop, err := ParseCanonicalHostIP(in.NextHopIP)
	if err != nil {
		return DeviceCommandPair{}, fmt.Errorf("目标节点下一跳 IP 无效: %w", err)
	}
	if darkAddr.Is4() != nextHop.Is4() {
		return DeviceCommandPair{}, errors.New("空闲 IP 与下一跳节点 IP 必须同为 IPv4 或 IPv6")
	}
	if darkAddr == nextHop {
		return DeviceCommandPair{}, errors.New("空闲 IP 不能与目标节点下一跳 IP 相同")
	}
	if in.Guard != nil {
		if blocked, reason := in.Guard.CheckTraction(darkAddr); blocked {
			return DeviceCommandPair{}, fmt.Errorf("空闲 IP 命中受保护地址护栏 (%s)", reason)
		}
	}

	bypass := collectSameFamilyProtected(darkAddr.Is4(), nextHop, in.ProtectedCIDRs, in.Guard)
	for _, pfx := range bypass {
		if pfx.Contains(darkAddr) {
			return DeviceCommandPair{}, errors.New("空闲 IP 命中受保护网段护栏，拒绝生成牵引配置")
		}
	}

	shortID := sanitizeToken(in.LeaseID)
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	if shortID == "" {
		shortID = "lease"
	}

	var apply, rollback string
	switch in.Vendor {
	case VendorHuaweiVRP:
		apply, rollback = renderHuaweiVRP(in.Mode, darkAddr, nextHop, meta, bypass, shortID)
	case VendorH3CComware:
		apply, rollback = renderH3CComware(in.Mode, darkAddr, nextHop, meta, bypass, shortID)
	case VendorCiscoIOSXE:
		apply, rollback = renderCiscoIOSXE(in.Mode, darkAddr, nextHop, meta, bypass, shortID)
	case VendorVyOSFRR:
		apply, rollback = renderVyOSFRR(in.Mode, darkAddr, nextHop, meta, bypass, shortID)
	case VendorLinuxPBR:
		apply, rollback = renderLinuxPBR(in.Mode, darkAddr, nextHop, meta, bypass, shortID)
	default:
		return DeviceCommandPair{}, errors.New("不支持的网络设备类型")
	}

	return DeviceCommandPair{
		Vendor:               in.Vendor,
		Mode:                 in.Mode,
		ApplyCommands:        apply,
		RollbackCommands:     rollback,
		ApplyDigest:          sha256Hex(apply),
		RollbackDigest:       sha256Hex(rollback),
		ProtectedBypassCount: len(bypass),
	}, nil
}

func collectSameFamilyProtected(isV4 bool, nextHop netip.Addr, extra []string, guard *ProtectedSet) []netip.Prefix {
	raw := append([]string(nil), extra...)
	if guard != nil {
		raw = append(raw, guard.ProtectedCIDRStrings()...)
	}
	bits := 128
	if isV4 {
		bits = 32
	}
	prefixes := []netip.Prefix{netip.PrefixFrom(nextHop, bits)}
	for _, item := range raw {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(item)); err == nil && pfx.Addr().Is4() == isV4 && pfx.Bits() > 0 {
			prefixes = append(prefixes, pfx.Masked())
		}
	}
	slices.SortFunc(prefixes, comparePrefixes)
	prefixes = slices.Compact(prefixes)
	if len(prefixes) > 32 {
		prefixes = prefixes[:32]
	}
	return prefixes
}

func renderHuaweiVRP(mode string, dark, nextHop netip.Addr, meta DeviceMeta, bypass []netip.Prefix, shortID string) (string, string) {
	vrfOpt := ""
	if meta.VRF != "" {
		vrfOpt = "vpn-instance " + meta.VRF + " "
	}
	if mode != protocol.DarkIPModeL3PBR || !dark.Is4() {
		if dark.Is6() {
			apply := fmt.Sprintf("system-view\nipv6 route-static %s%s 128 %s tag %d description HONEYNET-%s\ncommit\nreturn\n",
				vrfOpt, dark, nextHop, meta.RouteTag, shortID)
			rb := fmt.Sprintf("system-view\nundo ipv6 route-static %s%s 128 %s\ncommit\nreturn\n",
				vrfOpt, dark, nextHop)
			return apply, rb
		}
		apply := fmt.Sprintf("system-view\nip route-static %s%s 255.255.255.255 %s tag %d description HONEYNET-%s\ncommit\nreturn\n",
			vrfOpt, dark, nextHop, meta.RouteTag, shortID)
		rb := fmt.Sprintf("system-view\nundo ip route-static %s%s 255.255.255.255 %s\ncommit\nreturn\n",
			vrfOpt, dark, nextHop)
		return apply, rb
	}
	iface := meta.IngressInterface
	if iface == "" {
		iface = "Vlanif10"
	}
	var a, r strings.Builder
	fmt.Fprintf(&a, "system-view\nacl number %s\n description HONEYNET-PROTECTED-FIRST-%s\n", meta.ACLID, shortID)
	ruleNo := 5
	for _, pfx := range bypass {
		fmt.Fprintf(&a, " rule %d deny ip source %s %s\n", ruleNo, pfx.Addr(), ipv4WildcardMask(pfx.Bits()))
		ruleNo += 5
	}
	fmt.Fprintf(&a, " rule %d permit ip destination %s 0\nquit\n", max(100, ruleNo), dark)
	fmt.Fprintf(&a, "traffic classifier %s_C operator or\n if-match acl %s\nquit\n", meta.PolicyName, meta.ACLID)
	fmt.Fprintf(&a, "traffic behavior %s_B\n redirect ip-nexthop %s\nquit\n", meta.PolicyName, nextHop)
	fmt.Fprintf(&a, "traffic policy %s\n classifier %s_C behavior %s_B\nquit\n", meta.PolicyName, meta.PolicyName, meta.PolicyName)
	fmt.Fprintf(&a, "interface %s\n traffic-policy %s inbound\nquit\ncommit\nreturn\n", iface, meta.PolicyName)

	fmt.Fprintf(&r, "system-view\ninterface %s\n undo traffic-policy inbound\nquit\n", iface)
	fmt.Fprintf(&r, "undo traffic policy %s\nundo traffic behavior %s_B\nundo traffic classifier %s_C\n", meta.PolicyName, meta.PolicyName, meta.PolicyName)
	fmt.Fprintf(&r, "acl number %s\n undo rule %d\nquit\ncommit\nreturn\n", meta.ACLID, max(100, ruleNo))
	return a.String(), r.String()
}

func renderH3CComware(mode string, dark, nextHop netip.Addr, meta DeviceMeta, bypass []netip.Prefix, shortID string) (string, string) {
	vrfOpt := ""
	if meta.VRF != "" {
		vrfOpt = "vpn-instance " + meta.VRF + " "
	}
	if mode != protocol.DarkIPModeL3PBR || !dark.Is4() {
		if dark.Is6() {
			apply := fmt.Sprintf("system-view\nipv6 route-static %s%s 128 %s tag %d description HONEYNET-%s\nreturn\n",
				vrfOpt, dark, nextHop, meta.RouteTag, shortID)
			rb := fmt.Sprintf("system-view\nundo ipv6 route-static %s%s 128 %s\nreturn\n", vrfOpt, dark, nextHop)
			return apply, rb
		}
		apply := fmt.Sprintf("system-view\nip route-static %s%s 32 %s tag %d description HONEYNET-%s\nreturn\n",
			vrfOpt, dark, nextHop, meta.RouteTag, shortID)
		rb := fmt.Sprintf("system-view\nundo ip route-static %s%s 32 %s\nreturn\n", vrfOpt, dark, nextHop)
		return apply, rb
	}
	iface := meta.IngressInterface
	if iface == "" {
		iface = "Vlan-interface10"
	}
	var a, r strings.Builder
	fmt.Fprintf(&a, "system-view\nacl advanced %s\n description HONEYNET-PROTECTED-FIRST-%s\n", meta.ACLID, shortID)
	ruleNo := 5
	for _, pfx := range bypass {
		fmt.Fprintf(&a, " rule %d deny ip source %s %s\n", ruleNo, pfx.Addr(), ipv4WildcardMask(pfx.Bits()))
		ruleNo += 5
	}
	fmt.Fprintf(&a, " rule %d permit ip destination %s 0\nquit\n", max(100, ruleNo), dark)
	fmt.Fprintf(&a, "policy-based-route %s permit node 10\n if-match acl %s\n apply next-hop %s\nquit\n", meta.PolicyName, meta.ACLID, nextHop)
	fmt.Fprintf(&a, "interface %s\n ip policy-based-route %s\nquit\nreturn\n", iface, meta.PolicyName)

	fmt.Fprintf(&r, "system-view\ninterface %s\n undo ip policy-based-route\nquit\n", iface)
	fmt.Fprintf(&r, "undo policy-based-route %s\nacl advanced %s\n undo rule %d\nquit\nreturn\n", meta.PolicyName, meta.ACLID, max(100, ruleNo))
	return a.String(), r.String()
}

func renderCiscoIOSXE(mode string, dark, nextHop netip.Addr, meta DeviceMeta, bypass []netip.Prefix, shortID string) (string, string) {
	vrfOpt := ""
	if meta.VRF != "" {
		vrfOpt = "vrf " + meta.VRF + " "
	}
	if mode != protocol.DarkIPModeL3PBR || !dark.Is4() {
		if dark.Is6() {
			apply := fmt.Sprintf("configure terminal\nipv6 route %s%s/128 %s tag %d name HONEYNET-%s\nend\n",
				vrfOpt, dark, nextHop, meta.RouteTag, shortID)
			rb := fmt.Sprintf("configure terminal\nno ipv6 route %s%s/128 %s\nend\n", vrfOpt, dark, nextHop)
			return apply, rb
		}
		apply := fmt.Sprintf("configure terminal\nip route %s%s 255.255.255.255 %s tag %d name HONEYNET-%s\nend\n",
			vrfOpt, dark, nextHop, meta.RouteTag, shortID)
		rb := fmt.Sprintf("configure terminal\nno ip route %s%s 255.255.255.255 %s\nend\n", vrfOpt, dark, nextHop)
		return apply, rb
	}
	iface := meta.IngressInterface
	if iface == "" {
		iface = "Vlan10"
	}
	var a, r strings.Builder
	fmt.Fprintf(&a, "configure terminal\nip access-list extended %s\n remark HONEYNET-PROTECTED-FIRST-%s\n", meta.ACLID, shortID)
	seq := 10
	for _, pfx := range bypass {
		if pfx.Bits() == 32 {
			fmt.Fprintf(&a, " %d deny ip host %s any\n", seq, pfx.Addr())
		} else {
			fmt.Fprintf(&a, " %d deny ip %s %s any\n", seq, pfx.Addr(), ipv4WildcardMask(pfx.Bits()))
		}
		seq += 10
	}
	fmt.Fprintf(&a, " %d permit ip any host %s\nexit\n", max(500, seq), dark)
	fmt.Fprintf(&a, "route-map %s permit 10\n match ip address %s\n set ip next-hop %s\nexit\n", meta.PolicyName, meta.ACLID, nextHop)
	fmt.Fprintf(&a, "interface %s\n ip policy route-map %s\nend\n", iface, meta.PolicyName)

	fmt.Fprintf(&r, "configure terminal\ninterface %s\n no ip policy route-map %s\nexit\n", iface, meta.PolicyName)
	fmt.Fprintf(&r, "no route-map %s permit 10\nip access-list extended %s\n no %d\nend\n", meta.PolicyName, meta.ACLID, max(500, seq))
	return a.String(), r.String()
}

func renderVyOSFRR(mode string, dark, nextHop netip.Addr, meta DeviceMeta, bypass []netip.Prefix, shortID string) (string, string) {
	bits := 128
	routeCmd := "route6"
	if dark.Is4() {
		bits = 32
		routeCmd = "route"
	}
	vrfPrefix := "protocols static"
	if meta.VRF != "" {
		vrfPrefix = "vrf name " + meta.VRF + " protocols static"
	}
	var a, r strings.Builder
	fmt.Fprintf(&a, "# VyOS / FRR Dark-IP Sinkhole (%s, protected_bypass=%d, lease=%s)\nconfigure\n", mode, len(bypass), shortID)
	for _, pfx := range bypass {
		fmt.Fprintf(&a, "# protected-bypass: %s (never sinkholed)\n", pfx)
	}
	fmt.Fprintf(&a, "set %s %s %s/%d next-hop %s tag %d\ncommit\nexit\n",
		vrfPrefix, routeCmd, dark, bits, nextHop, meta.RouteTag)

	fmt.Fprintf(&r, "configure\ndelete %s %s %s/%d\ncommit\nexit\n", vrfPrefix, routeCmd, dark, bits)
	return a.String(), r.String()
}

// renderLinuxPBR emits transit-router forwarding rules for an upstream Linux
// router using an isolated custom PBR table (default 58900) via the Agent's
// next-hop IP. Host-local RTN_LOCAL termination runs on the target Agent node
// itself in RT_TABLE_LOCAL (table local, 255) tagged with proto 190 so Linux
// validates outbound SYN-ACK/UDP source addresses cleanly.
func renderLinuxPBR(mode string, dark, nextHop netip.Addr, meta DeviceMeta, bypass []netip.Prefix, shortID string) (string, string) {
	ipFlag := "-4"
	nftFamily := "ip"
	nftAddrType := "ipv4_addr"
	bits := 32
	if dark.Is6() {
		ipFlag = "-6"
		nftFamily = "ip6"
		nftAddrType = "ipv6_addr"
		bits = 128
	}
	bypassElems := make([]string, 0, len(bypass))
	for _, pfx := range bypass {
		bypassElems = append(bypassElems, pfx.String())
	}
	var a, r strings.Builder
	fmt.Fprintf(&a, "# Upstream Linux transit router iproute2 + nftables isolated PBR table (table=%d prio=%d lease=%s; Agent node installs local sinkhole in table local proto 190)\n", meta.RouteTableID, meta.RulePriority, shortID)
	a.WriteString("nft add table inet honeynet_pbr\n")
	fmt.Fprintf(&a, "nft 'add set inet honeynet_pbr protected_%s { type %s; flags interval; }'\n", nftFamily, nftAddrType)
	if len(bypassElems) > 0 {
		fmt.Fprintf(&a, "nft 'add element inet honeynet_pbr protected_%s { %s }'\n", nftFamily, strings.Join(bypassElems, ", "))
	}
	fmt.Fprintf(&a, "nft 'add set inet honeynet_pbr dark_%s { type %s; }'\n", nftFamily, nftAddrType)
	fmt.Fprintf(&a, "nft 'add element inet honeynet_pbr dark_%s { %s }'\n", nftFamily, dark)
	a.WriteString("nft 'add chain inet honeynet_pbr prerouting { type filter hook prerouting priority mangle; policy accept; }'\n")
	// Protected source/destination addresses ALWAYS return BEFORE dark-IP fwmark!
	fmt.Fprintf(&a, "nft 'add rule inet honeynet_pbr prerouting %s saddr @protected_%s return'\n", nftFamily, nftFamily)
	fmt.Fprintf(&a, "nft 'add rule inet honeynet_pbr prerouting %s daddr @protected_%s return'\n", nftFamily, nftFamily)
	fmt.Fprintf(&a, "nft 'add rule inet honeynet_pbr prerouting %s daddr @dark_%s meta mark set 0x5890'\n", nftFamily, nftFamily)
	fmt.Fprintf(&a, "ip %s route replace %s/%d via %s table %d proto 190\n", ipFlag, dark, bits, nextHop, meta.RouteTableID)
	fmt.Fprintf(&a, "ip %s rule list | grep -Fq 'fwmark 0x5890 lookup %d' || ip %s rule add pref %d fwmark 0x5890 lookup %d\n",
		ipFlag, meta.RouteTableID, ipFlag, meta.RulePriority, meta.RouteTableID)

	fmt.Fprintf(&r, "# Rollback single Dark-IP lease %s (full teardown: nft delete table inet honeynet_pbr)\n", shortID)
	fmt.Fprintf(&r, "nft 'delete element inet honeynet_pbr dark_%s { %s }' 2>/dev/null || true\n", nftFamily, dark)
	fmt.Fprintf(&r, "ip %s route del %s/%d via %s table %d 2>/dev/null || true\n", ipFlag, dark, bits, nextHop, meta.RouteTableID)
	return a.String(), r.String()
}

func ipv4WildcardMask(bits int) string {
	mask := ^uint32(0) >> bits
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], mask)
	return netip.AddrFrom4(out).String()
}

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

package netinfo

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// CollectInterfaces enumerates host network interfaces with canonical CIDR
// prefixes, link flags, and default-route affinity using pure Go.
func CollectInterfaces() []protocol.NetworkInterface {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	defaultIface, _ := defaultRouteInfo()
	items := make([]protocol.NetworkInterface, 0, len(interfaces))
	for _, iface := range interfaces {
		addrs, _ := iface.Addrs()
		var ipv4, ipv6 []string
		for _, address := range addrs {
			pfx, ok := addrToPrefix(address)
			if !ok {
				continue
			}
			if pfx.Addr().Is4() {
				ipv4 = appendUnique(ipv4, pfx.String())
			} else {
				ipv6 = appendUnique(ipv6, pfx.String())
			}
		}
		slices.Sort(ipv4)
		slices.Sort(ipv6)
		up := iface.Flags&net.FlagUp != 0
		items = append(items, protocol.NetworkInterface{
			Name:         iface.Name,
			MAC:          strings.ToLower(iface.HardwareAddr.String()),
			MTU:          iface.MTU,
			Up:           up,
			Flags:        interfaceFlags(iface.Flags),
			IPv4CIDRs:    ipv4,
			IPv6CIDRs:    ipv6,
			DefaultRoute: defaultIface != "" && iface.Name == defaultIface,
			Kind:         classifyInterface(iface),
		})
	}
	slices.SortFunc(items, func(a, b protocol.NetworkInterface) int {
		if a.DefaultRoute != b.DefaultRoute {
			if a.DefaultRoute {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return items
}

// LocalIPs returns sorted global unicast IPv4 addresses followed by IPv6
// addresses across all up non-loopback interfaces (preserving legacy order).
func LocalIPs() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ipv4, ipv6 []string
	seen := make(map[string]struct{})
	for _, item := range interfaces {
		if item.Flags&net.FlagUp == 0 || item.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := item.Addrs()
		for _, address := range addrs {
			ip := extractIP(address)
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			text := ip.String()
			if _, exists := seen[text]; exists {
				continue
			}
			seen[text] = struct{}{}
			if ip.To4() != nil {
				ipv4 = append(ipv4, text)
			} else {
				ipv6 = append(ipv6, text)
			}
		}
	}
	return append(ipv4, ipv6...)
}

// HostProtectedAddrs returns all currently assigned local host IPs plus the
// detected default gateway IP (when available) so Dark-IP guards never claim
// live host or gateway addresses.
func HostProtectedAddrs() []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	add := func(addr netip.Addr) {
		addr = addr.Unmap().WithZone("")
		if addr.IsValid() {
			seen[addr] = struct{}{}
		}
	}
	if _, gw := defaultRouteInfo(); gw.IsValid() {
		add(gw)
	}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			addrs, _ := iface.Addrs()
			for _, raw := range addrs {
				if pfx, ok := addrToPrefix(raw); ok {
					add(pfx.Addr())
				}
			}
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for addr := range seen {
		out = append(out, addr)
	}
	return out
}

func addrToPrefix(address net.Addr) (netip.Prefix, bool) {
	switch value := address.(type) {
	case *net.IPNet:
		addr, ok := netip.AddrFromSlice(value.IP)
		if !ok {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		ones, bits := value.Mask.Size()
		if bits == 0 {
			if addr.Is4() {
				ones = 32
			} else {
				ones = 128
			}
		} else if addr.Is4() && bits == 128 && ones >= 96 {
			ones -= 96
		}
		return netip.PrefixFrom(addr, ones), true
	case *net.IPAddr:
		addr, ok := netip.AddrFromSlice(value.IP)
		if !ok {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		bits := 128
		if addr.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(addr, bits), true
	default:
		return netip.Prefix{}, false
	}
}

func extractIP(address net.Addr) net.IP {
	switch value := address.(type) {
	case *net.IPNet:
		return value.IP
	case *net.IPAddr:
		return value.IP
	default:
		return nil
	}
}

func interfaceFlags(flags net.Flags) []string {
	var out []string
	if flags&net.FlagUp != 0 {
		out = append(out, "up")
	}
	if flags&net.FlagBroadcast != 0 {
		out = append(out, "broadcast")
	}
	if flags&net.FlagLoopback != 0 {
		out = append(out, "loopback")
	}
	if flags&net.FlagPointToPoint != 0 {
		out = append(out, "pointtopoint")
	}
	if flags&net.FlagMulticast != 0 {
		out = append(out, "multicast")
	}
	if flags&net.FlagRunning != 0 {
		out = append(out, "running")
	}
	return out
}

func classifyInterface(iface net.Interface) string {
	name := strings.ToLower(strings.TrimSpace(iface.Name))
	switch {
	case iface.Flags&net.FlagLoopback != 0 || name == "lo" || strings.HasPrefix(name, "lo"):
		return "loopback"
	case strings.Contains(name, ".") || strings.HasPrefix(name, "vlan"):
		return "vlan"
	case strings.HasPrefix(name, "br") || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "cni") || strings.HasPrefix(name, "virbr") || strings.HasPrefix(name, "bridge"):
		return "bridge"
	case iface.Flags&net.FlagPointToPoint != 0 || strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap") || strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "gre"):
		return "tunnel"
	case strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "dummy") || strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw") || strings.HasPrefix(name, "anpi"):
		return "virtual"
	default:
		return "physical"
	}
}

func appendUnique(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

// probeDefaultInterfaceByDial resolves the preferred outbound NIC without
// sending any packet (UDP connect only consults the OS routing table).
func probeDefaultInterfaceByDial() string {
	for _, target := range []string{"192.0.2.1:53", "[2001:db8::1]:53"} {
		conn, err := net.Dial("udp", target)
		if err != nil {
			continue
		}
		localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if !ok || localAddr == nil || localAddr.IP == nil {
			continue
		}
		targetAddr, ok := netip.AddrFromSlice(localAddr.IP)
		if !ok {
			continue
		}
		targetAddr = targetAddr.Unmap()
		if name := interfaceForAddr(targetAddr); name != "" {
			return name
		}
	}
	return ""
}

func interfaceForAddr(target netip.Addr) string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, raw := range addrs {
			if pfx, ok := addrToPrefix(raw); ok && pfx.Addr() == target {
				return iface.Name
			}
		}
	}
	return ""
}

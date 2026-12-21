package pots

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type listenSpec struct {
	Network            string
	Address            string
	BindInterface      string
	BindInterfaceIndex int
	Freebind           bool
	IPv6               bool
}

func resolveListenSpec(network string, target protocol.PotTarget) (listenSpec, error) {
	if target.Port < 0 || target.Port > 65535 {
		return listenSpec{}, fmt.Errorf("invalid port %d", target.Port)
	}
	var bindIP string
	var hasBind bool
	if raw, exists := target.Config["bind"]; exists && raw != nil {
		text, ok := raw.(string)
		if !ok {
			return listenSpec{}, errors.New("bind address must be a string")
		}
		text = strings.TrimSpace(text)
		if text != "" {
			normalized, valid := normalizeBindIP(text)
			if !valid {
				return listenSpec{}, fmt.Errorf("invalid bind address %q", text)
			}
			bindIP = normalized
			hasBind = true
		}
	}

	var bindIface string
	var bindIfaceIndex int
	if raw, exists := target.Config["bind_interface"]; exists && raw != nil {
		text, ok := raw.(string)
		if !ok {
			return listenSpec{}, errors.New("bind_interface must be a string")
		}
		bindIface = strings.TrimSpace(text)
	}

	var freebind bool
	if raw, exists := target.Config["freebind"]; exists && raw != nil {
		value, ok := raw.(bool)
		if !ok {
			return listenSpec{}, errors.New("freebind must be a boolean")
		}
		freebind = value
	}
	if freebind && !supportsFreebind() {
		return listenSpec{}, errors.New("freebind is not supported on this platform")
	}

	preferIPv6 := false
	if raw, exists := target.Config["bind_family"]; exists && raw != nil {
		if text, ok := raw.(string); ok && strings.EqualFold(strings.TrimSpace(text), "ipv6") {
			preferIPv6 = true
		}
	}

	if bindIface != "" {
		iface, err := net.InterfaceByName(bindIface)
		if err != nil {
			return listenSpec{}, fmt.Errorf("bind_interface %q not found: %w", bindIface, err)
		}
		if iface.Flags&net.FlagUp == 0 {
			return listenSpec{}, fmt.Errorf("bind_interface %q is down", bindIface)
		}
		bindIfaceIndex = iface.Index
		addrs, err := interfaceIPs(iface)
		if err != nil {
			return listenSpec{}, fmt.Errorf("inspect bind_interface %q: %w", bindIface, err)
		}
		if hasBind {
			parsed := parseCanonicalAddr(bindIP)
			if !freebind && parsed.IsValid() && !parsed.IsUnspecified() && !containsAddr(addrs, parsed) {
				return listenSpec{}, fmt.Errorf("bind address %s is not assigned to interface %s", bindIP, bindIface)
			}
		} else {
			selected, ok := selectInterfaceIP(addrs, preferIPv6)
			if !ok {
				if freebind {
					if preferIPv6 {
						bindIP = "::"
					} else {
						bindIP = "0.0.0.0"
					}
				} else {
					return listenSpec{}, fmt.Errorf("bind_interface %q has no usable IP address", bindIface)
				}
			} else {
				bindIP = selected.String()
				hasBind = true
			}
		}
	}

	if !hasBind {
		if preferIPv6 {
			bindIP = "::"
		} else {
			bindIP = "0.0.0.0"
		}
	}

	parsed := parseCanonicalAddr(bindIP)
	isIPv6 := parsed.IsValid() && parsed.Is6()
	effectiveNetwork := network
	if isIPv6 && (network == "tcp" || network == "udp") {
		if parsed.IsUnspecified() {
			// "::" keeps dual-stack behavior where supported by the OS.
			effectiveNetwork = network
		} else {
			effectiveNetwork = network + "6"
		}
	} else if !isIPv6 && (network == "tcp" || network == "udp") && (freebind || bindIface != "") {
		effectiveNetwork = network + "4"
	}

	return listenSpec{
		Network:            effectiveNetwork,
		Address:            net.JoinHostPort(bindIP, strconv.Itoa(target.Port)),
		BindInterface:      bindIface,
		BindInterfaceIndex: bindIfaceIndex,
		Freebind:           freebind,
		IPv6:               isIPv6,
	}, nil
}

func listenTCP(ctx context.Context, target protocol.PotTarget) (net.Listener, error) {
	spec, err := resolveListenSpec("tcp", target)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: socketControl(spec)}
	ln, err := lc.Listen(ctx, spec.Network, spec.Address)
	if err != nil {
		return nil, err
	}
	if cfg, ok := protocol.DecodeTractionWireConfig(target.Config); ok && cfg.ProxyProtocol != protocol.ProxyProtocolOff {
		wrapped, err := newProxyProtoListener(ln, cfg)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		return wrapped, nil
	}
	return ln, nil
}

func listenUDP(ctx context.Context, target protocol.PotTarget) (net.PacketConn, error) {
	spec, err := resolveListenSpec("udp", target)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: socketControl(spec)}
	return lc.ListenPacket(ctx, spec.Network, spec.Address)
}

func parseCanonicalAddr(raw string) netip.Addr {
	cleaned := strings.Trim(strings.TrimSpace(raw), "[]")
	if idx := strings.LastIndex(cleaned, "%"); idx > 0 && strings.Contains(cleaned[:idx], ":") {
		cleaned = cleaned[:idx]
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func interfaceIPs(iface *net.Interface) ([]netip.Addr, error) {
	rawAddrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(rawAddrs))
	for _, raw := range rawAddrs {
		var ip net.IP
		switch v := raw.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}

func containsAddr(list []netip.Addr, target netip.Addr) bool {
	target = target.Unmap().WithZone("")
	for _, item := range list {
		if item.Unmap().WithZone("") == target {
			return true
		}
	}
	return false
}

func selectInterfaceIP(addrs []netip.Addr, preferIPv6 bool) (netip.Addr, bool) {
	match := func(wantV6, globalOnly bool) (netip.Addr, bool) {
		for _, addr := range addrs {
			if addr.Is6() != wantV6 {
				continue
			}
			if globalOnly && (!addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast() || addr.IsLoopback()) {
				continue
			}
			return addr, true
		}
		return netip.Addr{}, false
	}
	if addr, ok := match(preferIPv6, true); ok {
		return addr, true
	}
	if addr, ok := match(!preferIPv6, true); ok {
		return addr, true
	}
	if addr, ok := match(preferIPv6, false); ok {
		return addr, true
	}
	return match(!preferIPv6, false)
}

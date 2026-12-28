package client

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const defaultSSHManagementPort = 22

var collectLocalListenPorts = defaultCollectLocalListenPorts

type darkIPApplyWire struct {
	protocol.DarkIPApply
	CatchAllPorts         bool   `json:"catch_all_ports,omitempty"`
	CatchAllBanner        string `json:"catch_all_banner,omitempty"`
	CatchAllFallbackPorts []int  `json:"catch_all_fallback_ports,omitempty"`
	CatchAllExcludedPorts []int  `json:"catch_all_excluded_ports,omitempty"`
}

func (c *Client) applyDarkIPCommand(ctx context.Context, session *wsSession, envelope wsEnvelope) error {
	var wire darkIPApplyWire
	if err := json.Unmarshal(envelope.Payload, &wire); err != nil || envelope.ID == "" {
		return errors.New("invalid dark-IP command envelope")
	}
	var selfCatchAll []int
	var livePorts []int
	if wire.CatchAllPorts && c.darkip != nil {
		selfCatchAll = append(selfCatchAll, c.darkip.CatchAllBoundPorts()...)
		selfCatchAll = append(selfCatchAll, c.darkip.CatchAllBoundUDPPorts()...)
		if collectLocalListenPorts != nil {
			livePorts = collectLocalListenPorts()
		}
	}
	catchAll := darkip.CatchAllConfig{
		Enabled:       wire.CatchAllPorts,
		Banner:        wire.CatchAllBanner,
		FallbackPorts: wire.CatchAllFallbackPorts,
		ExcludedPorts: mergeCatchAllExcludedPorts(wire.CatchAllExcludedPorts, c.cfg, selfCatchAll, livePorts),
	}
	receipt := c.darkip.ApplyWithCatchAll(ctx, wire.DarkIPApply, envelope.ID, catchAll)
	return session.write("result", receipt)
}

func (c *Client) handleAsyncDarkIPYield(receipt protocol.DarkIPReceipt) {
	c.sessionMu.RLock()
	session := c.activeSession
	c.sessionMu.RUnlock()
	if session == nil {
		return
	}
	_ = session.write("result", receipt)
	session.requestHeartbeat()
}

func mergeCatchAllExcludedPorts(serverExcluded []int, cfg *config.Config, selfCatchAllPorts []int, liveListenPorts []int) []int {
	localIPSet := localInterfaceAddrSet()
	ports := make([]int, 0, len(serverExcluded)+len(liveListenPorts)+4)
	ports = append(ports, serverExcluded...)
	ports = append(ports, defaultSSHManagementPort)

	if cfg != nil {
		if port, ok := localURLPort(cfg.AgentURL, localIPSet, true); ok {
			ports = append(ports, port)
		}
		if port, ok := localURLPort(cfg.ServerURL, localIPSet, false); ok {
			ports = append(ports, port)
		}
		if port, ok := listenAddrPort(cfg.SandboxListenAddr); ok {
			ports = append(ports, port)
		}
	}

	selfSet := make(map[int]struct{}, len(selfCatchAllPorts))
	for _, p := range selfCatchAllPorts {
		if p >= 1 && p <= 65535 {
			selfSet[p] = struct{}{}
		}
	}
	for _, p := range liveListenPorts {
		if p < 1 || p > 65535 {
			continue
		}
		if _, isSelf := selfSet[p]; isSelf {
			continue
		}
		ports = append(ports, p)
	}

	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func localURLPort(rawURL string, localIPSet map[netip.Addr]struct{}, agentDefault bool) (int, bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return 0, false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return 0, false
	}
	if !isLocalManagementHost(parsed.Hostname(), localIPSet) {
		return 0, false
	}
	if p := parsed.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err == nil && port >= 1 && port <= 65535 {
			return port, true
		}
		return 0, false
	}
	if agentDefault {
		return int(controlPortFromAgentURL(rawURL)), true
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https", "wss":
		return 443, true
	case "http", "ws":
		return 80, true
	default:
		return 0, false
	}
}

func listenAddrPort(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	_, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func isLocalManagementHost(host string, localIPSet map[netip.Addr]struct{}) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() || addr.IsUnspecified() {
		return true
	}
	_, ok := localIPSet[addr]
	return ok
}

func localInterfaceAddrSet() map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, raw := range addrs {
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
			out[addr.Unmap().WithZone("")] = struct{}{}
		}
	}
	return out
}

func defaultCollectLocalListenPorts() []int {
	if runtime.GOOS != "linux" {
		return nil
	}
	specs := []struct {
		path  string
		isUDP bool
		isV6  bool
	}{
		{path: "/proc/net/tcp", isUDP: false, isV6: false},
		{path: "/proc/net/tcp6", isUDP: false, isV6: true},
		{path: "/proc/net/udp", isUDP: true, isV6: false},
		{path: "/proc/net/udp6", isUDP: true, isV6: true},
	}
	var ports []int
	for _, sp := range specs {
		f, err := os.Open(sp.path)
		if err != nil {
			continue
		}
		ports = append(ports, parseProcNetPorts(io.LimitReader(f, 1<<20), sp.isUDP, sp.isV6)...)
		_ = f.Close()
	}
	return ports
}

func parseProcNetPorts(r io.Reader, isUDP bool, isV6 bool) []int {
	var ports []int
	scanner := bufio.NewScanner(r)
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			if line == "" || strings.HasPrefix(line, "sl") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		state := strings.ToUpper(fields[3])
		if !isUDP && state != "0A" {
			continue
		}
		if isUDP && state != "07" {
			continue
		}
		localIP, localPort, ok := parseProcNetAddrPort(fields[1], isV6)
		if !ok || localPort < 1 || localPort > 65535 || localIP.IsLoopback() {
			continue
		}
		if isUDP {
			remIP, remPort, remOK := parseProcNetAddrPort(fields[2], isV6)
			if !remOK || remPort != 0 || !remIP.IsUnspecified() {
				continue
			}
		}
		ports = append(ports, localPort)
	}
	return ports
}

func parseProcNetAddrPort(token string, isV6 bool) (netip.Addr, int, bool) {
	ipHex, portHex, ok := strings.Cut(token, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isV6 && len(raw) == 4 {
		// Linux /proc/net/tcp encodes IPv4 address in host byte order (little-endian on LE hosts).
		b := [4]byte{raw[3], raw[2], raw[1], raw[0]}
		return netip.AddrFrom4(b), int(portVal), true
	}
	if isV6 && len(raw) == 16 {
		var b [16]byte
		for word := 0; word < 4; word++ {
			off := word * 4
			b[off+0] = raw[off+3]
			b[off+1] = raw[off+2]
			b[off+2] = raw[off+1]
			b[off+3] = raw[off+0]
		}
		return netip.AddrFrom16(b).Unmap(), int(portVal), true
	}
	return netip.Addr{}, 0, false
}

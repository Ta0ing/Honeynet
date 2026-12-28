package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
)

const (
	sandboxDialTimeout  = 5 * time.Second
	sandboxIdleTimeout  = 5 * time.Minute
	sandboxAttrGraceTTL = 5 * time.Second
)

type edgeConnKey struct {
	targetID string
	proto    string
	srcPort  int
}

type edgeConnEntry struct {
	dialIP      string
	remoteIP    string
	remotePort  int
	origDstIP   string
	origDstPort uint16
	attr        tunnel.EdgeAttribution
	timer       *time.Timer
}

// HandleSandboxStream wraps an authenticated edge_lite tunnel stream through
// pots.WrapProxyAttributedConn and relays untouched raw L4 bytes (preserving
// real TLS ClientHello / SSH_MSG_KEXINIT for JA3/HASSH) directly into the
// matching active PotTarget listener while restoring real attacker endpoints
// and edge_forward provenance on emitted events.
func (r *Runtime) HandleSandboxStream(ctx context.Context, edgeConn *tunnel.EdgeAttributedConn) error {
	if edgeConn == nil {
		return errors.New("nil edge tunnel stream")
	}
	attr := edgeConn.Attribution()
	attributed := pots.WrapProxyAttributedConn(edgeConn, edgeConn.RemoteAddr(), edgeConn.LocalAddr(), attr.ProxyPeer, &attr.Provenance)
	defer attributed.Close()

	target, err := r.resolveSandboxTarget(attr.TargetPotID, attr.OrigDstPort)
	if err != nil {
		return err
	}

	proto := strings.ToLower(strings.TrimSpace(edgeConn.OpenMeta().Protocol))
	if proto != "udp" {
		proto = "tcp"
	}
	dialAddr := sandboxTargetDialAddr(target)
	remoteIP, remotePort := splitCanonicalEndpoint(attributed.RemoteAddr())
	origIP, origPort := splitCanonicalEndpoint(attributed.LocalAddr())
	if origIP == "" {
		origIP = attr.OrigDstIP
	}
	if origPort == 0 {
		origPort = int(attr.OrigDstPort)
	}

	dialer := &net.Dialer{Timeout: sandboxDialTimeout}
	localConn, err := dialer.DialContext(ctx, proto, dialAddr)
	if err != nil {
		return fmt.Errorf("dial active pot %s (%s): %w", target.ID, dialAddr, err)
	}
	defer localConn.Close()

	dialIP, localPort := splitCanonicalEndpoint(localConn.LocalAddr())
	key := edgeConnKey{targetID: target.ID, proto: proto, srcPort: localPort}
	entry := &edgeConnEntry{
		dialIP:      dialIP,
		remoteIP:    remoteIP,
		remotePort:  remotePort,
		origDstIP:   origIP,
		origDstPort: uint16(origPort),
		attr:        attr,
	}
	r.registerEdgeConn(key, entry)
	defer r.scheduleEdgeConnRemoval(key, entry)

	if proto == "udp" {
		return relaySandboxUDP(ctx, attributed, localConn, sandboxIdleTimeout)
	}
	return relaySandboxTCP(ctx, attributed, localConn, sandboxIdleTimeout)
}

func (r *Runtime) resolveSandboxTarget(targetPotID string, origDstPort uint16) (protocol.PotTarget, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id := strings.TrimSpace(targetPotID); id != "" {
		if item := r.instances[id]; item != nil && item.running() {
			return item.target, nil
		}
		return protocol.PotTarget{}, fmt.Errorf("target pot %q is not running", id)
	}
	if origDstPort == 0 {
		return protocol.PotTarget{}, errors.New("edge stream missing target_pot_id and orig_dst_port")
	}
	for _, item := range r.instances {
		if item.running() && item.target.Port == int(origDstPort) {
			return item.target, nil
		}
	}
	return protocol.PotTarget{}, fmt.Errorf("no running pot listening for port %d", origDstPort)
}

func (r *Runtime) registerEdgeConn(key edgeConnKey, entry *edgeConnEntry) {
	r.edgeMu.Lock()
	if r.edgeConns == nil {
		r.edgeConns = make(map[edgeConnKey]*edgeConnEntry)
	}
	if prev := r.edgeConns[key]; prev != nil && prev.timer != nil {
		prev.timer.Stop()
	}
	r.edgeConns[key] = entry
	r.edgeMu.Unlock()
}

func (r *Runtime) scheduleEdgeConnRemoval(key edgeConnKey, entry *edgeConnEntry) {
	r.edgeMu.Lock()
	defer r.edgeMu.Unlock()
	if r.edgeConns[key] != entry {
		return
	}
	entry.timer = time.AfterFunc(sandboxAttrGraceTTL, func() {
		r.edgeMu.Lock()
		if r.edgeConns[key] == entry {
			delete(r.edgeConns, key)
		}
		r.edgeMu.Unlock()
	})
}

func (r *Runtime) applyEdgeAttribution(targetID string, ev *protocol.Event) bool {
	if ev == nil || ev.Src.Port == 0 {
		return false
	}
	srcAddr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ev.Src.IP), "[]"))
	if err != nil || !srcAddr.IsValid() {
		return false
	}
	srcAddr = srcAddr.Unmap().WithZone("")
	if !srcAddr.IsLoopback() {
		// Fast reject: only local loopback dials can match edge-forwarded streams.
		r.edgeMu.Lock()
		hasEntries := len(r.edgeConns) > 0
		r.edgeMu.Unlock()
		if !hasEntries {
			return false
		}
	}

	protos := candidateTransports(ev)
	r.edgeMu.Lock()
	var match *edgeConnEntry
	for _, proto := range protos {
		entry := r.edgeConns[edgeConnKey{targetID: targetID, proto: proto, srcPort: ev.Src.Port}]
		if entry == nil {
			continue
		}
		if entry.dialIP == srcAddr.String() || srcAddr.IsLoopback() {
			match = entry
			break
		}
	}
	r.edgeMu.Unlock()
	if match == nil {
		return false
	}

	ev.Src = protocol.Endpoint{IP: match.remoteIP, Port: match.remotePort}
	dstPort := int(match.origDstPort)
	if dstPort == 0 {
		dstPort = ev.Dst.Port
	}
	ev.Dst = protocol.Endpoint{IP: match.origDstIP, Port: dstPort}

	protocol.AttachProvenance(ev, protocol.Provenance{
		IngressMode: protocol.IngressEdgeForward,
		DomainID:    match.attr.NetworkDomainID,
		VerifiedBy:  match.attr.Provenance.VerifiedBy,
		ProxyPeerIP: match.attr.Provenance.ProxyPeerIP,
		LeaseID:     match.attr.DarkIPLeaseID,
		MigratedIP:  match.origDstIP,
		EdgeNodeID:  match.attr.EdgeNodeID,
		EdgeRouteID: match.attr.EdgeRouteID,
		OrigDstPort: match.origDstPort,
	})
	ev.Payload["edge_node_id"] = match.attr.EdgeNodeID
	if match.attr.EdgeRouteID != "" {
		ev.Payload["edge_route_id"] = match.attr.EdgeRouteID
	}
	if match.origDstPort > 0 {
		ev.Payload["orig_dst_port"] = match.origDstPort
	}
	return true
}

func candidateTransports(ev *protocol.Event) []string {
	if ev.Payload != nil {
		if raw, ok := ev.Payload["protocol"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "udp":
				return []string{"udp"}
			case "tcp":
				return []string{"tcp"}
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(ev.Service)) {
	case "coap", "tftp", "snmp", "bacnet":
		return []string{"udp"}
	case "dns":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

func sandboxTargetDialAddr(target protocol.PotTarget) string {
	host := "127.0.0.1"
	if raw, ok := target.Config["bind"].(string); ok {
		cleaned := strings.Trim(strings.TrimSpace(raw), "[]")
		if addr, err := netip.ParseAddr(cleaned); err == nil && addr.IsValid() {
			addr = addr.Unmap()
			if !addr.IsUnspecified() {
				host = addr.String()
			} else if addr.Is6() {
				host = "::1"
			}
		}
	} else if fam, ok := target.Config["bind_family"].(string); ok && strings.EqualFold(strings.TrimSpace(fam), "ipv6") {
		host = "::1"
	}
	return net.JoinHostPort(host, strconv.Itoa(target.Port))
}

func splitCanonicalEndpoint(addr net.Addr) (string, int) {
	if addr == nil {
		return "", 0
	}
	switch v := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap().WithZone("").String(), v.Port
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap().WithZone("").String(), v.Port
		}
	}
	host, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		return strings.Trim(strings.TrimSpace(addr.String()), "[]"), 0
	}
	port, _ := strconv.Atoi(portText)
	cleaned := strings.Trim(strings.TrimSpace(host), "[]")
	if ip, err := netip.ParseAddr(cleaned); err == nil && ip.IsValid() {
		cleaned = ip.Unmap().WithZone("").String()
	}
	return cleaned, port
}

func relaySandboxTCP(ctx context.Context, remote, local net.Conn, idle time.Duration) error {
	stop := context.AfterFunc(ctx, func() {
		_ = remote.Close()
		_ = local.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	var errR2L, errL2R error
	go func() {
		defer wg.Done()
		errR2L = copyWithDeadline(local, remote, idle)
		closeWriteConn(local)
	}()
	go func() {
		defer wg.Done()
		errL2R = copyWithDeadline(remote, local, idle)
		closeWriteConn(remote)
	}()
	wg.Wait()
	if errR2L != nil && !errors.Is(errR2L, net.ErrClosed) && !errors.Is(errR2L, io.EOF) {
		return errR2L
	}
	if errL2R != nil && !errors.Is(errL2R, net.ErrClosed) && !errors.Is(errL2R, io.EOF) {
		return errL2R
	}
	return nil
}

func relaySandboxUDP(ctx context.Context, stream net.Conn, local net.Conn, idle time.Duration) error {
	stop := context.AfterFunc(ctx, func() {
		_ = stream.Close()
		_ = local.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			if idle > 0 {
				_ = stream.SetReadDeadline(time.Now().Add(idle))
			}
			dgram, err := tunnel.ReadDatagram(stream, 65507)
			if err != nil {
				_ = local.Close()
				return
			}
			if len(dgram) == 0 {
				continue
			}
			if idle > 0 {
				_ = local.SetWriteDeadline(time.Now().Add(idle))
			}
			if _, err := local.Write(dgram); err != nil {
				_ = stream.Close()
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			if idle > 0 {
				_ = local.SetReadDeadline(time.Now().Add(idle))
			}
			n, err := local.Read(buf)
			if n > 0 {
				if idle > 0 {
					_ = stream.SetWriteDeadline(time.Now().Add(idle))
				}
				if wErr := tunnel.WriteDatagram(stream, buf[:n]); wErr != nil {
					_ = local.Close()
					return
				}
			}
			if err != nil {
				_ = stream.Close()
				return
			}
		}
	}()
	wg.Wait()
	return nil
}

func copyWithDeadline(dst, src net.Conn, idle time.Duration) error {
	buf := make([]byte, 32<<10)
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			nw, wErr := dst.Write(buf[:nr])
			if wErr != nil {
				return wErr
			}
			if nr != nw {
				return io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return nil
			}
			return rErr
		}
	}
}

func closeWriteConn(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}

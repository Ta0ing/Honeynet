package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/nodepki"
)

const (
	// MaxUDPInitialPacketBytes strictly caps initial unverified UDP packets to
	// prevent edge reflection/amplification.
	MaxUDPInitialPacketBytes = 2048

	maxUDPTrackedFlows = 1024
)

var (
	ErrEdgeLiteAssetViolation = errors.New("edge_lite forbids local pots and web template directories")
	ErrProtectedAddress       = errors.New("route bind address overlaps protected CIDR")
	ErrCircuitOpen            = errors.New("sandbox circuit breaker open (fail-closed)")
	ErrUnknownRoute           = errors.New("unknown edge tunnel route")
	ErrUDPAmplification       = errors.New("UDP packet rejected by anti-amplification guardrail")
)

// ValidateEdgeLiteConfig enforces the zero-footprint edge invariant: an
// edge_lite node must never enable local protocol pots or load local Web templates.
func ValidateEdgeLiteConfig(localPotsEnabled bool, templateRoot string) error {
	if localPotsEnabled || strings.TrimSpace(templateRoot) != "" {
		return ErrEdgeLiteAssetViolation
	}
	return nil
}

// EdgeConfig configures the zero-footprint edge_lite L4 forwarder.
type EdgeConfig struct {
	NodeID             string
	LocalPotsEnabled   bool
	TemplateRoot       string
	ClientCert         *tls.Certificate
	RootCAs            *x509.CertPool
	DialSandbox        func(ctx context.Context, route protocol.EdgeTunnelRoute) (net.Conn, error)
	BrokerDial         func(ctx context.Context, route protocol.EdgeTunnelRoute) (net.Conn, error)
	DialTimeout        time.Duration
	MaxStreams         int
	StreamQueueBytes   int
	HostProtectedAddrs func() []netip.Addr
}

func (c EdgeConfig) normalize() EdgeConfig {
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultDialTimeout
	}
	if c.MaxStreams <= 0 || c.MaxStreams > DefaultMaxStreams {
		c.MaxStreams = DefaultMaxStreams
	}
	if c.StreamQueueBytes <= 0 || c.StreamQueueBytes > DefaultStreamQueueBytes {
		c.StreamQueueBytes = DefaultStreamQueueBytes
	}
	return c
}

// NewSandboxTLSConfig constructs a TLS 1.3 client configuration with ALPN
// honeynet-tunnel-v1 that strictly verifies the peer certificate's
// spiffe://honeynet/sandbox/<expectedSandboxID> SAN URI.
func NewSandboxTLSConfig(clientCert tls.Certificate, rootCAs *x509.CertPool, expectedSandboxID, serverName string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      rootCAs,
		ServerName:   strings.TrimSpace(serverName),
		NextProtos:   []string{ALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
				return errors.New("sandbox peer did not present verified certificate chain")
			}
			got := nodepki.CertificateSandboxID(cs.VerifiedChains[0][0])
			if got == "" {
				return errors.New("sandbox peer missing spiffe://honeynet/sandbox/ URI")
			}
			if expectedSandboxID != "" && got != expectedSandboxID {
				return fmt.Errorf("sandbox SPIFFE mismatch: got %q, want %q", got, expectedSandboxID)
			}
			return nil
		},
	}
}

// DialDirectSandbox opens a TLS 1.3 mTLS tunnel connection to a sandbox receiver
// within timeout (capped to DefaultDialTimeout when timeout <= 0).
func DialDirectSandbox(ctx context.Context, addr string, tlsCfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    tlsCfg,
	}
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

type routeState struct {
	route     protocol.EdgeTunnelRoute
	listener  net.Listener
	udpConn   net.PacketConn
	boundAddr string
	active    atomic.Int64
	stopCh    chan struct{}
	stopOnce  sync.Once
}

func (r *routeState) stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		if r.listener != nil {
			_ = r.listener.Close()
		}
		if r.udpConn != nil {
			_ = r.udpConn.Close()
		}
	})
}

type sandboxBreaker struct {
	mu          sync.Mutex
	mux         *Mux
	tripped     bool
	quarantined bool
	tripReason  string
	trippedAt   time.Time
}

type udpFlowKey struct {
	routeID string
	src     netip.AddrPort
	dst     netip.AddrPort
}

type udpFlowState struct {
	mu        sync.Mutex
	stream    *Stream
	bytesIn   int64
	bytesOut  int64
	replies   int64
	verified  bool
	lastSeen  time.Time
	closeOnce sync.Once
}

func (f *udpFlowState) close() {
	f.closeOnce.Do(func() {
		if f.stream != nil {
			_ = f.stream.Close()
		}
	})
}

// EdgeForwarder projects L4 TCP/UDP listeners and Dark-IP TPROXY connections
// over multiplexed SPIFFE mTLS 1.3 tunnels without any local protocol parsing.
type EdgeForwarder struct {
	cfg EdgeConfig

	mu           sync.Mutex
	revision     int64
	protected    []netip.Prefix
	routes       map[string]*routeState
	breakers     map[string]*sandboxBreaker
	udpFlows     map[udpFlowKey]*udpFlowState
	udpFlowsMu   sync.Mutex
	wg           sync.WaitGroup
	closed       bool
	dialInFlight map[string]chan struct{}
}

// NewEdgeForwarder creates a zero-footprint edge_lite forwarder. It fails
// closed if local pots or template roots are enabled.
func NewEdgeForwarder(cfg EdgeConfig) (*EdgeForwarder, error) {
	if err := ValidateEdgeLiteConfig(cfg.LocalPotsEnabled, cfg.TemplateRoot); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("edge node_id is required")
	}
	return &EdgeForwarder{
		cfg:          cfg.normalize(),
		routes:       make(map[string]*routeState),
		breakers:     make(map[string]*sandboxBreaker),
		udpFlows:     make(map[udpFlowKey]*udpFlowState),
		dialInFlight: make(map[string]chan struct{}),
	}, nil
}

// Apply reconciles a full EdgeForwardApply snapshot, validating ProtectedCIDRs,
// starting port_bind listeners, registering darkip_tproxy hooks, and returning
// a deterministic SHA-256 EdgeReceipt.
func (f *EdgeForwarder) Apply(ctx context.Context, cmd protocol.EdgeForwardApply) protocol.EdgeReceipt {
	receipt := protocol.EdgeReceipt{
		NodeID:          f.cfg.NodeID,
		AppliedRevision: cmd.Revision,
		ActiveRouteIDs:  []string{},
		Status:          protocol.EdgeReceiptStatusError,
	}
	if cmd.NodeID != "" && cmd.NodeID != f.cfg.NodeID {
		receipt.Error = "edge forward node_id mismatch"
		return receipt
	}

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		receipt.Error = "edge forwarder is shut down"
		return receipt
	}
	if cmd.Revision < 0 || (cmd.Revision > 0 && cmd.Revision < f.revision) {
		f.mu.Unlock()
		receipt.Error = "stale edge forward revision"
		return receipt
	}

	protected, err := parseProtectedCIDRs(cmd.ProtectedCIDRs)
	if err != nil {
		f.mu.Unlock()
		receipt.Error = fmt.Sprintf("invalid protected_cidrs: %v", err)
		return receipt
	}
	var hostProtected []netip.Addr
	if f.cfg.HostProtectedAddrs != nil {
		hostProtected = f.cfg.HostProtectedAddrs()
	}

	// Validate all desired routes before mutating live listeners (fail-closed).
	desired := make(map[string]protocol.EdgeTunnelRoute, len(cmd.Tunnels))
	normalized := make([]protocol.EdgeTunnelRoute, 0, len(cmd.Tunnels))
	for _, raw := range cmd.Tunnels {
		route, valErr := f.validateAndNormalizeRoute(raw, protected, hostProtected)
		if valErr != nil {
			f.mu.Unlock()
			receipt.Error = valErr.Error()
			return receipt
		}
		if _, dup := desired[route.RouteID]; dup {
			f.mu.Unlock()
			receipt.Error = "duplicate route_id: " + route.RouteID
			return receipt
		}
		desired[route.RouteID] = route
		normalized = append(normalized, route)
	}

	// Tear down removed or modified routes.
	for id, cur := range f.routes {
		next, ok := desired[id]
		if !ok || cur.route != next {
			cur.stop()
			delete(f.routes, id)
		}
	}
	f.protected = protected

	var warnings []string
	activeRoutes := make([]protocol.EdgeTunnelRoute, 0, len(normalized))
	for _, route := range normalized {
		if cur := f.routes[route.RouteID]; cur != nil {
			activeRoutes = append(activeRoutes, cur.route)
			receipt.ActiveRouteIDs = append(receipt.ActiveRouteIDs, route.RouteID)
			continue
		}
		br := f.breakerLocked(route.SandboxNodeID)
		br.mu.Lock()
		quarantined := br.quarantined
		if !quarantined && br.tripped {
			br.tripped = false
			br.tripReason = ""
		}
		br.mu.Unlock()
		if quarantined {
			warnings = append(warnings, fmt.Sprintf("route %s paused: sandbox %s quarantined", route.RouteID, route.SandboxNodeID))
			continue
		}

		rs := &routeState{route: route, stopCh: make(chan struct{})}
		if route.ListenMode == protocol.EdgeListenModePortBind {
			if err := f.startPortBindLocked(ctx, rs); err != nil {
				rs.stop()
				f.mu.Unlock()
				receipt.Error = fmt.Sprintf("start route %s: %v", route.RouteID, err)
				return receipt
			}
		}
		f.routes[route.RouteID] = rs
		activeRoutes = append(activeRoutes, rs.route)
		receipt.ActiveRouteIDs = append(receipt.ActiveRouteIDs, route.RouteID)
	}

	if cmd.Revision > f.revision {
		f.revision = cmd.Revision
	}
	f.mu.Unlock()

	slices.Sort(receipt.ActiveRouteIDs)
	receipt.AppliedDigest = digestRoutes(activeRoutes)
	receipt.Warnings = warnings
	receipt.Status = protocol.EdgeReceiptStatusSynced
	return receipt
}

// RouteBoundAddr returns the actual local address bound by a port_bind route.
func (f *EdgeForwarder) RouteBoundAddr(routeID string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rs := f.routes[routeID]
	if rs == nil || rs.boundAddr == "" {
		return "", false
	}
	return rs.boundAddr, true
}

// IsBreakerOpen reports whether the fail-closed circuit breaker for sandboxNodeID is open.
func (f *EdgeForwarder) IsBreakerOpen(sandboxNodeID string) bool {
	f.mu.Lock()
	br := f.breakers[sandboxNodeID]
	f.mu.Unlock()
	if br == nil {
		return false
	}
	br.mu.Lock()
	defer br.mu.Unlock()
	return br.tripped || br.quarantined
}

// TripSandbox immediately trips the fail-closed circuit breaker for sandboxNodeID,
// closes the active mux session, and stops every bound listener targeting it (<100ms).
func (f *EdgeForwarder) TripSandbox(sandboxNodeID, reason string) {
	f.tripSandboxInternal(sandboxNodeID, reason, false)
}

// TriggerQuarantine permanently trips a sandbox circuit breaker until
// ClearQuarantine is called (responding to NODE_QUARANTINED).
func (f *EdgeForwarder) TriggerQuarantine(sandboxNodeID string) {
	f.tripSandboxInternal(sandboxNodeID, "NODE_QUARANTINED", true)
}

// ClearQuarantine clears a quarantine flag so a subsequent Apply can re-arm routes.
func (f *EdgeForwarder) ClearQuarantine(sandboxNodeID string) {
	f.mu.Lock()
	br := f.breakers[sandboxNodeID]
	f.mu.Unlock()
	if br == nil {
		return
	}
	br.mu.Lock()
	br.quarantined = false
	br.tripped = false
	br.tripReason = ""
	br.mu.Unlock()
}

// ResetBreaker clears a transient non-quarantine circuit trip.
func (f *EdgeForwarder) ResetBreaker(sandboxNodeID string) {
	f.mu.Lock()
	br := f.breakers[sandboxNodeID]
	f.mu.Unlock()
	if br == nil {
		return
	}
	br.mu.Lock()
	if !br.quarantined {
		br.tripped = false
		br.tripReason = ""
	}
	br.mu.Unlock()
}

func shouldTripOnMuxErr(err error) bool {
	if err == nil {
		return false
	}
	return !errors.Is(err, ErrMaxStreams) && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrCircuitOpen)
}

func (f *EdgeForwarder) tripSandboxIfCurrentMux(sandboxNodeID string, watched *Mux, reason string) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	br := f.breakers[sandboxNodeID]
	if br == nil {
		f.mu.Unlock()
		return
	}
	br.mu.Lock()
	current := br.mux == watched
	br.mu.Unlock()
	if !current {
		f.mu.Unlock()
		return
	}
	var toStop []*routeState
	for id, rs := range f.routes {
		if rs.route.SandboxNodeID == sandboxNodeID {
			toStop = append(toStop, rs)
			delete(f.routes, id)
		}
	}
	f.mu.Unlock()

	br.mu.Lock()
	if br.mux != watched {
		br.mu.Unlock()
		return
	}
	br.tripped = true
	br.tripReason = reason
	br.trippedAt = time.Now()
	br.mux = nil
	br.mu.Unlock()

	for _, rs := range toStop {
		rs.stop()
	}
	f.closeUDPFlowsForSandbox(toStop)
}

func (f *EdgeForwarder) tripSandboxInternal(sandboxNodeID, reason string, quarantine bool) {
	f.mu.Lock()
	br := f.breakerLocked(sandboxNodeID)
	var toStop []*routeState
	for id, rs := range f.routes {
		if rs.route.SandboxNodeID == sandboxNodeID {
			toStop = append(toStop, rs)
			delete(f.routes, id)
		}
	}
	f.mu.Unlock()

	br.mu.Lock()
	br.tripped = true
	if quarantine {
		br.quarantined = true
	}
	br.tripReason = reason
	br.trippedAt = time.Now()
	mux := br.mux
	br.mux = nil
	br.mu.Unlock()

	// Synchronously tear down listeners and active mux so FD/memory usage drops immediately.
	for _, rs := range toStop {
		rs.stop()
	}
	if mux != nil {
		_ = mux.Close()
	}
	f.closeUDPFlowsForSandbox(toStop)
}

func (f *EdgeForwarder) closeUDPFlowsForSandbox(stopped []*routeState) {
	if len(stopped) == 0 {
		return
	}
	ids := make(map[string]struct{}, len(stopped))
	for _, rs := range stopped {
		ids[rs.route.RouteID] = struct{}{}
	}
	f.udpFlowsMu.Lock()
	var victims []*udpFlowState
	for k, st := range f.udpFlows {
		if _, match := ids[k.routeID]; match {
			victims = append(victims, st)
			delete(f.udpFlows, k)
		}
	}
	f.udpFlowsMu.Unlock()
	for _, v := range victims {
		v.close()
	}
}

// HandleTProxyConn forwards an accepted Dark-IP TPROXY TCP connection over the
// matching darkip_tproxy route without inspecting payload bytes.
func (f *EdgeForwarder) HandleTProxyConn(ctx context.Context, routeID string, conn net.Conn, origDst netip.AddrPort, darkIPLeaseID string) error {
	f.mu.Lock()
	rs := f.routes[routeID]
	f.mu.Unlock()
	if rs == nil {
		_ = conn.Close()
		return ErrUnknownRoute
	}
	if rs.route.ListenMode != protocol.EdgeListenModeDarkIPTProxy || rs.route.Protocol != "tcp" {
		_ = conn.Close()
		return ErrUnknownRoute
	}
	return f.forwardTCPConn(ctx, rs, conn, origDst, darkIPLeaseID)
}

// HandleTProxyUDP forwards a single Dark-IP TPROXY UDP datagram subject to the
// strict initial-size (<= 2 KiB) and 1:1 anti-amplification ratio guardrails.
func (f *EdgeForwarder) HandleTProxyUDP(
	ctx context.Context,
	routeID string,
	src, origDst netip.AddrPort,
	payload []byte,
	darkIPLeaseID string,
	reply func([]byte) error,
) error {
	f.mu.Lock()
	rs := f.routes[routeID]
	f.mu.Unlock()
	if rs == nil || rs.route.ListenMode != protocol.EdgeListenModeDarkIPTProxy || rs.route.Protocol != "udp" {
		return ErrUnknownRoute
	}
	return f.forwardUDPDatagram(ctx, rs, src, origDst, payload, darkIPLeaseID, reply)
}

// Shutdown closes every route listener, UDP flow tracker, and tunnel mux session.
func (f *EdgeForwarder) Shutdown() {
	f.mu.Lock()
	f.closed = true
	routes := make([]*routeState, 0, len(f.routes))
	for id, rs := range f.routes {
		routes = append(routes, rs)
		delete(f.routes, id)
	}
	muxes := make([]*Mux, 0, len(f.breakers))
	for _, br := range f.breakers {
		br.mu.Lock()
		if br.mux != nil {
			muxes = append(muxes, br.mux)
			br.mux = nil
		}
		br.mu.Unlock()
	}
	f.mu.Unlock()

	for _, rs := range routes {
		rs.stop()
	}
	for _, m := range muxes {
		_ = m.Close()
	}
	f.udpFlowsMu.Lock()
	for k, st := range f.udpFlows {
		st.close()
		delete(f.udpFlows, k)
	}
	f.udpFlowsMu.Unlock()
	f.wg.Wait()
}

func (f *EdgeForwarder) startPortBindLocked(ctx context.Context, rs *routeState) error {
	host := rs.route.BindIP
	if host == "" {
		host = "0.0.0.0"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(rs.route.ListenPort))
	lc := net.ListenConfig{}
	switch rs.route.Protocol {
	case "tcp":
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		rs.listener = ln
		rs.boundAddr = ln.Addr().String()
		f.wg.Add(1)
		go f.acceptLoop(rs)
		return nil
	case "udp":
		pc, err := lc.ListenPacket(ctx, "udp", addr)
		if err != nil {
			return err
		}
		rs.udpConn = pc
		rs.boundAddr = pc.LocalAddr().String()
		f.wg.Add(1)
		go f.udpLoop(rs)
		return nil
	default:
		return fmt.Errorf("unsupported protocol %q", rs.route.Protocol)
	}
}

func (f *EdgeForwarder) acceptLoop(rs *routeState) {
	defer f.wg.Done()
	for {
		conn, err := rs.listener.Accept()
		if err != nil {
			return
		}
		origDst := originalTCPLocalAddrPort(conn)
		f.wg.Add(1)
		go func(c net.Conn, dst netip.AddrPort) {
			defer f.wg.Done()
			_ = f.forwardTCPConn(context.Background(), rs, c, dst, "")
		}(conn, origDst)
	}
}

func (f *EdgeForwarder) udpLoop(rs *routeState) {
	defer f.wg.Done()
	buf := make([]byte, 65535)
	localAP := addrPortFromNetAddr(rs.udpConn.LocalAddr())
	for {
		n, raddr, err := rs.udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		src := addrPortFromNetAddr(raddr)
		data := append([]byte(nil), buf[:n]...)
		replyAddr := raddr
		_ = f.forwardUDPDatagram(context.Background(), rs, src, localAP, data, "", func(resp []byte) error {
			_, wErr := rs.udpConn.WriteTo(resp, replyAddr)
			return wErr
		})
	}
}

func (f *EdgeForwarder) forwardTCPConn(ctx context.Context, rs *routeState, conn net.Conn, origDst netip.AddrPort, darkIPLeaseID string) error {
	defer conn.Close()
	if f.IsBreakerOpen(rs.route.SandboxNodeID) {
		return ErrCircuitOpen
	}
	if rs.active.Add(1) > int64(rs.route.MaxConns) {
		rs.active.Add(-1)
		return ErrMaxStreams
	}
	defer rs.active.Add(-1)

	dialCtx, cancel := context.WithTimeout(ctx, f.cfg.DialTimeout)
	defer cancel()
	mux, err := f.ensureMux(dialCtx, rs.route)
	if err != nil {
		if shouldTripOnMuxErr(err) {
			f.TripSandbox(rs.route.SandboxNodeID, err.Error())
		}
		return err
	}

	srcAP := addrPortFromNetAddr(conn.RemoteAddr())
	if !origDst.IsValid() {
		origDst = addrPortFromNetAddr(conn.LocalAddr())
	}
	meta := protocol.EdgeStreamOpen{
		Version:         muxVersion,
		RouteID:         rs.route.RouteID,
		EdgeNodeID:      f.cfg.NodeID,
		NetworkDomainID: rs.route.NetworkDomainID,
		DarkIPLeaseID:   darkIPLeaseID,
		Protocol:        "tcp",
		SrcIP:           canonicalAddrString(srcAP.Addr()),
		SrcPort:         srcAP.Port(),
		OrigDstIP:       canonicalAddrString(origDst.Addr()),
		OrigDstPort:     origDst.Port(),
		TargetPotID:     rs.route.TargetPotID,
	}
	stream, err := mux.OpenStream(dialCtx, meta)
	if err != nil {
		if shouldTripOnMuxErr(err) {
			f.TripSandbox(rs.route.SandboxNodeID, err.Error())
		}
		return err
	}
	defer stream.Close()

	idle := time.Duration(rs.route.IdleTimeoutSec) * time.Second
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	return relayBidirectional(ctx, conn, stream, idle)
}

func (f *EdgeForwarder) forwardUDPDatagram(
	ctx context.Context,
	rs *routeState,
	src, origDst netip.AddrPort,
	payload []byte,
	darkIPLeaseID string,
	reply func([]byte) error,
) error {
	if f.IsBreakerOpen(rs.route.SandboxNodeID) {
		return ErrCircuitOpen
	}
	key := udpFlowKey{routeID: rs.route.RouteID, src: src, dst: origDst}

	f.udpFlowsMu.Lock()
	flow := f.udpFlows[key]
	if flow == nil {
		// Enforce <= 2 KiB initial packet cap BEFORE opening any tunnel stream.
		if len(payload) > MaxUDPInitialPacketBytes {
			f.udpFlowsMu.Unlock()
			return ErrUDPAmplification
		}
		if len(f.udpFlows) >= min(rs.route.MaxConns, maxUDPTrackedFlows) {
			f.pruneIdleUDPFlowsLocked(time.Duration(rs.route.IdleTimeoutSec) * time.Second)
			if len(f.udpFlows) >= min(rs.route.MaxConns, maxUDPTrackedFlows) {
				f.udpFlowsMu.Unlock()
				return ErrMaxStreams
			}
		}
		flow = &udpFlowState{lastSeen: time.Now()}
		f.udpFlows[key] = flow
		f.udpFlowsMu.Unlock()

		dialCtx, cancel := context.WithTimeout(ctx, f.cfg.DialTimeout)
		mux, err := f.ensureMux(dialCtx, rs.route)
		cancel()
		if err != nil {
			f.udpFlowsMu.Lock()
			delete(f.udpFlows, key)
			f.udpFlowsMu.Unlock()
			if shouldTripOnMuxErr(err) {
				f.TripSandbox(rs.route.SandboxNodeID, err.Error())
			}
			return err
		}
		meta := protocol.EdgeStreamOpen{
			Version:         muxVersion,
			RouteID:         rs.route.RouteID,
			EdgeNodeID:      f.cfg.NodeID,
			NetworkDomainID: rs.route.NetworkDomainID,
			DarkIPLeaseID:   darkIPLeaseID,
			Protocol:        "udp",
			SrcIP:           canonicalAddrString(src.Addr()),
			SrcPort:         src.Port(),
			OrigDstIP:       canonicalAddrString(origDst.Addr()),
			OrigDstPort:     origDst.Port(),
			TargetPotID:     rs.route.TargetPotID,
		}
		openCtx, openCancel := context.WithTimeout(ctx, f.cfg.DialTimeout)
		stream, err := mux.OpenStream(openCtx, meta)
		openCancel()
		if err != nil {
			f.udpFlowsMu.Lock()
			delete(f.udpFlows, key)
			f.udpFlowsMu.Unlock()
			if shouldTripOnMuxErr(err) {
				f.TripSandbox(rs.route.SandboxNodeID, err.Error())
			}
			return err
		}
		flow.mu.Lock()
		flow.stream = stream
		flow.bytesIn += int64(len(payload))
		flow.lastSeen = time.Now()
		flow.mu.Unlock()

		if err := WriteDatagram(stream, payload); err != nil {
			f.udpFlowsMu.Lock()
			delete(f.udpFlows, key)
			f.udpFlowsMu.Unlock()
			flow.close()
			return err
		}

		f.wg.Add(1)
		go f.udpReplyLoop(key, flow, stream, time.Duration(rs.route.IdleTimeoutSec)*time.Second, reply)
		return nil
	}
	f.udpFlowsMu.Unlock()

	flow.mu.Lock()
	if flow.stream == nil {
		flow.mu.Unlock()
		return ErrCircuitOpen
	}
	// Once a subsequent datagram arrives from the attacker after at least one
	// reply was transmitted, source reachability is verified and 1:1 cap lifts.
	if flow.replies > 0 {
		flow.verified = true
	}
	flow.bytesIn += int64(len(payload))
	flow.lastSeen = time.Now()
	stream := flow.stream
	flow.mu.Unlock()

	if err := WriteDatagram(stream, payload); err != nil {
		f.udpFlowsMu.Lock()
		delete(f.udpFlows, key)
		f.udpFlowsMu.Unlock()
		flow.close()
		return err
	}
	return nil
}

func (f *EdgeForwarder) udpReplyLoop(key udpFlowKey, flow *udpFlowState, stream *Stream, idle time.Duration, reply func([]byte) error) {
	defer f.wg.Done()
	defer func() {
		f.udpFlowsMu.Lock()
		if f.udpFlows[key] == flow {
			delete(f.udpFlows, key)
		}
		f.udpFlowsMu.Unlock()
		flow.close()
	}()
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	for {
		_ = stream.SetReadDeadline(time.Now().Add(idle))
		resp, err := ReadDatagram(stream, 65507)
		if err != nil {
			return
		}
		if len(resp) == 0 {
			continue
		}
		allowed := false
		flow.mu.Lock()
		if flow.verified || flow.bytesOut+int64(len(resp)) <= flow.bytesIn {
			flow.bytesOut += int64(len(resp))
			flow.replies++
			flow.lastSeen = time.Now()
			allowed = true
		}
		flow.mu.Unlock()
		if !allowed || reply == nil {
			continue
		}
		if err := reply(resp); err != nil {
			return
		}
	}
}

func (f *EdgeForwarder) pruneIdleUDPFlowsLocked(idle time.Duration) {
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	cutoff := time.Now().Add(-idle)
	for k, st := range f.udpFlows {
		st.mu.Lock()
		stale := st.lastSeen.Before(cutoff)
		st.mu.Unlock()
		if stale {
			st.close()
			delete(f.udpFlows, k)
		}
	}
}

func (f *EdgeForwarder) ensureMux(ctx context.Context, route protocol.EdgeTunnelRoute) (*Mux, error) {
	for {
		f.mu.Lock()
		br := f.breakerLocked(route.SandboxNodeID)
		br.mu.Lock()
		if br.quarantined || br.tripped {
			reason := br.tripReason
			br.mu.Unlock()
			f.mu.Unlock()
			return nil, fmt.Errorf("%w: %s", ErrCircuitOpen, reason)
		}
		if br.mux != nil {
			select {
			case <-br.mux.Done():
				br.mux = nil
			default:
				m := br.mux
				br.mu.Unlock()
				f.mu.Unlock()
				return m, nil
			}
		}
		br.mu.Unlock()
		if waitCh, busy := f.dialInFlight[route.SandboxNodeID]; busy {
			f.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		waitCh := make(chan struct{})
		f.dialInFlight[route.SandboxNodeID] = waitCh
		f.mu.Unlock()

		conn, err := f.dialSandboxConn(ctx, route)
		var m *Mux
		if err == nil {
			m = NewMux(conn, MuxConfig{
				IsClient:         true,
				MaxStreams:       f.cfg.MaxStreams,
				StreamQueueBytes: f.cfg.StreamQueueBytes,
			})
			sandboxID := route.SandboxNodeID
			go func(watched *Mux) {
				<-watched.Done()
				f.tripSandboxIfCurrentMux(sandboxID, watched, "sandbox tunnel disconnected")
			}(m)
		}

		f.mu.Lock()
		delete(f.dialInFlight, route.SandboxNodeID)
		close(waitCh)
		if err != nil {
			f.mu.Unlock()
			return nil, err
		}
		br = f.breakerLocked(route.SandboxNodeID)
		br.mu.Lock()
		if br.quarantined || br.tripped || f.closed {
			br.mu.Unlock()
			f.mu.Unlock()
			_ = m.Close()
			return nil, ErrCircuitOpen
		}
		br.mux = m
		br.mu.Unlock()
		f.mu.Unlock()
		return m, nil
	}
}

func (f *EdgeForwarder) dialSandboxConn(ctx context.Context, route protocol.EdgeTunnelRoute) (net.Conn, error) {
	if f.cfg.DialSandbox != nil {
		return f.cfg.DialSandbox(ctx, route)
	}
	if strings.TrimSpace(route.SandboxAddr) == "" {
		if f.cfg.BrokerDial == nil {
			return nil, errors.New("server_brokered route requires BrokerDial")
		}
		return f.cfg.BrokerDial(ctx, route)
	}
	if f.cfg.ClientCert == nil || f.cfg.RootCAs == nil {
		return nil, errors.New("direct_sandbox route requires client mTLS certificate and root CA")
	}
	host, _, err := net.SplitHostPort(route.SandboxAddr)
	if err != nil {
		host = route.SandboxAddr
	}
	tlsCfg := NewSandboxTLSConfig(*f.cfg.ClientCert, f.cfg.RootCAs, route.SandboxNodeID, host)
	return DialDirectSandbox(ctx, route.SandboxAddr, tlsCfg, f.cfg.DialTimeout)
}

func (f *EdgeForwarder) breakerLocked(sandboxNodeID string) *sandboxBreaker {
	br := f.breakers[sandboxNodeID]
	if br == nil {
		br = &sandboxBreaker{}
		f.breakers[sandboxNodeID] = br
	}
	return br
}

func (f *EdgeForwarder) validateAndNormalizeRoute(
	route protocol.EdgeTunnelRoute,
	protected []netip.Prefix,
	hostProtected []netip.Addr,
) (protocol.EdgeTunnelRoute, error) {
	route.RouteID = strings.TrimSpace(route.RouteID)
	if route.RouteID == "" {
		return route, errors.New("route_id is required")
	}
	route.SandboxNodeID = strings.TrimSpace(route.SandboxNodeID)
	if route.SandboxNodeID == "" {
		return route, fmt.Errorf("route %s: sandbox_node_id is required", route.RouteID)
	}
	route.ListenMode = strings.ToLower(strings.TrimSpace(route.ListenMode))
	if route.ListenMode != protocol.EdgeListenModePortBind && route.ListenMode != protocol.EdgeListenModeDarkIPTProxy {
		return route, fmt.Errorf("route %s: unsupported listen_mode %q", route.RouteID, route.ListenMode)
	}
	route.Protocol = strings.ToLower(strings.TrimSpace(route.Protocol))
	if route.Protocol != "tcp" && route.Protocol != "udp" {
		return route, fmt.Errorf("route %s: unsupported protocol %q", route.RouteID, route.Protocol)
	}
	if route.ListenPort < 0 || route.ListenPort > 65535 {
		return route, fmt.Errorf("route %s: invalid listen_port %d", route.RouteID, route.ListenPort)
	}
	route.BindIP = strings.TrimSpace(route.BindIP)
	if route.BindIP != "" {
		addr, err := netip.ParseAddr(route.BindIP)
		if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
			return route, fmt.Errorf("route %s: invalid bind_ip %q", route.RouteID, route.BindIP)
		}
		addr = addr.Unmap()
		for _, guard := range protected {
			if guard.Contains(addr) {
				return route, fmt.Errorf("%w: route %s bind_ip %s overlaps %s", ErrProtectedAddress, route.RouteID, addr, guard)
			}
		}
		if !addr.IsLoopback() && !addr.IsUnspecified() {
			for _, hp := range hostProtected {
				if addr == hp.Unmap().WithZone("") {
					return route, fmt.Errorf("%w: route %s bind_ip %s matches live host/gateway IP", ErrProtectedAddress, route.RouteID, addr)
				}
			}
		}
		route.BindIP = addr.String()
	}
	if route.MaxConns <= 0 || route.MaxConns > f.cfg.MaxStreams {
		route.MaxConns = f.cfg.MaxStreams
	}
	if route.IdleTimeoutSec <= 0 {
		route.IdleTimeoutSec = int(DefaultIdleTimeout / time.Second)
	}
	return route, nil
}

func parseProtectedCIDRs(rawList []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			out = append(out, pfx.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		return nil, fmt.Errorf("invalid CIDR %q", raw)
	}
	return out, nil
}

func digestRoutes(routes []protocol.EdgeTunnelRoute) string {
	copied := append([]protocol.EdgeTunnelRoute(nil), routes...)
	slices.SortFunc(copied, func(a, b protocol.EdgeTunnelRoute) int {
		return strings.Compare(a.RouteID, b.RouteID)
	})
	raw, _ := json.Marshal(copied)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func addrPortFromNetAddr(addr net.Addr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	switch v := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return netip.AddrPortFrom(ip.Unmap(), uint16(v.Port))
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return netip.AddrPortFrom(ip.Unmap(), uint16(v.Port))
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

func canonicalAddrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}

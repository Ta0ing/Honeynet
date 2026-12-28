package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

var (
	ErrUnauthorizedEdgePeer = errors.New("unauthorized edge peer SPIFFE identity")
	ErrEdgeNodeIDMismatch   = errors.New("stream edge_node_id does not match authenticated SPIFFE peer")
)

// ExtractStrictEdgeNodeID extracts the node ID strictly from a
// spiffe://honeynet/node/<id> SAN URI without CommonName fallback.
func ExtractStrictEdgeNodeID(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, identity := range cert.URIs {
		if identity.Scheme == "spiffe" && identity.Host == "honeynet" && strings.HasPrefix(identity.Path, "/node/") {
			if value, err := url.PathUnescape(strings.TrimPrefix(identity.Path, "/node/")); err == nil && strings.TrimSpace(value) != "" {
				return value
			}
		}
	}
	return ""
}

// VerifyEdgePeerCert verifies that a peer certificate chain carries a valid
// spiffe://honeynet/node/<id> URI present in allowedEdgeNodeIDs.
func VerifyEdgePeerCert(verifiedChains [][]*x509.Certificate, allowedEdgeNodeIDs map[string]bool) (string, error) {
	if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
		return "", fmt.Errorf("%w: missing verified certificate chain", ErrUnauthorizedEdgePeer)
	}
	if len(allowedEdgeNodeIDs) == 0 {
		return "", fmt.Errorf("%w: empty allowed edge node allowlist", ErrUnauthorizedEdgePeer)
	}
	edgeID := ExtractStrictEdgeNodeID(verifiedChains[0][0])
	if edgeID == "" {
		return "", fmt.Errorf("%w: missing spiffe://honeynet/node/ URI", ErrUnauthorizedEdgePeer)
	}
	if !allowedEdgeNodeIDs[edgeID] {
		return "", fmt.Errorf("%w: node %q not allowlisted", ErrUnauthorizedEdgePeer, edgeID)
	}
	return edgeID, nil
}

// NewEdgeServerTLSConfig builds a TLS 1.3 server configuration for a sandbox
// receiver requiring client mTLS certificates matching allowedEdgeNodeIDs.
func NewEdgeServerTLSConfig(serverCert tls.Certificate, clientCAs *x509.CertPool, allowedEdgeNodeIDs []string) *tls.Config {
	allowed := toAllowSet(allowedEdgeNodeIDs)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		NextProtos:   []string{ALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := VerifyEdgePeerCert(cs.VerifiedChains, allowed)
			return err
		},
	}
}

// EdgeAttribution carries the verified edge-forward provenance for direct
// injection into pots.ProxyAttributedConn / event attribution.
type EdgeAttribution struct {
	EdgeNodeID      string
	EdgeRouteID     string
	NetworkDomainID string
	DarkIPLeaseID   string
	TargetPotID     string
	OrigDstIP       string
	OrigDstPort     uint16
	ProxyPeer       netip.Addr
	Provenance      protocol.Provenance
}

// EdgeAttributedConn wraps a demuxed tunnel Stream as a net.Conn whose
// RemoteAddr returns the real attacker endpoint and whose LocalAddr returns the
// original edge destination endpoint, while passing untouched raw L4 bytes
// (e.g., TLS ClientHello / SSH_MSG_KEXINIT) straight through to the pot parser.
type EdgeAttributedConn struct {
	*Stream
	remoteAddr net.Addr
	localAddr  net.Addr
	attr       EdgeAttribution
}

// RemoteAddr returns the real attacker address carried in EdgeStreamOpen.
func (c *EdgeAttributedConn) RemoteAddr() net.Addr { return c.remoteAddr }

// LocalAddr returns the original edge destination address carried in EdgeStreamOpen.
func (c *EdgeAttributedConn) LocalAddr() net.Addr { return c.localAddr }

// Attribution returns the verified edge-forward metadata and provenance.
func (c *EdgeAttributedConn) Attribution() EdgeAttribution { return c.attr }

// StreamHandler processes one authenticated, attacker-attributed tunnel stream.
type StreamHandler func(ctx context.Context, conn *EdgeAttributedConn)

// SandboxConfig configures a SandboxReceiver.
type SandboxConfig struct {
	AllowedEdgeNodeIDs []string
	MaxStreams         int
	StreamQueueBytes   int
}

// SandboxReceiver authenticates edge_lite peers via SPIFFE mTLS, demuxes
// incoming L4 streams, validates metadata, and exposes EdgeAttributedConn
// streams ready for injection into pots.ProxyAttributedConn.
type SandboxReceiver struct {
	allowed          map[string]bool
	maxStreams       int
	streamQueueBytes int
}

// NewSandboxReceiver creates a SandboxReceiver enforcing allowedEdgeNodeIDs.
func NewSandboxReceiver(cfg SandboxConfig) (*SandboxReceiver, error) {
	allowed := toAllowSet(cfg.AllowedEdgeNodeIDs)
	if len(allowed) == 0 {
		return nil, errors.New("sandbox receiver requires at least one allowed edge node ID")
	}
	return &SandboxReceiver{
		allowed:          allowed,
		maxStreams:       cfg.MaxStreams,
		streamQueueBytes: cfg.StreamQueueBytes,
	}, nil
}

// ListenAndServe accepts authenticated mTLS edge tunnel sessions until ctx is
// cancelled or ln closes.
func (r *SandboxReceiver) ListenAndServe(ctx context.Context, ln net.Listener, handler StreamHandler) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			_ = r.ServeConn(ctx, c, handler)
		}(conn)
	}
}

// ServeConn authenticates one edge connection (verifying SPIFFE peer identity
// when conn is a *tls.Conn), demultiplexes its streams, and dispatches each
// validated stream as an *EdgeAttributedConn.
func (r *SandboxReceiver) ServeConn(ctx context.Context, conn net.Conn, handler StreamHandler) error {
	defer conn.Close()
	if handler == nil {
		return errors.New("stream handler is required")
	}

	verifiedEdgeID := ""
	proxyPeer := addrPortFromNetAddr(conn.RemoteAddr()).Addr()
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			return err
		}
		cs := tc.ConnectionState()
		id, err := VerifyEdgePeerCert(cs.VerifiedChains, r.allowed)
		if err != nil {
			return err
		}
		verifiedEdgeID = id
	} else {
		return fmt.Errorf("%w: non-TLS edge connection rejected", ErrUnauthorizedEdgePeer)
	}

	mux := NewMux(conn, MuxConfig{
		IsClient:         false,
		MaxStreams:       r.maxStreams,
		StreamQueueBytes: r.streamQueueBytes,
	})
	defer mux.Close()

	stop := context.AfterFunc(ctx, func() { _ = mux.Close() })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		stream, err := mux.AcceptStream(ctx)
		if err != nil {
			return err
		}
		attributed, err := buildEdgeAttributedConn(stream, verifiedEdgeID, proxyPeer)
		if err != nil {
			_ = stream.Reset()
			continue
		}
		wg.Add(1)
		go func(ac *EdgeAttributedConn) {
			defer wg.Done()
			handler(ctx, ac)
		}(attributed)
	}
}

func buildEdgeAttributedConn(stream *Stream, verifiedEdgeID string, proxyPeer netip.Addr) (*EdgeAttributedConn, error) {
	meta := stream.OpenMeta()
	if meta.EdgeNodeID != "" && meta.EdgeNodeID != verifiedEdgeID {
		return nil, ErrEdgeNodeIDMismatch
	}
	meta.EdgeNodeID = verifiedEdgeID

	proto := strings.ToLower(strings.TrimSpace(meta.Protocol))
	if proto != "tcp" && proto != "udp" {
		return nil, ErrInvalidOpenMeta
	}
	srcIP, err := netip.ParseAddr(strings.TrimSpace(meta.SrcIP))
	if err != nil || !srcIP.IsValid() || srcIP.Zone() != "" {
		return nil, ErrInvalidOpenMeta
	}
	origIP, err := netip.ParseAddr(strings.TrimSpace(meta.OrigDstIP))
	if err != nil || !origIP.IsValid() || origIP.Zone() != "" {
		return nil, ErrInvalidOpenMeta
	}
	srcIP = srcIP.Unmap()
	origIP = origIP.Unmap()

	var remoteAddr, localAddr net.Addr
	if proto == "udp" {
		remoteAddr = &net.UDPAddr{IP: net.IP(srcIP.AsSlice()), Port: int(meta.SrcPort)}
		localAddr = &net.UDPAddr{IP: net.IP(origIP.AsSlice()), Port: int(meta.OrigDstPort)}
	} else {
		remoteAddr = &net.TCPAddr{IP: net.IP(srcIP.AsSlice()), Port: int(meta.SrcPort)}
		localAddr = &net.TCPAddr{IP: net.IP(origIP.AsSlice()), Port: int(meta.OrigDstPort)}
	}

	stream.meta = meta
	prov := protocol.Provenance{
		IngressMode: protocol.IngressEdgeForward,
		DomainID:    meta.NetworkDomainID,
		VerifiedBy:  "spiffe_mtls",
		ProxyPeerIP: canonicalAddrString(proxyPeer),
		LeaseID:     meta.DarkIPLeaseID,
		MigratedIP:  origIP.String(),
	}
	return &EdgeAttributedConn{
		Stream:     stream,
		remoteAddr: remoteAddr,
		localAddr:  localAddr,
		attr: EdgeAttribution{
			EdgeNodeID:      verifiedEdgeID,
			EdgeRouteID:     meta.RouteID,
			NetworkDomainID: meta.NetworkDomainID,
			DarkIPLeaseID:   meta.DarkIPLeaseID,
			TargetPotID:     meta.TargetPotID,
			OrigDstIP:       origIP.String(),
			OrigDstPort:     meta.OrigDstPort,
			ProxyPeer:       proxyPeer,
			Provenance:      prov,
		},
	}, nil
}

func toAllowSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, raw := range ids {
		if id := strings.TrimSpace(raw); id != "" {
			out[id] = true
		}
	}
	return out
}

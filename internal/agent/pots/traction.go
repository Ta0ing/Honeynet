package pots

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type connAttributionKey struct{}
type requestProvenanceKey struct{}

type connAttribution struct {
	ProxyPeer  netip.Addr
	Provenance *protocol.Provenance
}

type attributedConn interface {
	net.Conn
	ConnectionAttribution() connAttribution
}

type tractionResolver struct {
	trusted          []netip.Prefix
	requireSignature bool
	hmacSecret       string
	maxSkew          time.Duration
	now              func() time.Time
}

func newTractionResolver(cfg map[string]any) *tractionResolver {
	wire, ok := protocol.DecodeTractionWireConfig(cfg)
	if !ok {
		return nil
	}
	return newTractionResolverFromWire(wire)
}

func newTractionResolverFromWire(wire protocol.TractionWireConfig) *tractionResolver {
	prefixes := make([]netip.Prefix, 0, len(wire.TrustedProxies))
	for _, raw := range wire.TrustedProxies {
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			prefixes = append(prefixes, pfx.Masked())
		}
	}
	if len(prefixes) == 0 {
		return nil
	}
	skew := time.Duration(wire.MaxSkewSeconds) * time.Second
	if skew <= 0 {
		skew = protocol.DefaultTractionMaxSkewSeconds * time.Second
	}
	return &tractionResolver{
		trusted:          prefixes,
		requireSignature: wire.RequireSignature,
		hmacSecret:       wire.HMACSecret,
		maxSkew:          skew,
		now:              time.Now,
	}
}

func (tr *tractionResolver) isTrustedPeer(addr netip.Addr) bool {
	if tr == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, pfx := range tr.trusted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// resolveHTTP applies two-gate zero-spoofing WAF traction attribution.
// Gate 1: TCP socket peer MUST be inside TrustedProxies.
// Gate 2: HMAC-SHA256 verification (when require_signature=true or signature present)
// or right-to-left TrustedProxies-aware XFF / client header extraction.
// Any verification failure fails closed to direct attribution.
func (tr *tractionResolver) resolveHTTP(r *http.Request) (*http.Request, *protocol.Provenance) {
	if r == nil {
		return nil, nil
	}
	connAttr, hasConnAttr := r.Context().Value(connAttributionKey{}).(connAttribution)
	if tr == nil {
		if hasConnAttr && connAttr.Provenance != nil {
			prov := *connAttr.Provenance
			return r.WithContext(context.WithValue(r.Context(), requestProvenanceKey{}, &prov)), &prov
		}
		return r, nil
	}

	peerAddr, peerPort := parseRemoteAddrPort(r.RemoteAddr)
	if hasConnAttr && connAttr.ProxyPeer.IsValid() {
		peerAddr = connAttr.ProxyPeer
	}

	// Gate 1: Untrusted network peers can NEVER spoof client IP or traction metadata.
	if !tr.isTrustedPeer(peerAddr) {
		return r, nil
	}

	headers := r.Header
	clientIP := strings.TrimSpace(headers.Get(protocol.TractionHeaderClientIP))
	ruleID := strings.TrimSpace(headers.Get(protocol.TractionHeaderRuleID))
	leaseID := strings.TrimSpace(headers.Get(protocol.TractionHeaderLeaseID))
	wafID := strings.TrimSpace(headers.Get(protocol.TractionHeaderWAF))
	signedHost := strings.TrimSpace(headers.Get(protocol.TractionHeaderHost))
	origURI := strings.TrimSpace(headers.Get(protocol.TractionHeaderURI))
	ts := strings.TrimSpace(headers.Get(protocol.TractionHeaderTS))
	sig := strings.TrimSpace(headers.Get(protocol.TractionHeaderSig))

	origHost := signedHost
	if origHost == "" {
		origHost = strings.TrimSpace(headers.Get("X-Forwarded-Host"))
	}
	if origHost == "" {
		origHost = r.Host
	}
	if origURI == "" && r.URL != nil {
		origURI = r.URL.RequestURI()
	}

	now := time.Now()
	if tr.now != nil {
		now = tr.now()
	}

	var verifiedIP string
	var verifiedBy string

	if tr.requireSignature {
		if !protocol.VerifyTractionSignature(tr.hmacSecret, ts, clientIP, ruleID, leaseID, signedHost, sig, now, tr.maxSkew) {
			return r, nil
		}
		verifiedIP = canonicalNetIP(clientIP)
		if verifiedIP == "" {
			return r, nil
		}
		verifiedBy = "hmac"
	} else {
		if sig != "" && tr.hmacSecret != "" {
			if !protocol.VerifyTractionSignature(tr.hmacSecret, ts, clientIP, ruleID, leaseID, signedHost, sig, now, tr.maxSkew) {
				return r, nil
			}
			verifiedIP = canonicalNetIP(clientIP)
			verifiedBy = "hmac"
		} else {
			if ip := canonicalNetIP(clientIP); ip != "" {
				verifiedIP = ip
				verifiedBy = "cidr"
			} else if ip := canonicalNetIP(headers.Get("X-Real-IP")); ip != "" {
				verifiedIP = ip
				verifiedBy = "cidr"
			} else if ip := tr.extractRightToLeftXFF(headers.Values("X-Forwarded-For")); ip != "" {
				verifiedIP = ip
				verifiedBy = "cidr"
			} else if hasConnAttr && connAttr.Provenance != nil {
				prov := *connAttr.Provenance
				if prov.OriginalHost == "" {
					prov.OriginalHost = origHost
				}
				if prov.OriginalURI == "" {
					prov.OriginalURI = origURI
				}
				return r.WithContext(context.WithValue(r.Context(), requestProvenanceKey{}, &prov)), &prov
			}
		}
	}

	if verifiedIP == "" {
		return r, nil
	}

	prov := &protocol.Provenance{
		IngressMode:    protocol.IngressWAFTraction,
		VerifiedBy:     verifiedBy,
		ProxyPeerIP:    peerAddr.String(),
		WAFID:          wafID,
		TractionRuleID: ruleID,
		LeaseID:        leaseID,
		OriginalHost:   origHost,
		OriginalURI:    origURI,
	}
	if hasConnAttr && connAttr.Provenance != nil {
		if prov.WAFID == "" {
			prov.WAFID = connAttr.Provenance.WAFID
		}
		if prov.TractionRuleID == "" {
			prov.TractionRuleID = connAttr.Provenance.TractionRuleID
		}
		if prov.LeaseID == "" {
			prov.LeaseID = connAttr.Provenance.LeaseID
		}
	}

	attributed := r.WithContext(context.WithValue(r.Context(), requestProvenanceKey{}, prov))
	attributed.RemoteAddr = net.JoinHostPort(verifiedIP, strconv.Itoa(peerPort))
	return attributed, prov
}

func (tr *tractionResolver) extractRightToLeftXFF(values []string) string {
	var hops []string
	for _, line := range values {
		for part := range strings.SplitSeq(line, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				hops = append(hops, part)
			}
		}
	}
	// Walk from right (closest to proxy) to left, skipping trusted proxy hops.
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := parseStrictIP(hops[i])
		if err != nil {
			return ""
		}
		if tr.isTrustedPeer(addr) {
			continue
		}
		return addr.String()
	}
	return ""
}

func parseRemoteAddrPort(remote string) (netip.Addr, int) {
	if ap, err := netip.ParseAddrPort(strings.TrimSpace(remote)); err == nil {
		return ap.Addr().Unmap().WithZone(""), int(ap.Port())
	}
	host, portText, err := net.SplitHostPort(strings.TrimSpace(remote))
	if err != nil {
		addr := parseCanonicalAddr(remote)
		return addr, 0
	}
	port, _ := strconv.Atoi(portText)
	return parseCanonicalAddr(host), port
}

func parseStrictIP(raw string) (netip.Addr, error) {
	raw = strings.Trim(strings.TrimSpace(raw), "[]")
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return netip.Addr{}, net.InvalidAddrError(raw)
	}
	return addr, nil
}

func canonicalNetIP(raw string) string {
	addr, err := parseStrictIP(raw)
	if err != nil {
		return ""
	}
	return addr.String()
}

func requestProvenance(ctx context.Context) *protocol.Provenance {
	if ctx == nil {
		return nil
	}
	prov, _ := ctx.Value(requestProvenanceKey{}).(*protocol.Provenance)
	return prov
}

func sinkWithProvenance(sink Sink, prov *protocol.Provenance) Sink {
	if prov == nil {
		return sink
	}
	copied := *prov
	return func(ev protocol.Event) {
		protocol.AttachProvenance(&ev, copied)
		sink(ev)
	}
}

func sinkForRequest(r *http.Request, sink Sink) Sink {
	if r == nil {
		return sink
	}
	return sinkWithProvenance(sink, requestProvenance(r.Context()))
}

func extractConnAttribution(conn net.Conn) (connAttribution, bool) {
	if tc, ok := conn.(*tls.Conn); ok {
		conn = tc.NetConn()
	}
	if ac, ok := conn.(attributedConn); ok {
		return ac.ConnectionAttribution(), true
	}
	return connAttribution{}, false
}

func sinkForConn(conn net.Conn, sink Sink) Sink {
	if attr, ok := extractConnAttribution(conn); ok {
		return sinkWithProvenance(sink, attr.Provenance)
	}
	return sink
}

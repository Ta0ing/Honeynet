package pots

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
)

const (
	proxyProtoReadTimeout = 2 * time.Second
	proxyV1MaxLen         = 107
	proxyV2MaxPayload     = 536

	// Custom PROXY v2 TLV types for Honeynet WAF traction metadata & HMAC signature.
	proxyTLVTractionMeta = 0xE0
	proxyTLVTractionSig  = 0xE1
)

type proxyProtoListener struct {
	net.Listener
	resolver *tractionResolver
	mode     string
}

func newProxyProtoListener(ln net.Listener, cfg protocol.TractionWireConfig) (net.Listener, error) {
	resolver := newTractionResolverFromWire(cfg)
	if resolver == nil {
		return nil, errors.New("proxy protocol requires at least one trusted proxy CIDR")
	}
	return &proxyProtoListener{
		Listener: ln,
		resolver: resolver,
		mode:     cfg.ProxyProtocol,
	}, nil
}

func (l *proxyProtoListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peerAddr, _ := parseRemoteAddrPort(conn.RemoteAddr().String())
		if !l.resolver.isTrustedPeer(peerAddr) {
			if l.mode == protocol.ProxyProtocolRequired {
				_ = conn.Close()
				continue
			}
			// Untrusted peer in optional mode: never read/trust PROXY header.
			return conn, nil
		}
		wrapped, ok := l.unwrapTrusted(conn, peerAddr)
		if !ok {
			_ = conn.Close()
			continue
		}
		return wrapped, nil
	}
}

func (l *proxyProtoListener) unwrapTrusted(conn net.Conn, peerAddr netip.Addr) (net.Conn, bool) {
	reader := bufio.NewReaderSize(conn, 1024)
	_ = conn.SetReadDeadline(time.Now().Add(proxyProtoReadTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	peek, err := reader.Peek(12)
	if err != nil && len(peek) == 0 {
		return nil, false
	}

	var srcAddr, dstAddr *net.TCPAddr
	var meta proxyTractionTLV
	var sig string
	var parsed bool

	switch {
	case len(peek) >= len(proxyV2Sig) && bytes.Equal(peek[:len(proxyV2Sig)], proxyV2Sig):
		srcAddr, dstAddr, meta, sig, err = readProxyV2(reader)
		if err != nil {
			return nil, false
		}
		parsed = srcAddr != nil
	case len(peek) >= len(proxyV1Prefix) && bytes.Equal(peek[:len(proxyV1Prefix)], proxyV1Prefix):
		srcAddr, dstAddr, err = readProxyV1(reader)
		if err != nil {
			return nil, false
		}
		parsed = srcAddr != nil
	default:
		if l.mode == protocol.ProxyProtocolRequired {
			return nil, false
		}
		return &bufferedConn{Conn: conn, reader: reader}, true
	}

	if !parsed {
		// PROXY LOCAL / UNKNOWN command keeps real peer address without traction attribution.
		return &bufferedConn{Conn: conn, reader: reader}, true
	}

	realIP, ok := netip.AddrFromSlice(srcAddr.IP)
	if !ok {
		return nil, false
	}
	realIP = realIP.Unmap()

	verifiedBy := "proxy_protocol"
	if l.resolver.requireSignature {
		now := time.Now()
		if l.resolver.now != nil {
			now = l.resolver.now()
		}
		if !protocol.VerifyTractionSignature(l.resolver.hmacSecret, meta.TS, realIP.String(), meta.RuleID, meta.LeaseID, meta.Host, sig, now, l.resolver.maxSkew) {
			if l.mode == protocol.ProxyProtocolRequired {
				return nil, false
			}
			return &bufferedConn{Conn: conn, reader: reader}, true
		}
		verifiedBy = "hmac"
	} else if sig != "" && l.resolver.hmacSecret != "" {
		now := time.Now()
		if l.resolver.now != nil {
			now = l.resolver.now()
		}
		if protocol.VerifyTractionSignature(l.resolver.hmacSecret, meta.TS, realIP.String(), meta.RuleID, meta.LeaseID, meta.Host, sig, now, l.resolver.maxSkew) {
			verifiedBy = "hmac"
		}
	}

	prov := &protocol.Provenance{
		IngressMode:    protocol.IngressWAFTraction,
		VerifiedBy:     verifiedBy,
		ProxyPeerIP:    peerAddr.String(),
		WAFID:          meta.WAFID,
		TractionRuleID: meta.RuleID,
		LeaseID:        meta.LeaseID,
		OriginalHost:   meta.Host,
		OriginalURI:    meta.URI,
	}
	return &proxyAttributedConn{
		Conn:       conn,
		reader:     reader,
		remoteAddr: srcAddr,
		localAddr:  dstAddr,
		attr: connAttribution{
			ProxyPeer:  peerAddr,
			Provenance: prov,
		},
	}, true
}

type proxyTractionTLV struct {
	WAFID   string `json:"waf_id"`
	RuleID  string `json:"rule_id"`
	LeaseID string `json:"lease_id"`
	Host    string `json:"host"`
	URI     string `json:"uri"`
	TS      string `json:"ts"`
}

func readProxyV1(reader *bufio.Reader) (*net.TCPAddr, *net.TCPAddr, error) {
	var line []byte
	for len(line) < proxyV1MaxLen {
		b, err := reader.ReadByte()
		if err != nil {
			return nil, nil, err
		}
		line = append(line, b)
		if len(line) >= 2 && line[len(line)-2] == '\r' && line[len(line)-1] == '\n' {
			break
		}
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return nil, nil, errors.New("malformed PROXY v1 line")
	}
	parts := strings.Split(string(line[:len(line)-2]), " ")
	if len(parts) < 2 || parts[0] != "PROXY" {
		return nil, nil, errors.New("invalid PROXY v1 header")
	}
	if parts[1] == "UNKNOWN" {
		return nil, nil, nil
	}
	if len(parts) != 6 || (parts[1] != "TCP4" && parts[1] != "TCP6") {
		return nil, nil, errors.New("unsupported PROXY v1 protocol")
	}
	srcIP, err := parseStrictIP(parts[2])
	if err != nil {
		return nil, nil, err
	}
	dstIP, err := parseStrictIP(parts[3])
	if err != nil {
		return nil, nil, err
	}
	if (parts[1] == "TCP4" && (!srcIP.Is4() || !dstIP.Is4())) || (parts[1] == "TCP6" && (!srcIP.Is6() || !dstIP.Is6())) {
		return nil, nil, errors.New("PROXY v1 address family mismatch")
	}
	srcPort, err := parsePort(parts[4])
	if err != nil {
		return nil, nil, err
	}
	dstPort, err := parsePort(parts[5])
	if err != nil {
		return nil, nil, err
	}
	return &net.TCPAddr{IP: srcIP.AsSlice(), Port: srcPort}, &net.TCPAddr{IP: dstIP.AsSlice(), Port: dstPort}, nil
}

func readProxyV2(reader *bufio.Reader) (*net.TCPAddr, *net.TCPAddr, proxyTractionTLV, string, error) {
	var header [16]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, nil, proxyTractionTLV{}, "", err
	}
	if !bytes.Equal(header[:12], proxyV2Sig) {
		return nil, nil, proxyTractionTLV{}, "", errors.New("invalid PROXY v2 signature")
	}
	verCmd := header[12]
	if verCmd>>4 != 0x2 {
		return nil, nil, proxyTractionTLV{}, "", errors.New("unsupported PROXY v2 version")
	}
	cmd := verCmd & 0x0F
	famProto := header[13]
	payloadLen := int(binary.BigEndian.Uint16(header[14:16]))
	if payloadLen > proxyV2MaxPayload {
		return nil, nil, proxyTractionTLV{}, "", fmt.Errorf("PROXY v2 payload %d exceeds limit", payloadLen)
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, nil, proxyTractionTLV{}, "", err
	}
	if cmd == 0x0 { // LOCAL
		return nil, nil, proxyTractionTLV{}, "", nil
	}
	if cmd != 0x1 { // PROXY
		return nil, nil, proxyTractionTLV{}, "", errors.New("unsupported PROXY v2 command")
	}
	var srcAddr, dstAddr *net.TCPAddr
	var tlvOffset int
	switch famProto {
	case 0x11: // AF_INET + STREAM
		if len(payload) < 12 {
			return nil, nil, proxyTractionTLV{}, "", errors.New("truncated PROXY v2 IPv4 payload")
		}
		srcIP := make(net.IP, 4)
		dstIP := make(net.IP, 4)
		copy(srcIP, payload[0:4])
		copy(dstIP, payload[4:8])
		srcAddr = &net.TCPAddr{IP: srcIP, Port: int(binary.BigEndian.Uint16(payload[8:10]))}
		dstAddr = &net.TCPAddr{IP: dstIP, Port: int(binary.BigEndian.Uint16(payload[10:12]))}
		tlvOffset = 12
	case 0x21: // AF_INET6 + STREAM
		if len(payload) < 36 {
			return nil, nil, proxyTractionTLV{}, "", errors.New("truncated PROXY v2 IPv6 payload")
		}
		srcIP := make(net.IP, 16)
		dstIP := make(net.IP, 16)
		copy(srcIP, payload[0:16])
		copy(dstIP, payload[16:32])
		srcAddr = &net.TCPAddr{IP: srcIP, Port: int(binary.BigEndian.Uint16(payload[32:34]))}
		dstAddr = &net.TCPAddr{IP: dstIP, Port: int(binary.BigEndian.Uint16(payload[34:36]))}
		tlvOffset = 36
	default:
		return nil, nil, proxyTractionTLV{}, "", nil
	}

	var meta proxyTractionTLV
	var sig string
	for pos := tlvOffset; pos+3 <= len(payload); {
		tlvType := payload[pos]
		tlvLen := int(binary.BigEndian.Uint16(payload[pos+1 : pos+3]))
		pos += 3
		if pos+tlvLen > len(payload) {
			return nil, nil, proxyTractionTLV{}, "", errors.New("truncated PROXY v2 TLV")
		}
		value := payload[pos : pos+tlvLen]
		pos += tlvLen
		switch tlvType {
		case proxyTLVTractionMeta:
			_ = json.Unmarshal(value, &meta)
		case proxyTLVTractionSig:
			sig = strings.TrimSpace(string(value))
		}
	}
	return srcAddr, dstAddr, meta, sig, nil
}

func parsePort(raw string) (int, error) {
	port, err := strconv.Atoi(raw)
	if err != nil || port < 0 || port > 65535 {
		return 0, errors.New("invalid port")
	}
	return port, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

type proxyAttributedConn struct {
	net.Conn
	reader     *bufio.Reader
	remoteAddr net.Addr
	localAddr  net.Addr
	attr       connAttribution
}

// WrapProxyAttributedConn wraps conn with explicit remote/local endpoint
// attribution and provenance metadata so external L4 streams (such as edge_lite
// -> sandbox tunnels in Wave 3) integrate directly with JA3/HASSH extraction
// and pot event attribution without altering or pre-reading initial wire bytes.
func WrapProxyAttributedConn(conn net.Conn, remoteAddr, localAddr net.Addr, proxyPeer netip.Addr, provenance *protocol.Provenance) net.Conn {
	if conn == nil {
		return nil
	}
	var provCopy *protocol.Provenance
	if provenance != nil {
		copied := *provenance
		provCopy = &copied
	}
	var peer netip.Addr
	if proxyPeer.IsValid() {
		peer = proxyPeer.Unmap().WithZone("")
	}
	return &proxyAttributedConn{
		Conn:       conn,
		remoteAddr: remoteAddr,
		localAddr:  localAddr,
		attr: connAttribution{
			ProxyPeer:  peer,
			Provenance: provCopy,
		},
	}
}

func (c *proxyAttributedConn) Read(p []byte) (int, error) {
	if c.reader != nil {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *proxyAttributedConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

func (c *proxyAttributedConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return c.Conn.LocalAddr()
}

func (c *proxyAttributedConn) ConnectionAttribution() connAttribution {
	return c.attr
}

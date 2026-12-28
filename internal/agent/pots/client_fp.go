package pots

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- JA3 and HASSH specifications require MD5 digesting
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxJA3CaptureBytes   = 16 << 10
	maxHASSHCaptureBytes = 32 << 10
)

// ClientFingerprint represents a passive transport-layer client tool fingerprint
// (Salesforce JA3 for TLS ClientHello or Salesforce HASSH for SSH_MSG_KEXINIT).
type ClientFingerprint struct {
	Kind string `json:"kind"`
	Hash string `json:"hash"`
	Raw  string `json:"raw"`
}

// ToMap serializes ClientFingerprint into the canonical Event.Payload["client_fp"] structure.
func (fp *ClientFingerprint) ToMap() map[string]any {
	if fp == nil || fp.Kind == "" || fp.Hash == "" {
		return nil
	}
	return map[string]any{
		"kind": fp.Kind,
		"hash": fp.Hash,
		"raw":  fp.Raw,
	}
}

type clientFPProvider interface {
	ClientFingerprint() *ClientFingerprint
}

type connClientFPSourceKey struct{}

func isStrictSchemaAIEvent(eventType string) bool {
	switch eventType {
	case protocol.AIInteractionCapability,
		protocol.AIChatCapability,
		protocol.AIDefenseCapability,
		protocol.AITerminalCapability:
		return true
	default:
		return false
	}
}

func attachClientFPToEvent(ev *protocol.Event, fp *ClientFingerprint) {
	if ev == nil || fp == nil || isStrictSchemaAIEvent(ev.EventType) {
		return
	}
	m := fp.ToMap()
	if m == nil {
		return
	}
	if ev.Payload == nil {
		ev.Payload = make(map[string]any, 1)
	}
	if _, exists := ev.Payload["client_fp"]; !exists {
		ev.Payload["client_fp"] = m
	}
}

func extractClientFPSource(conn net.Conn) clientFPProvider {
	for conn != nil {
		if tc, ok := conn.(*tls.Conn); ok {
			conn = tc.NetConn()
			continue
		}
		if p, ok := conn.(clientFPProvider); ok {
			return p
		}
		if tc, ok := conn.(*terminalConn); ok {
			conn = tc.Conn
			continue
		}
		break
	}
	return nil
}

func extractClientFP(conn net.Conn) *ClientFingerprint {
	if src := extractClientFPSource(conn); src != nil {
		return src.ClientFingerprint()
	}
	return nil
}

type ja3Listener struct {
	net.Listener
}

func wrapJA3Listener(ln net.Listener) net.Listener {
	if ln == nil {
		return nil
	}
	return &ja3Listener{Listener: ln}
}

func (l *ja3Listener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newJA3Conn(conn), nil
}

// ja3Conn passively tees initial ingress bytes read by crypto/tls during
// Server.Handshake so ClientHello is fingerprinted without blocking Accept().
type ja3Conn struct {
	net.Conn
	mu   sync.RWMutex
	buf  []byte
	done bool
	fp   *ClientFingerprint
}

func newJA3Conn(conn net.Conn) *ja3Conn {
	return &ja3Conn{Conn: conn}
}

func (c *ja3Conn) ConnectionAttribution() connAttribution {
	if ac, ok := c.Conn.(attributedConn); ok {
		return ac.ConnectionAttribution()
	}
	return connAttribution{}
}

func (c *ja3Conn) ClientFingerprint() *ClientFingerprint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.fp
}

func (c *ja3Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observeIngress(p[:n])
	}
	return n, err
}

func (c *ja3Conn) observeIngress(chunk []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	rem := maxJA3CaptureBytes - len(c.buf)
	if rem > 0 {
		take := min(len(chunk), rem)
		c.buf = append(c.buf, chunk[:take]...)
	}
	fp, complete := tryParseTLSClientHelloJA3(c.buf)
	if complete || len(c.buf) >= maxJA3CaptureBytes {
		c.fp = fp
		c.buf = nil
		c.done = true
	}
}

func isTLSGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// tryParseTLSClientHelloJA3 extracts a TLS Handshake ClientHello across one or
// more TLS 0x16 records. Returns (fp, true) when parsing succeeded or failed
// definitively, and (nil, false) when more bytes are needed.
func tryParseTLSClientHelloJA3(raw []byte) (*ClientFingerprint, bool) {
	if len(raw) < 5 {
		return nil, false
	}
	// TLS Handshake record ContentType is 0x16 (22) with major version 0x03.
	if raw[0] != 0x16 || raw[1] != 0x03 {
		return nil, true
	}

	var hs []byte
	pos := 0
	for pos+5 <= len(raw) {
		if raw[pos] != 0x16 {
			// Non-handshake record before ClientHello completed.
			return nil, true
		}
		recLen := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		if recLen <= 0 || recLen > maxJA3CaptureBytes {
			return nil, true
		}
		if pos+5+recLen > len(raw) {
			// Check if we already reassembled the full ClientHello message inside a partial record.
			hs = append(hs, raw[pos+5:]...)
			break
		}
		hs = append(hs, raw[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hs) >= 4 {
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+msgLen {
				break
			}
		}
	}

	if len(hs) < 4 {
		return nil, false
	}
	// HandshakeType ClientHello == 0x01.
	if hs[0] != 0x01 {
		return nil, true
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if msgLen < 38 || msgLen > maxJA3CaptureBytes {
		return nil, true
	}
	if len(hs) < 4+msgLen {
		return nil, false
	}
	fp := ComputeJA3FromClientHelloBody(hs[4 : 4+msgLen])
	return fp, true
}

// ComputeJA3FromClientHelloBody computes canonical Salesforce JA3 from a TLS
// ClientHello handshake message body (starting at client_version).
func ComputeJA3FromClientHelloBody(body []byte) *ClientFingerprint {
	// client_version (2) + random (32) + session_id_len (1)
	if len(body) < 35 {
		return nil
	}
	clientVersion := binary.BigEndian.Uint16(body[0:2])
	offset := 34

	sessionIDLen := int(body[offset])
	offset++
	if offset+sessionIDLen+2 > len(body) {
		return nil
	}
	offset += sessionIDLen

	cipherBytesLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if cipherBytesLen < 2 || cipherBytesLen%2 != 0 || offset+cipherBytesLen+1 > len(body) {
		return nil
	}
	ciphers := make([]string, 0, cipherBytesLen/2)
	for i := 0; i < cipherBytesLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[offset+i : offset+i+2])
		if !isTLSGREASE(cs) {
			ciphers = append(ciphers, strconv.Itoa(int(cs)))
		}
	}
	offset += cipherBytesLen

	compMethodsLen := int(body[offset])
	offset++
	if compMethodsLen < 1 || offset+compMethodsLen > len(body) {
		return nil
	}
	offset += compMethodsLen

	var extensions []string
	var curves []string
	var pointFormats []string

	if offset+2 <= len(body) {
		extTotalLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
		offset += 2
		if extTotalLen < 0 || offset+extTotalLen > len(body) {
			return nil
		}
		extEnd := offset + extTotalLen
		for offset+4 <= extEnd {
			extType := binary.BigEndian.Uint16(body[offset : offset+2])
			extLen := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
			offset += 4
			if offset+extLen > extEnd {
				return nil
			}
			extData := body[offset : offset+extLen]
			offset += extLen

			if isTLSGREASE(extType) {
				continue
			}
			extensions = append(extensions, strconv.Itoa(int(extType)))

			switch extType {
			case 0x000a: // supported_groups (elliptic_curves)
				if len(extData) >= 2 {
					listLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if listLen%2 == 0 && 2+listLen <= len(extData) {
						for i := 2; i < 2+listLen; i += 2 {
							grp := binary.BigEndian.Uint16(extData[i : i+2])
							if !isTLSGREASE(grp) {
								curves = append(curves, strconv.Itoa(int(grp)))
							}
						}
					}
				}
			case 0x000b: // ec_point_formats
				if len(extData) >= 1 {
					listLen := int(extData[0])
					if 1+listLen <= len(extData) {
						for i := 1; i < 1+listLen; i++ {
							pointFormats = append(pointFormats, strconv.Itoa(int(extData[i])))
						}
					}
				}
			}
		}
	}

	raw := strconv.Itoa(int(clientVersion)) + "," +
		strings.Join(ciphers, "-") + "," +
		strings.Join(extensions, "-") + "," +
		strings.Join(curves, "-") + "," +
		strings.Join(pointFormats, "-")

	sum := md5.Sum([]byte(raw)) // #nosec G401 -- JA3 spec
	return &ClientFingerprint{
		Kind: "ja3",
		Hash: hex.EncodeToString(sum[:]),
		Raw:  raw,
	}
}

// hasshConn passively observes the initial SSH-2.0 client banner and the first
// unencrypted SSH_MSG_KEXINIT (msg 20) packet to compute Salesforce HASSH.
type hasshConn struct {
	net.Conn
	mu   sync.RWMutex
	buf  []byte
	done bool
	fp   *ClientFingerprint
}

func newHASSHConn(conn net.Conn) *hasshConn {
	return &hasshConn{Conn: conn}
}

func (c *hasshConn) ConnectionAttribution() connAttribution {
	if ac, ok := c.Conn.(attributedConn); ok {
		return ac.ConnectionAttribution()
	}
	return connAttribution{}
}

func (c *hasshConn) ClientFingerprint() *ClientFingerprint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.fp
}

func (c *hasshConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observeIngress(p[:n])
	}
	return n, err
}

func (c *hasshConn) observeIngress(chunk []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	rem := maxHASSHCaptureBytes - len(c.buf)
	if rem > 0 {
		take := min(len(chunk), rem)
		c.buf = append(c.buf, chunk[:take]...)
	}
	fp, complete := tryParseSSHClientKexInitHASSH(c.buf)
	if complete || len(c.buf) >= maxHASSHCaptureBytes {
		c.fp = fp
		c.buf = nil
		c.done = true
	}
}

func tryParseSSHClientKexInitHASSH(raw []byte) (*ClientFingerprint, bool) {
	// Locate the client's "SSH-" identification line ending in '\n'.
	pos := 0
	foundBanner := false
	for {
		nl := bytes.IndexByte(raw[pos:], '\n')
		if nl < 0 {
			if len(raw) > 2048 {
				return nil, true
			}
			return nil, false
		}
		line := raw[pos : pos+nl]
		pos += nl + 1
		if bytes.HasPrefix(line, []byte("SSH-")) {
			foundBanner = true
			break
		}
		if pos > 2048 {
			return nil, true
		}
	}
	if !foundBanner {
		return nil, false
	}

	// RFC 4253 Section 6 binary packet protocol:
	// uint32 packet_length + byte padding_length + payload + padding (no MAC prior to NEWKEYS).
	pkt := raw[pos:]
	if len(pkt) < 6 {
		return nil, false
	}
	pktLen := int(binary.BigEndian.Uint32(pkt[0:4]))
	if pktLen < 6 || pktLen > maxHASSHCaptureBytes {
		return nil, true
	}
	if len(pkt) < 4+pktLen {
		return nil, false
	}
	padLen := int(pkt[4])
	payloadLen := pktLen - padLen - 1
	if payloadLen < 1 || 5+payloadLen > 4+pktLen {
		return nil, true
	}
	payload := pkt[5 : 5+payloadLen]
	// First packet after version banner is SSH_MSG_KEXINIT (20). If SSH_MSG_IGNORE (2)
	// or SSH_MSG_DEBUG (4) precedes it, skip forward to SSH_MSG_KEXINIT.
	for payload[0] != 20 {
		if payload[0] != 2 && payload[0] != 4 {
			return nil, true
		}
		pkt = pkt[4+pktLen:]
		if len(pkt) < 6 {
			return nil, false
		}
		pktLen = int(binary.BigEndian.Uint32(pkt[0:4]))
		if pktLen < 6 || pktLen > maxHASSHCaptureBytes {
			return nil, true
		}
		if len(pkt) < 4+pktLen {
			return nil, false
		}
		padLen = int(pkt[4])
		payloadLen = pktLen - padLen - 1
		if payloadLen < 1 || 5+payloadLen > 4+pktLen {
			return nil, true
		}
		payload = pkt[5 : 5+payloadLen]
	}

	return ComputeHASSHFromKexInitPayload(payload), true
}

// ComputeHASSHFromKexInitPayload computes canonical Salesforce client HASSH from
// an SSH_MSG_KEXINIT payload (starting with byte 20 followed by 16-byte cookie).
func ComputeHASSHFromKexInitPayload(payload []byte) *ClientFingerprint {
	// byte(20) + 16-byte cookie + 10 name-lists
	if len(payload) < 17+40 || payload[0] != 20 {
		return nil
	}
	offset := 17
	var lists [10]string
	for i := range 10 {
		if offset+4 > len(payload) {
			return nil
		}
		n := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
		offset += 4
		if n < 0 || offset+n > len(payload) {
			return nil
		}
		lists[i] = string(payload[offset : offset+n])
		offset += n
	}

	// Salesforce client HASSH = kex_algorithms;encryption_algorithms_c2s;mac_algorithms_c2s;compression_algorithms_c2s
	// Indices in RFC 4253 Section 7.1: 0 (kex), 2 (enc_c2s), 4 (mac_c2s), 6 (comp_c2s).
	raw := lists[0] + ";" + lists[2] + ";" + lists[4] + ";" + lists[6]
	sum := md5.Sum([]byte(raw)) // #nosec G401 -- HASSH spec
	return &ClientFingerprint{
		Kind: "hassh",
		Hash: hex.EncodeToString(sum[:]),
		Raw:  raw,
	}
}

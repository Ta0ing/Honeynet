package pots

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxRDPFrame       = 64 << 10
	rdpProtocolSSL    = 0x00000001
	rdpProtocolHybrid = 0x00000002
	defaultRDPCertCN  = "WIN-RDP01.corp.internal"
)

type RDPService struct {
	listener    net.Listener
	once        sync.Once
	tlsProvider TLSProvider
	identity    smbIdentity
}

func (s *RDPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("rdp|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.identity = resolveSMBIdentity(seed, target.Config)
	tlsCfg := s.resolveRDPTLSConfig(target.Config, s.identity.dnsHost)
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, tlsCfg, sinkForConn(conn, sink)) })
	return nil
}

func (s *RDPService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *RDPService) resolveRDPTLSConfig(cfg map[string]any, fallbackCN string) *tls.Config {
	profileName := strings.TrimSpace(configString(cfg, "tls_profile", ""))
	if profileName == "" && s.tlsProvider == nil {
		return nil
	}
	effectiveCfg := make(map[string]any, len(cfg)+2)
	for k, v := range cfg {
		effectiveCfg[k] = v
	}
	if profileName == "" {
		effectiveCfg["tls_profile"] = TLSProfileIISWindows
		if strings.TrimSpace(configString(effectiveCfg, "tls_cert_cn", "")) == "" {
			if fallbackCN == "" {
				fallbackCN = defaultRDPCertCN
			}
			effectiveCfg["tls_cert_cn"] = fallbackCN
		}
	}
	built, err := BuildTLSProfileConfig(effectiveCfg, s.tlsProvider)
	if err != nil {
		if s.tlsProvider != nil {
			if fallback := s.tlsProvider.TLSConfig(); fallback != nil {
				cloned := fallback.Clone()
				cloned.NextProtos = nil
				return cloned
			}
		}
		return nil
	}
	cloned := built.Clone()
	// Native RDP / CredSSP over TLS does not negotiate HTTP/2 ALPN.
	cloned.NextProtos = nil
	return cloned
}

func (s *RDPService) handle(conn net.Conn, tlsCfg *tls.Config, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	payload, err := readTPKT(conn)
	if err != nil || len(payload) < 7 || payload[1] != 0xe0 {
		return
	}
	username := rdpCookieUsername(payload[7:])
	requestedProtocols, hasNegotiation := rdpRequestedProtocols(payload[7:])
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())

	negotiateTLS := hasNegotiation && (requestedProtocols&(rdpProtocolSSL|rdpProtocolHybrid)) != 0 && tlsCfg != nil
	selectedProtocol := uint32(0)
	if negotiateTLS {
		selectedProtocol = rdpProtocolSSL
	}

	connPayload := map[string]any{
		"username":            username,
		"requested_protocols": requestedProtocols,
		"has_negotiation":     hasNegotiation,
		"selected_protocol":   selectedProtocol,
	}
	if username != "" {
		attachAuthAttempt(connPayload, "rdp", "mstshash-cookie", username, "", map[string]any{
			"source": "mstshash-cookie",
		})
	}
	sink(protocol.NewEvent("rdp.connection", src, dst, connPayload, "remote-access", "recon"))

	if username != "" {
		userPayload := map[string]any{"username": username, "source": "mstshash-cookie"}
		attachAuthAttempt(userPayload, "rdp", "mstshash-cookie", username, "", map[string]any{
			"source": "mstshash-cookie",
		})
		sink(protocol.NewEvent("rdp.username", src, dst, userPayload, "credential"))
	}

	var dstRef [2]byte
	_, _ = rand.Read(dstRef[:])
	if dstRef[0] == 0 && dstRef[1] == 0 {
		dstRef[1] = 1
	}
	response := []byte{0x06, 0xd0, payload[4], payload[5], dstRef[0], dstRef[1], 0x00}
	if hasNegotiation {
		response[0] = 0x0e
		var neg [8]byte
		neg[0] = 0x02 // TYPE_RDP_NEG_RSP
		neg[1] = 0x00
		binary.LittleEndian.PutUint16(neg[2:4], 8)
		binary.LittleEndian.PutUint32(neg[4:8], selectedProtocol)
		response = append(response, neg[:]...)
	}
	if err := writeTPKT(conn, response); err != nil || !negotiateTLS {
		return
	}

	jc := newJA3Conn(conn)
	tlsConn := tls.Server(jc, tlsCfg)
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	hsErr := tlsConn.Handshake()
	fp := jc.ClientFingerprint()
	if hsErr != nil {
		if fp != nil {
			tlsPayload := map[string]any{
				"handshake_completed": false,
				"selected_protocol":   selectedProtocol,
			}
			tlsEv := protocol.NewEvent("rdp.tls", src, dst, tlsPayload, "remote-access", "recon")
			attachClientFPToEvent(&tlsEv, fp)
			sink(tlsEv)
		}
		return
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	certCN := ""
	if len(tlsCfg.Certificates) > 0 && tlsCfg.Certificates[0].Leaf != nil {
		certCN = tlsCfg.Certificates[0].Leaf.Subject.CommonName
	}

	_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	frame := make([]byte, 4096)
	n, _ := tlsConn.Read(frame)
	postTLS := frame[:n]
	hasNTLMSSP := bytes.Contains(postTLS, []byte("NTLMSSP\x00"))

	tlsPayload := map[string]any{
		"handshake_completed": true,
		"selected_protocol":   selectedProtocol,
		"tls_version":         state.Version,
		"cipher_suite":        state.CipherSuite,
		"server_name":         state.ServerName,
		"cert_cn":             certCN,
		"post_tls_bytes":      n,
		"has_ntlmssp":         hasNTLMSSP,
	}
	tlsEv := protocol.NewEvent("rdp.tls", src, dst, tlsPayload, "remote-access", "session")
	attachClientFPToEvent(&tlsEv, fp)
	sink(tlsEv)

	if !hasNTLMSSP {
		return
	}

	var challenge8 [8]byte
	_, _ = rand.Read(challenge8[:])
	msgType := ntlmMessageType(postTLS)
	if msgType == 1 {
		// Reply with an ASN.1 CredSSP TSRequest wrapping an NTLMSSP Type 2 challenge
		// so NLA probes (nmap rdp-ntlm-info, CredSSP clients) receive Windows TargetInfo
		// and optionally respond with Type 3 credentials.
		_, _ = tlsConn.Write(encodeCredSSPTSRequestChallenge(ntlmType2ChallengeFor(challenge8[:], s.identity)))
		_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n2, _ := tlsConn.Read(frame)
		postTLS = frame[:n2]
		msgType = ntlmMessageType(postTLS)
	}
	if msgType == 3 {
		challengeHex := hex.EncodeToString(challenge8[:])
		auth := parseNTLMType3(postTLS, challengeHex)
		u, _ := auth["username"].(string)
		dom, _ := auth["domain"].(string)
		ws, _ := auth["workstation"].(string)
		ntResp, _ := auth["nt_response"].(string)
		attachAuthAttempt(auth, "rdp", "credssp-ntlm", u, "", map[string]any{
			"server_challenge": challengeHex,
			"domain":           dom,
			"username":         u,
			"workstation":      ws,
			"nt_response":      ntResp,
		})
		authEv := protocol.NewEvent("rdp.authentication", src, dst, auth, "credential")
		attachClientFPToEvent(&authEv, fp)
		sink(authEv)
	}
}

func encodeCredSSPTSRequestChallenge(ntlmType2 []byte) []byte {
	// TSRequest ::= SEQUENCE {
	//   [0] version INTEGER (6),
	//   [1] negoTokens SEQUENCE OF SEQUENCE { [0] negoToken OCTET STRING }
	// }
	versionField := berElement(0xa0, berElement(0x02, []byte{0x06}))
	negoTokenEntry := berElement(0x30, berElement(0xa0, berElement(0x04, ntlmType2)))
	negoTokensField := berElement(0xa1, berElement(0x30, negoTokenEntry))
	return berElement(0x30, append(versionField, negoTokensField...))
}

func readTPKT(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 3 || header[1] != 0 {
		return nil, errors.New("invalid TPKT header")
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if length < 5 || length > maxRDPFrame {
		return nil, errors.New("invalid TPKT length")
	}
	payload := make([]byte, length-4)
	_, err := io.ReadFull(reader, payload)
	return payload, err
}

func writeTPKT(writer io.Writer, payload []byte) error {
	header := []byte{3, 0, 0, 0}
	binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)+4))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func rdpCookieUsername(payload []byte) string {
	text := string(payload)
	for _, line := range strings.Split(text, "\r\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "Cookie") {
			cookieName, cookieValue, found := strings.Cut(strings.TrimSpace(value), "=")
			if found && strings.EqualFold(strings.TrimSpace(cookieName), "mstshash") {
				return strings.TrimSpace(cookieValue)
			}
		}
	}
	return ""
}

func rdpRequestedProtocols(payload []byte) (uint32, bool) {
	for index := 0; index+8 <= len(payload); index++ {
		if payload[index] == 0x01 && binary.LittleEndian.Uint16(payload[index+2:index+4]) == 8 {
			return binary.LittleEndian.Uint32(payload[index+4 : index+8]), true
		}
	}
	return 0, false
}

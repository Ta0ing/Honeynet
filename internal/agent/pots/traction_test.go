package pots

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestResolveListenSpecFailsClosedOnInvalidBindOrMissingInterface(t *testing.T) {
	if _, err := resolveListenSpec("tcp", protocol.PotTarget{
		Port:   8080,
		Config: map[string]any{"bind": "not-an-ip"},
	}); err == nil {
		t.Fatal("expected invalid bind IP to fail closed")
	}
	if _, err := resolveListenSpec("tcp", protocol.PotTarget{
		Port:   8080,
		Config: map[string]any{"bind_interface": "nonexistent-nic-xyz99"},
	}); err == nil {
		t.Fatal("expected missing bind_interface to fail closed")
	}
	if _, err := resolveListenSpec("tcp", protocol.PotTarget{
		Port:   8080,
		Config: map[string]any{"bind": 12345},
	}); err == nil {
		t.Fatal("expected non-string bind to fail closed")
	}
}

func TestHTTPTractionZeroSpoofingAndHMACAttribution(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"

	// 1. Untrusted peer cannot spoof client IP or traction metadata.
	port := freeTCPPort(t)
	events := make(chan protocol.Event, 8)
	svc := &HTTPService{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx, protocol.PotTarget{
		ID:      "http-untrusted",
		Service: "http",
		Port:    port,
		Config: map[string]any{
			"bind": "127.0.0.1",
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:          true,
				TrustedProxies:   []string{"192.0.2.10/32"}, // 127.0.0.1 is NOT trusted
				RequireSignature: true,
				HMACSecret:       secret,
				MaxSkewSeconds:   60,
			},
		},
	}, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/admin", port), nil)
	for k, v := range protocol.SignTractionHeaders(secret, "198.51.100.77", "rule-1", "lease-1", "waf-1", "corp.example.invalid", "/admin", time.Now()) {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	req.Header.Set("X-Real-IP", "198.51.100.77")

	httpClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	select {
	case ev := <-events:
		if ev.Src.IP != "127.0.0.1" {
			t.Fatalf("untrusted peer spoofed src IP: got %q, want 127.0.0.1", ev.Src.IP)
		}
		prov := protocol.ReadProvenance(ev.Payload, ev.Tags)
		if prov.IngressMode != protocol.IngressDirect {
			t.Fatalf("untrusted peer forged ingress_mode = %q", prov.IngressMode)
		}
		// Sig must still be scrubbed from evidence headers.
		if raw, _ := ev.Payload["raw_request"].(string); strings.Contains(raw, protocol.TractionHeaderSig) {
			t.Fatalf("traction signature leaked into raw_request: %s", raw)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for event")
	}

	// 2. Trusted peer with valid HMAC attributes real attacker IP & scrubs signature.
	port2 := freeTCPPort(t)
	events2 := make(chan protocol.Event, 8)
	svc2 := &HTTPService{}
	if err := svc2.Start(ctx, protocol.PotTarget{
		ID:      "http-trusted-hmac",
		Service: "http",
		Port:    port2,
		Config: map[string]any{
			"bind":           "127.0.0.1",
			"ai_defense":     true,
			"ai_interaction": true,
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:          true,
				TrustedProxies:   []string{"127.0.0.1/32"},
				RequireSignature: true,
				HMACSecret:       secret,
				MaxSkewSeconds:   60,
			},
		},
	}, func(ev protocol.Event) { events2 <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc2.Stop()

	req2, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/status", port2), nil)
	for k, v := range protocol.SignTractionHeaders(secret, "198.51.100.88", "rule-sqli-9", "lease-42", "safeline-dmz", "erp.example.invalid", "/erp/login?next=/", time.Now()) {
		req2.Header.Set(k, v)
	}
	resp2, err := httpClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()

	// Expect both web.request and web.ai_interaction attributed to 198.51.100.88.
	seenTypes := map[string]bool{}
	for range 2 {
		select {
		case ev := <-events2:
			seenTypes[ev.EventType] = true
			if ev.Src.IP != "198.51.100.88" {
				t.Fatalf("%s src IP = %q, want 198.51.100.88", ev.EventType, ev.Src.IP)
			}
			prov := protocol.ReadProvenance(ev.Payload, ev.Tags)
			if prov.IngressMode != protocol.IngressWAFTraction || prov.VerifiedBy != "hmac" ||
				prov.ProxyPeerIP != "127.0.0.1" || prov.WAFID != "safeline-dmz" ||
				prov.TractionRuleID != "rule-sqli-9" || prov.LeaseID != "lease-42" ||
				prov.OriginalHost != "erp.example.invalid" || prov.OriginalURI != "/erp/login?next=/" {
				t.Fatalf("unexpected provenance on %s: %+v", ev.EventType, prov)
			}
			if raw, _ := ev.Payload["raw_request"].(string); strings.Contains(raw, protocol.TractionHeaderSig) {
				t.Fatalf("signature leaked in raw_request: %s", raw)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for attributed events")
		}
	}
	if !seenTypes["web.request"] || !seenTypes[protocol.AIInteractionCapability] {
		t.Fatalf("expected web.request and web.ai_interaction, got %+v", seenTypes)
	}

	// 3. Trusted peer with tampered signature fails closed to direct.
	reqBad, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port2), nil)
	for k, v := range protocol.SignTractionHeaders(secret, "198.51.100.99", "rule-1", "lease-1", "waf", "erp.example.invalid", "/", time.Now()) {
		reqBad.Header.Set(k, v)
	}
	reqBad.Header.Set(protocol.TractionHeaderSig, strings.Repeat("0", 64))
	respBad, err := httpClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()

	select {
	case ev := <-events2:
		if ev.Src.IP != "127.0.0.1" {
			t.Fatalf("tampered HMAC should fail closed to 127.0.0.1, got %q", ev.Src.IP)
		}
		if prov := protocol.ReadProvenance(ev.Payload, ev.Tags); prov.IngressMode != protocol.IngressDirect {
			t.Fatalf("tampered HMAC ingress_mode = %q, want direct", prov.IngressMode)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for bad-sig event")
	}
}

func TestHTTPTractionRightToLeftXFFIgnoresSpoofedLeftmostIP(t *testing.T) {
	port := freeTCPPort(t)
	events := make(chan protocol.Event, 4)
	svc := &HTTPService{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx, protocol.PotTarget{
		ID:      "http-xff",
		Service: "http",
		Port:    port,
		Config: map[string]any{
			"bind": "127.0.0.1",
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:          true,
				TrustedProxies:   []string{"127.0.0.1/32", "192.0.2.0/24"},
				RequireSignature: false,
			},
		},
	}, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
	// Attacker spoofed leftmost "203.0.113.1"; real client was "198.51.100.55" before trusted hop "192.0.2.20".
	req.Header.Set("X-Forwarded-For", "203.0.113.1, 198.51.100.55, 192.0.2.20")
	resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	select {
	case ev := <-events:
		if ev.Src.IP != "198.51.100.55" {
			t.Fatalf("right-to-left XFF got %q, want 198.51.100.55", ev.Src.IP)
		}
		prov := protocol.ReadProvenance(ev.Payload, ev.Tags)
		if prov.IngressMode != protocol.IngressWAFTraction || prov.VerifiedBy != "cidr" {
			t.Fatalf("unexpected provenance: %+v", prov)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for XFF event")
	}
}

func TestTCPProxyProtocolV1AndV2WithTLVSignature(t *testing.T) {
	const secret = "fedcba9876543210fedcba9876543210"

	// PROXY v1 against Redis pot.
	port1 := freeTCPPort(t)
	events1 := make(chan protocol.Event, 4)
	redisSvc := &RedisService{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := redisSvc.Start(ctx, protocol.PotTarget{
		ID:      "redis-ppv1",
		Service: "redis",
		Port:    port1,
		Config: map[string]any{
			"bind": "127.0.0.1",
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:          true,
				TrustedProxies:   []string{"127.0.0.1/32"},
				RequireSignature: false,
				ProxyProtocol:    protocol.ProxyProtocolOptional,
			},
		},
	}, func(ev protocol.Event) { events1 <- ev }); err != nil {
		t.Fatal(err)
	}
	defer redisSvc.Stop()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port1), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "PROXY TCP4 198.51.100.44 192.0.2.50 54321 6379\r\nPING\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	_, _ = conn.Read(buf)
	_ = conn.Close()

	select {
	case ev := <-events1:
		if ev.Src.IP != "198.51.100.44" || ev.Src.Port != 54321 {
			t.Fatalf("PROXY v1 src = %+v, want 198.51.100.44:54321", ev.Src)
		}
		prov := protocol.ReadProvenance(ev.Payload, ev.Tags)
		if prov.IngressMode != protocol.IngressWAFTraction || prov.VerifiedBy != "proxy_protocol" {
			t.Fatalf("PROXY v1 provenance = %+v", prov)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for PROXY v1 event")
	}

	// PROXY v2 with custom TLV metadata + HMAC signature against Redis pot.
	port2 := freeTCPPort(t)
	events2 := make(chan protocol.Event, 4)
	redisSvc2 := &RedisService{}
	if err := redisSvc2.Start(ctx, protocol.PotTarget{
		ID:      "redis-ppv2",
		Service: "redis",
		Port:    port2,
		Config: map[string]any{
			"bind": "127.0.0.1",
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:          true,
				TrustedProxies:   []string{"127.0.0.1/32"},
				RequireSignature: true,
				HMACSecret:       secret,
				ProxyProtocol:    protocol.ProxyProtocolRequired,
			},
		},
	}, func(ev protocol.Event) { events2 <- ev }); err != nil {
		t.Fatal(err)
	}
	defer redisSvc2.Stop()

	now := time.Now().UTC()
	signed := protocol.SignTractionHeaders(secret, "198.51.100.66", "rule-tcp-7", "lease-tcp-7", "envoy-edge", "redis.example.invalid", "", now)
	metaRaw, _ := json.Marshal(proxyTractionTLV{
		WAFID:   "envoy-edge",
		RuleID:  "rule-tcp-7",
		LeaseID: "lease-tcp-7",
		Host:    "redis.example.invalid",
		TS:      signed[protocol.TractionHeaderTS],
	})
	var payload bytes.Buffer
	payload.Write(net.ParseIP("198.51.100.66").To4())
	payload.Write(net.ParseIP("192.0.2.50").To4())
	_ = binary.Write(&payload, binary.BigEndian, uint16(41234))
	_ = binary.Write(&payload, binary.BigEndian, uint16(6379))
	// TLV 0xE0 meta
	payload.WriteByte(proxyTLVTractionMeta)
	_ = binary.Write(&payload, binary.BigEndian, uint16(len(metaRaw)))
	payload.Write(metaRaw)
	// TLV 0xE1 sig
	sigBytes := []byte(signed[protocol.TractionHeaderSig])
	payload.WriteByte(proxyTLVTractionSig)
	_ = binary.Write(&payload, binary.BigEndian, uint16(len(sigBytes)))
	payload.Write(sigBytes)

	var frame bytes.Buffer
	frame.Write(proxyV2Sig)
	frame.WriteByte(0x21) // v2 + PROXY
	frame.WriteByte(0x11) // AF_INET + STREAM
	_ = binary.Write(&frame, binary.BigEndian, uint16(payload.Len()))
	frame.Write(payload.Bytes())
	frame.WriteString("PING\r\n")

	conn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port2), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn2.Write(frame.Bytes())
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn2.Read(buf)
	_ = conn2.Close()

	select {
	case ev := <-events2:
		if ev.Src.IP != "198.51.100.66" || ev.Src.Port != 41234 {
			t.Fatalf("PROXY v2 src = %+v, want 198.51.100.66:41234", ev.Src)
		}
		prov := protocol.ReadProvenance(ev.Payload, ev.Tags)
		if prov.IngressMode != protocol.IngressWAFTraction || prov.VerifiedBy != "hmac" ||
			prov.WAFID != "envoy-edge" || prov.TractionRuleID != "rule-tcp-7" || prov.LeaseID != "lease-tcp-7" {
			t.Fatalf("PROXY v2 provenance = %+v", prov)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for PROXY v2 event")
	}
}

func TestHTTPForwardedAuditClaimedClientIPAndTrustedFlag(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	httpClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}

	// 1. Traction disabled: claimed_client_ip records rightmost hop (no proxy skipping), forwarded_headers_trusted=false.
	p1 := freeTCPPort(t)
	ev1 := make(chan protocol.Event, 4)
	svc1 := &HTTPService{}
	if err := svc1.Start(t.Context(), protocol.PotTarget{
		ID: "audit-disabled", Service: "http", Port: p1, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { ev1 <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc1.Stop()

	req1, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", p1), nil)
	req1.Header.Set("X-Forwarded-For", "203.0.113.1, 198.51.100.55")
	resp1, err := httpClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	e1 := waitType(t, ev1, "web.request")
	if e1.Src.IP != "127.0.0.1" || e1.Payload["forwarded_headers_trusted"] != false || e1.Payload["claimed_client_ip"] != "198.51.100.55" {
		t.Fatalf("disabled traction audit mismatch: src=%s payload=%#v", e1.Src.IP, e1.Payload)
	}

	// 2. Gate 1 failed (untrusted TCP peer): does NOT skip 192.0.2.20 even if listed in TrustedProxies!
	p2 := freeTCPPort(t)
	ev2 := make(chan protocol.Event, 4)
	svc2 := &HTTPService{}
	if err := svc2.Start(t.Context(), protocol.PotTarget{
		ID: "audit-gate1-fail", Service: "http", Port: p2, Config: map[string]any{
			"bind": "127.0.0.1",
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:        true,
				TrustedProxies: []string{"192.0.2.0/24"}, // 127.0.0.1 untrusted
			},
		},
	}, func(ev protocol.Event) { ev2 <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc2.Stop()

	req2, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", p2), nil)
	req2.Header.Set("X-Forwarded-For", "198.51.100.88, 192.0.2.20")
	resp2, err := httpClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	e2 := waitType(t, ev2, "web.request")
	if e2.Src.IP != "127.0.0.1" || e2.Payload["forwarded_headers_trusted"] != false || e2.Payload["claimed_client_ip"] != "192.0.2.20" {
		t.Fatalf("Gate 1 fail should not skip 192.0.2.20: src=%s payload=%#v", e2.Src.IP, e2.Payload)
	}

	// 3. Trusted peer (Gate 1 pass) + Gate 2 HMAC fail: right-to-left XFF walks past 192.0.2.20 for claimed_client_ip,
	//    while forwarded_headers_trusted stays false and Src.IP fails closed to 127.0.0.1!
	//    Then valid HMAC sets forwarded_headers_trusted=true and attributes Src.IP!
	p3 := freeTCPPort(t)
	ev3 := make(chan protocol.Event, 4)
	svc3 := &HTTPService{}
	if err := svc3.Start(t.Context(), protocol.PotTarget{
		ID: "audit-gate2", Service: "http", Port: p3, Config: map[string]any{
			"bind": "127.0.0.1",
			protocol.TractionConfigKey: protocol.TractionWireConfig{
				Enabled:          true,
				TrustedProxies:   []string{"127.0.0.1/32", "192.0.2.0/24"},
				RequireSignature: true,
				HMACSecret:       secret,
			},
		},
	}, func(ev protocol.Event) { ev3 <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc3.Stop()

	reqBadHMAC, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", p3), nil)
	reqBadHMAC.Header.Set("X-Forwarded-For", "198.51.100.99, 192.0.2.20")
	respBad, err := httpClient.Do(reqBadHMAC)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	eBad := waitType(t, ev3, "web.request")
	if eBad.Src.IP != "127.0.0.1" || eBad.Payload["forwarded_headers_trusted"] != false || eBad.Payload["claimed_client_ip"] != "198.51.100.99" {
		t.Fatalf("Gate 2 fail audit mismatch: src=%s payload=%#v", eBad.Src.IP, eBad.Payload)
	}

	reqGood, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", p3), nil)
	for k, v := range protocol.SignTractionHeaders(secret, "198.51.100.44", "r1", "l1", "waf1", "app.internal", "/", time.Now()) {
		reqGood.Header.Set(k, v)
	}
	respGood, err := httpClient.Do(reqGood)
	if err != nil {
		t.Fatal(err)
	}
	_ = respGood.Body.Close()
	eGood := waitType(t, ev3, "web.request")
	if eGood.Src.IP != "198.51.100.44" || eGood.Payload["forwarded_headers_trusted"] != true || eGood.Payload["claimed_client_ip"] != "198.51.100.44" {
		t.Fatalf("verified traction audit mismatch: src=%s payload=%#v", eGood.Src.IP, eGood.Payload)
	}
}

func TestWrapProxyAttributedConnPreservesProvenanceAndJA3(t *testing.T) {
	certs, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	events := make(chan protocol.Event, 4)
	wrappedLn := &attributedTestListener{
		Listener: ln,
		remote:   &net.TCPAddr{IP: net.ParseIP("198.51.100.150"), Port: 54321},
		local:    &net.TCPAddr{IP: net.ParseIP("192.0.2.200"), Port: 443},
		peer:     netip.MustParseAddr("10.0.0.5"),
		prov: &protocol.Provenance{
			IngressMode:  "edge_forward",
			ProxyPeerIP:  "10.0.0.5",
			MigratedIP:   "192.0.2.200",
			OriginalHost: "edge.internal",
		},
	}
	tlsLn, err := wrapTLSListenerForTarget(wrappedLn, certs, map[string]any{"tls_profile": TLSProfileNginxModern})
	if err != nil {
		t.Fatal(err)
	}
	svc := &HTTPService{secure: true, tlsProvider: certs}
	svc.startHTTP(t.Context(), tlsLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ev := protocol.NewEvent("web.request", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), map[string]any{"path": r.URL.Path}, "http")
		sinkForRequest(r, func(e protocol.Event) { events <- e })(ev)
		w.WriteHeader(http.StatusOK)
	}), 64<<10)
	defer svc.Stop()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	ev := waitType(t, events, "web.request")
	if ev.Src.IP != "198.51.100.150" || ev.Src.Port != 54321 || ev.Dst.IP != "192.0.2.200" || ev.Dst.Port != 443 {
		t.Fatalf("WrapProxyAttributedConn endpoint mismatch: src=%+v dst=%+v", ev.Src, ev.Dst)
	}
	fp, ok := ev.Payload["client_fp"].(map[string]any)
	if !ok || fp["kind"] != "ja3" || len(fp["hash"].(string)) != 32 {
		t.Fatalf("WrapProxyAttributedConn lost JA3 fingerprint: %#v", ev.Payload["client_fp"])
	}
}

type attributedTestListener struct {
	net.Listener
	remote net.Addr
	local  net.Addr
	peer   netip.Addr
	prov   *protocol.Provenance
}

func (l *attributedTestListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return WrapProxyAttributedConn(c, l.remote, l.local, l.peer, l.prov), nil
}

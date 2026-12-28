package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/nodepki"
)

func testPKI(t *testing.T) (caPool *x509.CertPool, edgeCert, edge2Cert, sbxCert tls.Certificate) {
	t.Helper()
	auth, err := nodepki.LoadOrCreate(t.TempDir(), []string{"127.0.0.1", "localhost"}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AppendCertsFromPEM(auth.CACertificatePEM())

	load := func(enr nodepki.Enrollment) tls.Certificate {
		t.Helper()
		pair, err := tls.X509KeyPair(enr.CertificatePEM, enr.PrivateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	e1, err := auth.IssueNode("edge-01", "Edge 1")
	if err != nil {
		t.Fatal(err)
	}
	e2, err := auth.IssueNode("edge-02", "Edge 2")
	if err != nil {
		t.Fatal(err)
	}
	sbx, err := auth.IssueSandboxNode("sbx-01", "Sandbox 1", []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	return caPool, load(e1), load(e2), load(sbx)
}

func TestProtocolTunnelContractsRoundTrip(t *testing.T) {
	if protocol.IngressEdgeForward != "edge_forward" ||
		protocol.TagEdgeForward != "edge-forward" ||
		protocol.EdgeForwardCapability != "steering.edge_forward" ||
		protocol.SandboxReceiverCapability != "steering.sandbox_receiver" ||
		protocol.EdgeApplyCommand != "cmd.edge.apply" {
		t.Fatal("unexpected tunnel protocol constant")
	}
	cmd := protocol.EdgeForwardApply{
		NodeID:         "edge-01",
		Revision:       7,
		ProtectedCIDRs: []string{"192.0.2.1/32"},
		Tunnels: []protocol.EdgeTunnelRoute{{
			RouteID:         "r1",
			NetworkDomainID: "dom-1",
			ListenMode:      protocol.EdgeListenModeDarkIPTProxy,
			Protocol:        "tcp",
			SandboxNodeID:   "sbx-01",
			TargetPotID:     "pot-ssh",
			TargetPort:      2222,
			MaxConns:        128,
			IdleTimeoutSec:  30,
		}},
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	var got protocol.EdgeForwardApply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Revision != 7 || len(got.Tunnels) != 1 || got.Tunnels[0].RouteID != "r1" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	open := protocol.EdgeStreamOpen{
		Version:           1,
		StreamID:          3,
		RouteID:           "r1",
		EdgeNodeID:        "edge-01",
		NetworkDomainID:   "dom-1",
		DarkIPLeaseID:     "lease-1",
		Protocol:          "tcp",
		SrcIP:             "198.51.100.42",
		SrcPort:           54321,
		OrigDstIP:         "192.0.2.200",
		OrigDstPort:       443,
		TargetPotID:       "pot-https",
		OpenedAtUnixMilli: 1700000000000,
	}
	openRaw, err := json.Marshal(open)
	if err != nil {
		t.Fatal(err)
	}
	var openGot protocol.EdgeStreamOpen
	if err := json.Unmarshal(openRaw, &openGot); err != nil {
		t.Fatal(err)
	}
	if openGot != open {
		t.Fatalf("EdgeStreamOpen mismatch: got %+v, want %+v", openGot, open)
	}
}

func TestMuxConcurrentStreamsFlowControlAndLimits(t *testing.T) {
	c1, c2 := net.Pipe()
	client := NewMux(c1, MuxConfig{IsClient: true, MaxStreams: 4, StreamQueueBytes: DefaultStreamQueueBytes})
	server := NewMux(c2, MuxConfig{IsClient: false, MaxStreams: 4, StreamQueueBytes: DefaultStreamQueueBytes})
	defer client.Close()
	defer server.Close()

	// Transfer 256 KiB (4x initial 64 KiB window) across 4 concurrent streams.
	payload := bytes.Repeat([]byte("SSH-2.0-OpenSSH_9.6\r\n"), 12200) // ~256 KiB
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		for i := 0; i < 4; i++ {
			s, err := server.AcceptStream(ctx)
			if err != nil {
				t.Errorf("accept stream %d: %v", i, err)
				return
			}
			go func(st *Stream) {
				defer st.Close()
				buf, err := io.ReadAll(st)
				if err != nil {
					t.Errorf("server read: %v", err)
					return
				}
				if !bytes.Equal(buf, payload) {
					t.Errorf("payload mismatch: got %d want %d", len(buf), len(payload))
				}
				_, _ = st.Write([]byte("ACK"))
			}(s)
		}
	}()

	for i := 0; i < 4; i++ {
		go func(i int) {
			defer wg.Done()
			st, err := client.OpenStream(ctx, protocol.EdgeStreamOpen{
				RouteID:    "r-flow",
				EdgeNodeID: "edge-01",
				Protocol:   "tcp",
				SrcIP:      "198.51.100.10",
				SrcPort:    uint16(40000 + i),
				OrigDstIP:  "192.0.2.10",
				OrigDstPort: 22,
			})
			if err != nil {
				t.Errorf("open stream %d: %v", i, err)
				return
			}
			defer st.Close()
			if _, err := st.Write(payload); err != nil {
				t.Errorf("write stream %d: %v", i, err)
				return
			}
			if err := st.CloseWrite(); err != nil {
				t.Errorf("close write %d: %v", i, err)
				return
			}
			reply, err := io.ReadAll(st)
			if err != nil || string(reply) != "ACK" {
				t.Errorf("stream %d reply=%q err=%v", i, reply, err)
			}
		}(i)
	}
	wg.Wait()

	// Verify MaxStreams enforcement.
	held := make([]*Stream, 0, 4)
	for i := 0; i < 4; i++ {
		st, err := client.OpenStream(ctx, protocol.EdgeStreamOpen{Protocol: "tcp", SrcIP: "198.51.100.1", OrigDstIP: "192.0.2.1"})
		if err != nil {
			t.Fatalf("open held %d: %v", i, err)
		}
		held = append(held, st)
	}
	if _, err := client.OpenStream(ctx, protocol.EdgeStreamOpen{Protocol: "tcp", SrcIP: "198.51.100.1", OrigDstIP: "192.0.2.1"}); !errors.Is(err, ErrMaxStreams) {
		t.Fatalf("expected ErrMaxStreams, got %v", err)
	}
	for _, st := range held {
		_ = st.Reset()
	}
}

func TestEdgeLiteValidationAndProtectedCIDR(t *testing.T) {
	if err := ValidateEdgeLiteConfig(true, ""); !errors.Is(err, ErrEdgeLiteAssetViolation) {
		t.Fatalf("expected violation for local pots, got %v", err)
	}
	if err := ValidateEdgeLiteConfig(false, "/opt/honeynet/templates/web"); !errors.Is(err, ErrEdgeLiteAssetViolation) {
		t.Fatalf("expected violation for template root, got %v", err)
	}
	if _, err := NewEdgeForwarder(EdgeConfig{NodeID: "edge-01", LocalPotsEnabled: true}); !errors.Is(err, ErrEdgeLiteAssetViolation) {
		t.Fatalf("NewEdgeForwarder must refuse local pots, got %v", err)
	}

	fwd, err := NewEdgeForwarder(EdgeConfig{NodeID: "edge-01"})
	if err != nil {
		t.Fatal(err)
	}
	defer fwd.Shutdown()

	rec := fwd.Apply(context.Background(), protocol.EdgeForwardApply{
		NodeID:         "edge-01",
		Revision:       1,
		ProtectedCIDRs: []string{"192.0.2.10/32", "198.51.100.0/24"},
		Tunnels: []protocol.EdgeTunnelRoute{{
			RouteID:       "r-bad",
			ListenMode:    protocol.EdgeListenModePortBind,
			BindIP:        "198.51.100.55",
			Protocol:      "tcp",
			ListenPort:    0,
			SandboxNodeID: "sbx-01",
		}},
	})
	if rec.Status != protocol.EdgeReceiptStatusError || rec.Error == "" {
		t.Fatalf("expected protected address rejection, got %+v", rec)
	}
}

func TestEndToEndDirectMTLSTunnelPreservesRawBytesAndAttribution(t *testing.T) {
	caPool, edgeCert, unauthEdgeCert, sbxCert := testPKI(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start sandbox receiver requiring only "edge-01".
	receiver, err := NewSandboxReceiver(SandboxConfig{AllowedEdgeNodeIDs: []string{"edge-01"}})
	if err != nil {
		t.Fatal(err)
	}
	sbxTLS := NewEdgeServerTLSConfig(sbxCert, caPool, []string{"edge-01"})
	sbxLn, err := tls.Listen("tcp", "127.0.0.1:0", sbxTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer sbxLn.Close()

	// Fake TLS ClientHello + SSH KEXINIT raw bytes must arrive untouched.
	rawProbe := []byte{0x16, 0x03, 0x01, 0x00, 0x20, 'C', 'L', 'I', 'E', 'N', 'T', 'H', 'E', 'L', 'L', 'O', 0x00, 0xff}
	gotMeta := make(chan EdgeAttribution, 1)
	gotRemote := make(chan string, 1)
	gotLocal := make(chan string, 1)
	gotBytes := make(chan []byte, 1)

	go func() {
		_ = receiver.ListenAndServe(ctx, sbxLn, func(_ context.Context, conn *EdgeAttributedConn) {
			defer conn.Close()
			gotMeta <- conn.Attribution()
			gotRemote <- conn.RemoteAddr().String()
			gotLocal <- conn.LocalAddr().String()
			data, _ := io.ReadAll(conn)
			gotBytes <- data
			_, _ = conn.Write([]byte("SSH-2.0-Honey"))
		})
	}()

	// Unauthorized edge node ("edge-02") must fail mTLS handshake.
	unauthCfg := NewSandboxTLSConfig(unauthEdgeCert, caPool, "sbx-01", "127.0.0.1")
	if conn, dialErr := DialDirectSandbox(ctx, sbxLn.Addr().String(), unauthCfg, 2*time.Second); dialErr == nil {
		// TLS 1.3 delivers post-handshake alert on first Read.
		var b [1]byte
		_, rErr := conn.Read(b[:])
		_ = conn.Close()
		if rErr == nil {
			t.Fatal("expected unauthorized edge-02 mTLS rejection")
		}
	}

	// Authorized edge_lite forwarder.
	fwd, err := NewEdgeForwarder(EdgeConfig{
		NodeID:     "edge-01",
		ClientCert: &edgeCert,
		RootCAs:    caPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fwd.Shutdown()

	rec := fwd.Apply(ctx, protocol.EdgeForwardApply{
		NodeID:         "edge-01",
		Revision:       3,
		ProtectedCIDRs: []string{"192.0.2.1/32"},
		Tunnels: []protocol.EdgeTunnelRoute{
			{
				RouteID:         "r-tcp",
				NetworkDomainID: "dom-dmz",
				ListenMode:      protocol.EdgeListenModePortBind,
				BindIP:          "127.0.0.1",
				Protocol:        "tcp",
				ListenPort:      0,
				SandboxNodeID:   "sbx-01",
				SandboxAddr:     sbxLn.Addr().String(),
				TargetPotID:     "pot-https",
				TargetPort:      443,
			},
			{
				RouteID:         "r-tproxy",
				NetworkDomainID: "dom-dark",
				ListenMode:      protocol.EdgeListenModeDarkIPTProxy,
				Protocol:        "tcp",
				SandboxNodeID:   "sbx-01",
				SandboxAddr:     sbxLn.Addr().String(),
				TargetPotID:     "pot-ssh",
				TargetPort:      22,
			},
		},
	})
	if rec.Status != protocol.EdgeReceiptStatusSynced || len(rec.AppliedDigest) != 64 {
		t.Fatalf("unexpected EdgeReceipt: %+v", rec)
	}

	// Test port_bind TCP projection.
	boundAddr, ok := fwd.RouteBoundAddr("r-tcp")
	if !ok {
		t.Fatal("missing bound addr for r-tcp")
	}
	c, err := net.DialTimeout("tcp", boundAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(rawProbe); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	resp, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || string(resp) != "SSH-2.0-Honey" {
		t.Fatalf("unexpected reply %q err=%v", resp, err)
	}

	attr := <-gotMeta
	rAddr := <-gotRemote
	lAddr := <-gotLocal
	received := <-gotBytes
	if !bytes.Equal(received, rawProbe) {
		t.Fatalf("raw probe bytes mutated: got %x want %x", received, rawProbe)
	}
	if attr.EdgeNodeID != "edge-01" || attr.Provenance.IngressMode != protocol.IngressEdgeForward || attr.TargetPotID != "pot-https" {
		t.Fatalf("unexpected attribution: %+v", attr)
	}
	if lAddr != boundAddr || rAddr == "" {
		t.Fatalf("unexpected attributed addrs remote=%q local=%q bound=%q", rAddr, lAddr, boundAddr)
	}

	// Test darkip_tproxy hook with explicit OrigDst and DarkIPLeaseID over a real TCP socket.
	tpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tpLn.Close()
	tpAccepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := tpLn.Accept()
		if acceptErr == nil {
			tpAccepted <- conn
		}
	}()
	b, err := net.DialTimeout("tcp", tpLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := <-tpAccepted
	go func() {
		if err := fwd.HandleTProxyConn(ctx, "r-tproxy", a, netip.MustParseAddrPort("192.0.2.200:2222"), "dark-lease-99"); err != nil {
			t.Errorf("HandleTProxyConn: %v", err)
		}
	}()
	if _, err := b.Write([]byte("SSH-2.0-Attacker\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = b.(*net.TCPConn).CloseWrite()
	tReply, err := io.ReadAll(b)
	_ = b.Close()
	if err != nil || string(tReply) != "SSH-2.0-Honey" {
		t.Fatalf("tproxy reply=%q err=%v", tReply, err)
	}
	select {
	case tAttr := <-gotMeta:
		_ = <-gotRemote
		tLocal := <-gotLocal
		_ = <-gotBytes
		if tLocal != "192.0.2.200:2222" || tAttr.DarkIPLeaseID != "dark-lease-99" {
			t.Fatalf("tproxy attribution mismatch local=%q attr=%+v", tLocal, tAttr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tproxy stream")
	}
	// Wait briefly for HandleTProxyConn goroutine to finish before quarantine teardown.
	time.Sleep(20 * time.Millisecond)

	// Fail-closed circuit breaker trips synchronously on quarantine (<100ms).
	start := time.Now()
	fwd.TriggerQuarantine("sbx-01")
	elapsed := time.Since(start)
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("circuit breaker took %v, want <100ms", elapsed)
	}
	if !fwd.IsBreakerOpen("sbx-01") {
		t.Fatal("expected breaker open after quarantine")
	}
	if _, err := net.DialTimeout("tcp", boundAddr, 100*time.Millisecond); err == nil {
		t.Fatal("expected listener closed after quarantine")
	}
}

func TestUDPAntiAmplificationGuardrail(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	serverMux := NewMux(c2, MuxConfig{IsClient: false})
	defer serverMux.Close()

	fwd, err := NewEdgeForwarder(EdgeConfig{
		NodeID: "edge-01",
		DialSandbox: func(_ context.Context, _ protocol.EdgeTunnelRoute) (net.Conn, error) {
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fwd.Shutdown()

	rec := fwd.Apply(context.Background(), protocol.EdgeForwardApply{
		NodeID:   "edge-01",
		Revision: 1,
		Tunnels: []protocol.EdgeTunnelRoute{{
			RouteID:       "r-udp",
			ListenMode:    protocol.EdgeListenModeDarkIPTProxy,
			Protocol:      "udp",
			SandboxNodeID: "sbx-01",
		}},
	})
	if rec.Status != protocol.EdgeReceiptStatusSynced {
		t.Fatalf("apply failed: %+v", rec)
	}

	src := netip.MustParseAddrPort("198.51.100.42:55555")
	dst := netip.MustParseAddrPort("192.0.2.200:53")

	// Reject oversized initial UDP packet (> 2 KiB).
	if err := fwd.HandleTProxyUDP(context.Background(), "r-udp", src, dst, bytes.Repeat([]byte("A"), MaxUDPInitialPacketBytes+1), "", nil); !errors.Is(err, ErrUDPAmplification) {
		t.Fatalf("expected ErrUDPAmplification, got %v", err)
	}

	replies := make(chan []byte, 4)
	go func() {
		st, err := serverMux.AcceptStream(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		_, _ = ReadDatagram(st, 4096)
		// Attempt amplification: 200-byte reply for 20-byte initial packet MUST be dropped.
		_ = WriteDatagram(st, bytes.Repeat([]byte("X"), 200))
		// 1:1 compliant reply (20 bytes) MUST succeed.
		_ = WriteDatagram(st, bytes.Repeat([]byte("O"), 20))
		// Wait for second attacker packet verifying bidirectional session.
		_, _ = ReadDatagram(st, 4096)
		// Now larger reply (200 bytes) MUST be allowed.
		_ = WriteDatagram(st, bytes.Repeat([]byte("V"), 200))
	}()

	replyFn := func(p []byte) error {
		replies <- append([]byte(nil), p...)
		return nil
	}
	if err := fwd.HandleTProxyUDP(context.Background(), "r-udp", src, dst, bytes.Repeat([]byte("1"), 20), "", replyFn); err != nil {
		t.Fatal(err)
	}
	select {
	case first := <-replies:
		if len(first) != 20 || first[0] != 'O' {
			t.Fatalf("expected only 20-byte 1:1 reply, got len=%d first=%q", len(first), first[:1])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for compliant UDP reply")
	}
	// Second datagram verifies source address ownership.
	if err := fwd.HandleTProxyUDP(context.Background(), "r-udp", src, dst, []byte("2"), "", replyFn); err != nil {
		t.Fatal(err)
	}
	select {
	case second := <-replies:
		if len(second) != 200 || second[0] != 'V' {
			t.Fatalf("expected 200-byte post-verification reply, got len=%d", len(second))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-verification UDP reply")
	}
}

func TestSandboxRejectsSpoofedEdgeNodeIDAndCNFallback(t *testing.T) {
	caPool, edgeCert, _, sbxCert := testPKI(t)

	// Sandbox cert must NOT satisfy VerifyEdgePeerCert (no CN fallback).
	sbxParsed, err := x509.ParseCertificate(sbxCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEdgePeerCert([][]*x509.Certificate{{sbxParsed}}, map[string]bool{"sbx-01": true}); !errors.Is(err, ErrUnauthorizedEdgePeer) {
		t.Fatalf("sandbox cert accepted as edge peer: %v", err)
	}

	// Edge cert with mismatched EdgeNodeID inside EdgeStreamOpen must be rejected.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	clientMux := NewMux(c1, MuxConfig{IsClient: true})
	serverMux := NewMux(c2, MuxConfig{IsClient: false})
	defer clientMux.Close()
	defer serverMux.Close()
	_ = caPool
	_ = edgeCert

	go func() {
		st, _ := clientMux.OpenStream(context.Background(), protocol.EdgeStreamOpen{
			EdgeNodeID:  "spoofed-edge",
			Protocol:    "tcp",
			SrcIP:       "198.51.100.1",
			SrcPort:     1234,
			OrigDstIP:   "192.0.2.1",
			OrigDstPort: 80,
		})
		if st != nil {
			_ = st.Close()
		}
	}()
	srvStream, err := serverMux.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildEdgeAttributedConn(srvStream, "edge-01", netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrEdgeNodeIDMismatch) {
		t.Fatalf("expected ErrEdgeNodeIDMismatch, got %v", err)
	}
}

func TestBrokerBridgeAuthenticatesBothSPIFFEPeersAndRelays(t *testing.T) {
	caPool, edgeCert, _, sbxCert := testPKI(t)
	bridge := NewBrokerBridge(BrokerBridgeConfig{MaxActiveBridges: 10, IdleTimeout: 5 * time.Second})

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{sbxCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		NextProtos:   []string{ALPN},
	}

	edgeLn, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer edgeLn.Close()
	sbxLn, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer sbxLn.Close()

	var edgeSrv, sbxSrv net.Conn
	var acceptWG sync.WaitGroup
	acceptWG.Add(2)
	go func() {
		defer acceptWG.Done()
		c, aErr := edgeLn.Accept()
		if aErr == nil {
			edgeSrv = c
			_ = c.(*tls.Conn).Handshake()
		}
	}()
	go func() {
		defer acceptWG.Done()
		c, aErr := sbxLn.Accept()
		if aErr == nil {
			sbxSrv = c
			_ = c.(*tls.Conn).Handshake()
		}
	}()

	edgeCli, err := tls.Dial("tcp", edgeLn.Addr().String(), &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{edgeCert},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
		NextProtos:   []string{ALPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edgeCli.Close()

	sbxCli, err := tls.Dial("tcp", sbxLn.Addr().String(), &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{sbxCert},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
		NextProtos:   []string{ALPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sbxCli.Close()
	acceptWG.Wait()

	done := make(chan error, 1)
	go func() {
		done <- bridge.Bridge(context.Background(), edgeSrv, "edge-01", sbxSrv, "sbx-01")
	}()

	if _, err := edgeCli.Write([]byte("ping-from-edge")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := sbxCli.Read(buf)
	if err != nil || string(buf[:n]) != "ping-from-edge" {
		t.Fatalf("sandbox received %q err=%v", buf[:n], err)
	}
	if _, err := sbxCli.Write([]byte("pong-from-sbx")); err != nil {
		t.Fatal(err)
	}
	n, err = edgeCli.Read(buf)
	if err != nil || string(buf[:n]) != "pong-from-sbx" {
		t.Fatalf("edge received %q err=%v", buf[:n], err)
	}
	_ = edgeCli.Close()
	_ = sbxCli.Close()
	if err := <-done; err != nil {
		t.Fatalf("bridge error: %v", err)
	}
	e2s, s2e := bridge.BytesRelayed()
	if e2s != int64(len("ping-from-edge")) || s2e != int64(len("pong-from-sbx")) {
		t.Fatalf("unexpected relay counts e2s=%d s2e=%d", e2s, s2e)
	}
}

func TestApplyCapMaskDropPreservesNetworkCaps(t *testing.T) {
	allBits := uint32(0xffffffff)
	data := [2]CapData{
		{Effective: allBits, Permitted: allBits, Inheritable: allBits},
		{Effective: allBits, Permitted: allBits, Inheritable: allBits},
	}
	out := ApplyCapMaskDrop(data, edgeLiteDroppedCapNums)
	for _, dropped := range []uint{0, 1, 2, 3, 19} {
		mask := uint32(1 << dropped)
		if out[0].Effective&mask != 0 || out[0].Permitted&mask != 0 || out[0].Inheritable&mask != 0 {
			t.Fatalf("cap %d was not cleared across all sets", dropped)
		}
	}
	for _, kept := range []uint{10, 12, 13} { // CAP_NET_BIND_SERVICE, CAP_NET_ADMIN, CAP_NET_RAW
		mask := uint32(1 << kept)
		if out[0].Effective&mask == 0 || out[0].Permitted&mask == 0 {
			t.Fatalf("network cap %d was unexpectedly dropped", kept)
		}
	}
}

func TestEdgeForwarderMaxStreamsNoSelfDoSAndTransientApplyRearm(t *testing.T) {
	var mu sync.Mutex
	var serverMuxes []*Mux
	dialCount := 0

	fwd, err := NewEdgeForwarder(EdgeConfig{
		NodeID:     "edge-cap",
		MaxStreams: 1,
		DialSandbox: func(_ context.Context, _ protocol.EdgeTunnelRoute) (net.Conn, error) {
			c1, c2 := net.Pipe()
			sm := NewMux(c2, MuxConfig{IsClient: false, MaxStreams: 1})
			mu.Lock()
			serverMuxes = append(serverMuxes, sm)
			dialCount++
			mu.Unlock()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		fwd.Shutdown()
		mu.Lock()
		for _, sm := range serverMuxes {
			_ = sm.Close()
		}
		mu.Unlock()
	}()

	applyCmd := func(rev int64) protocol.EdgeReceipt {
		return fwd.Apply(context.Background(), protocol.EdgeForwardApply{
			NodeID:   "edge-cap",
			Revision: rev,
			Tunnels: []protocol.EdgeTunnelRoute{{
				RouteID:       "r-tproxy",
				ListenMode:    protocol.EdgeListenModeDarkIPTProxy,
				Protocol:      "tcp",
				SandboxNodeID: "sbx-cap",
				MaxConns:      1,
			}},
		})
	}
	if rec := applyCmd(1); rec.Status != protocol.EdgeReceiptStatusSynced {
		t.Fatalf("apply rev 1 failed: %+v", rec)
	}

	// Also ensure a separate port_bind route on the same sandbox stays alive on ErrMaxStreams.
	rec2 := fwd.Apply(context.Background(), protocol.EdgeForwardApply{
		NodeID:   "edge-cap",
		Revision: 2,
		Tunnels: []protocol.EdgeTunnelRoute{
			{RouteID: "r-tproxy", ListenMode: protocol.EdgeListenModeDarkIPTProxy, Protocol: "tcp", SandboxNodeID: "sbx-cap", MaxConns: 1},
			{RouteID: "r-bind", ListenMode: protocol.EdgeListenModePortBind, BindIP: "127.0.0.1", Protocol: "tcp", ListenPort: 0, SandboxNodeID: "sbx-cap", MaxConns: 1},
		},
	})
	if rec2.Status != protocol.EdgeReceiptStatusSynced {
		t.Fatalf("apply rev 2 failed: %+v", rec2)
	}
	boundAddr, ok := fwd.RouteBoundAddr("r-bind")
	if !ok {
		t.Fatal("missing bound addr for r-bind")
	}

	// Hold stream #1 open over r-bind so mux reaches MaxStreams=1.
	ln1, err := net.DialTimeout("tcp", boundAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()

	// Wait until stream #1 is accepted on the server mux.
	deadline := time.Now().Add(2 * time.Second)
	var firstMux *Mux
	for time.Now().Before(deadline) {
		mu.Lock()
		if len(serverMuxes) > 0 {
			firstMux = serverMuxes[0]
		}
		mu.Unlock()
		if firstMux != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if firstMux == nil {
		t.Fatal("first mux was never created")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	heldStream, err := firstMux.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept held stream: %v", err)
	}
	defer heldStream.Close()

	// Excess connection #2 on r-tproxy hits ErrMaxStreams and MUST NOT trip the breaker or close r-bind.
	tpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tpLn.Close()
	accCh := make(chan net.Conn, 1)
	go func() {
		if c, aErr := tpLn.Accept(); aErr == nil {
			accCh <- c
		}
	}()
	c2, err := net.DialTimeout("tcp", tpLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	a2 := <-accCh
	if err := fwd.HandleTProxyConn(context.Background(), "r-tproxy", a2, netip.MustParseAddrPort("192.0.2.200:22"), ""); !errors.Is(err, ErrMaxStreams) {
		t.Fatalf("expected ErrMaxStreams for excess conn, got %v", err)
	}
	if fwd.IsBreakerOpen("sbx-cap") {
		t.Fatal("ErrMaxStreams must NOT trip sandbox circuit breaker")
	}
	if _, stillBound := fwd.RouteBoundAddr("r-bind"); !stillBound {
		t.Fatal("ErrMaxStreams must NOT tear down active bound listener")
	}
	// Stream #1 must remain healthy and echo data.
	if _, err := heldStream.Write([]byte("STILL-ALIVE")); err != nil {
		t.Fatalf("held stream broken after ErrMaxStreams: %v", err)
	}
	buf := make([]byte, 16)
	_ = ln1.SetReadDeadline(time.Now().Add(time.Second))
	n, err := ln1.Read(buf)
	if err != nil || string(buf[:n]) != "STILL-ALIVE" {
		t.Fatalf("held stream echo=%q err=%v", buf[:n], err)
	}

	// Transient TripSandbox opens breaker; fresh Apply re-arms it.
	fwd.TripSandbox("sbx-cap", "transient drop")
	if !fwd.IsBreakerOpen("sbx-cap") {
		t.Fatal("expected breaker open after transient trip")
	}
	if rec := applyCmd(3); rec.Status != protocol.EdgeReceiptStatusSynced || len(rec.ActiveRouteIDs) != 1 {
		t.Fatalf("expected fresh Apply to re-arm transient trip, got %+v", rec)
	}
	if fwd.IsBreakerOpen("sbx-cap") {
		t.Fatal("expected transient trip cleared after Apply")
	}

	// Trigger a second connection to install a replacement mux, then confirm closing firstMux does NOT trip it.
	tpLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tpLn2.Close()
	accCh2 := make(chan net.Conn, 1)
	go func() {
		if c, aErr := tpLn2.Accept(); aErr == nil {
			accCh2 <- c
		}
	}()
	c3, err := net.DialTimeout("tcp", tpLn2.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	a3 := <-accCh2
	doneT3 := make(chan error, 1)
	go func() {
		doneT3 <- fwd.HandleTProxyConn(context.Background(), "r-tproxy", a3, netip.MustParseAddrPort("192.0.2.200:22"), "")
	}()
	deadline = time.Now().Add(2 * time.Second)
	var secondMux *Mux
	for time.Now().Before(deadline) {
		mu.Lock()
		if len(serverMuxes) >= 2 {
			secondMux = serverMuxes[1]
		}
		mu.Unlock()
		if secondMux != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if secondMux == nil {
		t.Fatal("replacement mux was never created")
	}
	st2, err := secondMux.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept replacement stream: %v", err)
	}
	_ = firstMux.Close()
	time.Sleep(25 * time.Millisecond)
	if fwd.IsBreakerOpen("sbx-cap") {
		t.Fatal("closing stale mux must NOT trip replacement mux")
	}
	_ = c3.Close()
	_ = st2.Close()
	<-doneT3

	// Quarantine remains strictly fail-closed across Apply until ClearQuarantine.
	fwd.TriggerQuarantine("sbx-cap")
	recQ := applyCmd(4)
	if recQ.Status != protocol.EdgeReceiptStatusSynced || len(recQ.ActiveRouteIDs) != 0 || !fwd.IsBreakerOpen("sbx-cap") {
		t.Fatalf("expected quarantine to stay fail-closed across Apply, got %+v", recQ)
	}
	fwd.ClearQuarantine("sbx-cap")
	recClear := applyCmd(5)
	if recClear.Status != protocol.EdgeReceiptStatusSynced || len(recClear.ActiveRouteIDs) != 1 || fwd.IsBreakerOpen("sbx-cap") {
		t.Fatalf("expected ClearQuarantine + Apply to restore route, got %+v", recClear)
	}
}

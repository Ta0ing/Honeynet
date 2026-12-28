package runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
	"github.com/honeynet/honeynet/internal/nodepki"
)

func TestServiceProviderImplementsWebBundleAndStateDir(t *testing.T) {
	p := serviceProvider{
		templates:    "/opt/templates",
		webBundleDir: "/var/lib/honeynet/web-bundles",
		stateDir:     "/var/lib/honeynet",
	}
	var _ pots.TemplateRootProvider = p
	var _ pots.WebBundleRootProvider = p
	var _ pots.StateDirProvider = p
	if p.WebBundleRoot() != "/var/lib/honeynet/web-bundles" || p.StateDir() != "/var/lib/honeynet" {
		t.Fatalf("unexpected provider paths: %+v", p)
	}
}

func TestSandboxRuntimeRoutesEdgeForwardAndPreservesJA3(t *testing.T) {
	// 1. Issue real SPIFFE certs for edge_lite and sandbox under one CA.
	auth, err := nodepki.LoadOrCreate(t.TempDir(), []string{"127.0.0.1"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	edgeEnroll, err := auth.IssueNode("edge-1", "edge-one")
	if err != nil {
		t.Fatal(err)
	}
	sbxEnroll, err := auth.IssueSandboxNode("sbx-1", "sandbox-one", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	edgeCert, err := tls.X509KeyPair(edgeEnroll.CertificatePEM, edgeEnroll.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	sbxCert, err := tls.X509KeyPair(sbxEnroll.CertificatePEM, sbxEnroll.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(auth.CACertificatePEM())

	// 2. Start HTTPS pot inside sandbox Runtime.
	certs, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan protocol.Event, 8)
	rt := NewWithOptions(func(ev protocol.Event) {
		events <- ev
	}, Options{TLS: certs, StateDir: t.TempDir()})
	defer rt.Shutdown()

	potPort := freeTCPPort(t)
	target := protocol.PotTarget{
		ID: "pot-https-1", Service: "https", Port: potPort, DesiredStatus: "running",
		Config: map[string]any{"bind": "127.0.0.1"},
	}
	requireResult(t, rt.Apply(t.Context(), []protocol.PotTarget{target}), "running", true)

	// 3. Start mTLS SandboxReceiver routing demuxed streams into Runtime.HandleSandboxStream.
	sbxTLS := tunnel.NewEdgeServerTLSConfig(sbxCert, caPool, []string{"edge-1"})
	sbxLn, err := tls.Listen("tcp", "127.0.0.1:0", sbxTLS)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := tunnel.NewSandboxReceiver(tunnel.SandboxConfig{AllowedEdgeNodeIDs: []string{"edge-1"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = receiver.ListenAndServe(ctx, sbxLn, func(sCtx context.Context, conn *tunnel.EdgeAttributedConn) {
			_ = rt.HandleSandboxStream(sCtx, conn)
		})
	}()
	defer func() {
		cancel()
		_ = sbxLn.Close()
		<-done
	}()

	// 4. Start EdgeForwarder with a port_bind TCP route projecting into sbx-1.
	edgeFwd, err := tunnel.NewEdgeForwarder(tunnel.EdgeConfig{
		NodeID:     "edge-1",
		ClientCert: &edgeCert,
		RootCAs:    caPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edgeFwd.Shutdown()

	edgePort := freeTCPPort(t)
	rec := edgeFwd.Apply(ctx, protocol.EdgeForwardApply{
		NodeID:         "edge-1",
		Revision:       1,
		ProtectedCIDRs: []string{"192.0.2.1/32"},
		Tunnels: []protocol.EdgeTunnelRoute{
			{
				RouteID:         "route-https",
				NetworkDomainID: "dom-dmz",
				ListenMode:      protocol.EdgeListenModePortBind,
				BindIP:          "127.0.0.1",
				Protocol:        "tcp",
				ListenPort:      edgePort,
				SandboxNodeID:   "sbx-1",
				SandboxAddr:     sbxLn.Addr().String(),
				TargetPotID:     "pot-https-1",
				TargetPort:      potPort,
			},
		},
	})
	if rec.Status != protocol.EdgeReceiptStatusSynced {
		t.Fatalf("edge apply failed: %+v", rec)
	}

	// 5. Connect over HTTPS through edge_lite -> mTLS tunnel -> sandbox -> HTTPS pot.
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := httpClient.Get("https://127.0.0.1:" + strconv.Itoa(edgePort) + "/edge-probe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	var got protocol.Event
	select {
	case got = <-events:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for edge-forwarded HTTPS event")
	}
	prov := protocol.ReadProvenance(got.Payload, got.Tags)
	if prov.IngressMode != protocol.IngressEdgeForward || prov.EdgeNodeID != "edge-1" || prov.EdgeRouteID != "route-https" || prov.DomainID != "dom-dmz" || prov.OrigDstPort != uint16(edgePort) {
		t.Fatalf("unexpected edge_forward provenance: %+v", prov)
	}
	if fp, ok := got.Payload["client_fp"].(map[string]any); !ok || fp["kind"] != "ja3" || len(fp["hash"].(string)) != 32 {
		t.Fatalf("expected raw JA3 preserved through edge tunnel, got %#v", got.Payload["client_fp"])
	}
	hasEdgeTag := false
	for _, tag := range got.Tags {
		if tag == protocol.TagEdgeForward {
			hasEdgeTag = true
		}
	}
	if !hasEdgeTag {
		t.Fatalf("missing %s tag in %v", protocol.TagEdgeForward, got.Tags)
	}

	// 6. Anti-spoofing check: non-loopback external IP matching an active loopback
	// ephemeral port must NOT inherit edge_forward attribution.
	rt.registerEdgeConn(edgeConnKey{targetID: "pot-https-1", proto: "tcp", srcPort: 44444}, &edgeConnEntry{
		dialIP: "127.0.0.1", remoteIP: "198.51.100.7", remotePort: 55555, origDstIP: "192.0.2.200", origDstPort: 443,
		attr: tunnel.EdgeAttribution{EdgeNodeID: "edge-1", NetworkDomainID: "dom-dmz", ProxyPeer: netip.MustParseAddr("10.0.0.2")},
	})
	external := protocol.NewEvent("web.request", protocol.Endpoint{IP: "198.51.100.99", Port: 44444}, protocol.Endpoint{IP: "192.0.2.10", Port: potPort}, map[string]any{}, "http")
	external.Service = "https"
	if rt.applyEdgeAttribution("pot-https-1", &external) {
		t.Fatalf("external non-loopback peer spoofed edge_forward provenance: %+v", external)
	}

	// Wait briefly to confirm netip import stays clean and port check holds.
	_ = net.JoinHostPort("127.0.0.1", strconv.Itoa(potPort))
}

package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestBuildTransportSupportsHTTPAndSOCKS5Proxies(t *testing.T) {
	tr, err := buildHTTPTransport("http://192.0.2.10:3128", nil)
	if err != nil || tr.Proxy == nil {
		t.Fatalf("http proxy transport failed: tr=%+v err=%v", tr, err)
	}
	trSocks, err := buildHTTPTransport("socks5://192.0.2.10:1080", nil)
	if err != nil || trSocks.DialContext == nil {
		t.Fatalf("socks5 proxy transport failed: tr=%+v err=%v", trSocks, err)
	}
	dialer, err := buildWebsocketDialer("socks5://192.0.2.10:1080", nil)
	if err != nil || dialer.NetDialContext == nil {
		t.Fatalf("socks5 ws dialer failed: dialer=%+v err=%v", dialer, err)
	}
}

func TestCapabilitiesReflectDarkIPAndImmutableSelfUpdateFlag(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		ServerURL:         "https://server.example.invalid",
		AgentURL:          "https://server.example.invalid:8443",
		NodeID:            "node-cap",
		StateDir:          filepath.Join(dir, "state"),
		ConfigPath:        filepath.Join(dir, "agent.json"),
		DisableSelfUpdate: true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(&cfg, "0.28.2-test")
	if err != nil {
		t.Fatal(err)
	}
	caps := c.capabilities()
	if !slices.Contains(caps, protocol.DarkIPReceiptCapability) {
		t.Fatalf("missing %s in %v", protocol.DarkIPReceiptCapability, caps)
	}
	if slices.Contains(caps, "control.self_upgrade") || slices.Contains(caps, "upgrade.self_update") {
		t.Fatalf("self-upgrade capability should not be advertised when DisableSelfUpdate=true: %v", caps)
	}
}

func TestApplyDarkIPCommandWritesReceipt(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		ServerURL:  "https://server.example.invalid",
		AgentURL:   "https://server.example.invalid:8443",
		NodeID:     "node-darkip",
		StateDir:   filepath.Join(dir, "state"),
		ConfigPath: filepath.Join(dir, "agent.json"),
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(&cfg, "0.28.2-test")
	if err != nil {
		t.Fatal(err)
	}

	received := make(chan wsEnvelope, 2)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var env wsEnvelope
		if conn.ReadJSON(&env) == nil {
			received <- env
		}
	}))
	defer srv.Close()

	wsConn, _, err := websocket.DefaultDialer.Dial("ws"+srv.URL[4:], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()

	session := &wsSession{conn: wsConn, heartbeatNow: make(chan struct{}, 1)}
	payload, _ := json.Marshal(protocol.DarkIPApply{
		NodeID:   "node-darkip",
		Revision: 1,
		Leases:   []protocol.DarkIPTarget{},
	})
	if err := c.applyDarkIPCommand(context.Background(), session, wsEnvelope{
		ID:      "ref-darkip-1",
		Type:    protocol.DarkIPApplyCommand,
		Payload: payload,
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case env := <-received:
		if env.Type != "result" {
			t.Fatalf("envelope type = %q, want result", env.Type)
		}
		var receipt protocol.DarkIPReceipt
		if err := json.Unmarshal(env.Payload, &receipt); err != nil {
			t.Fatal(err)
		}
		if receipt.Operation != protocol.DarkIPOperation || receipt.RefID != "ref-darkip-1" || !receipt.Success || receipt.Revision != 1 {
			t.Fatalf("unexpected darkip receipt: %+v", receipt)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for darkip receipt")
	}
}

func TestMergeCatchAllExcludedPortsAndProcNetParsing(t *testing.T) {
	cfg := &config.Config{
		ServerURL:         "https://127.0.0.1:18080",
		AgentURL:          "https://server.example.invalid:8443",
		SandboxListenAddr: "0.0.0.0:19443",
	}
	// Remote AgentURL port 8443 must NOT be excluded as local; local ServerURL 18080,
	// SandboxListenAddr 19443, SSH 22, server excluded 2222 (even if in selfCatchAll!),
	// and live non-self port 5432 MUST be excluded, while self catch-all port 31337 is ignored.
	got := mergeCatchAllExcludedPorts(
		[]int{8080, 2222, 0, 70000, 8080},
		cfg,
		[]int{2222, 31337},
		[]int{5432, 31337, -1},
	)
	want := []int{22, 2222, 5432, 8080, 18080, 19443}
	if !slices.Equal(got, want) {
		t.Fatalf("mergeCatchAllExcludedPorts() = %v, want %v", got, want)
	}

	// Local AgentURL port must be excluded.
	localCfg := &config.Config{
		ServerURL: "https://remote.example.invalid:443",
		AgentURL:  "https://127.0.0.1:18443",
	}
	gotLocal := mergeCatchAllExcludedPorts(nil, localCfg, nil, nil)
	wantLocal := []int{22, 18443}
	if !slices.Equal(gotLocal, wantLocal) {
		t.Fatalf("mergeCatchAllExcludedPorts(local agent) = %v, want %v", gotLocal, wantLocal)
	}

	tcpSample := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1", // 0.0.0.0:2222 LISTEN
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102 1", // 127.0.0.1:8080 LISTEN (ignored)
		"   2: 030200C0:01BB 040200C0:C000 01 00000000:00000000 00:00000000 00000000     0        0 103 1", // ESTABLISHED (ignored)
	}, "\n")
	if tcpPorts := parseProcNetPorts(strings.NewReader(tcpSample), false, false); !slices.Equal(tcpPorts, []int{2222}) {
		t.Fatalf("parseProcNetPorts(tcp) = %v, want [2222]", tcpPorts)
	}

	tcp6Sample := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue",
		"   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000", // [::]:8080 LISTEN
		"   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000", // [::1]:3306 LISTEN (ignored)
		"   2: 0000000000000000FFFF00000100007F:2382 00000000000000000000000000000000:0000 0A 00000000:00000000", // [::ffff:127.0.0.1]:9090 LISTEN (ignored)
	}, "\n")
	if tcp6Ports := parseProcNetPorts(strings.NewReader(tcp6Sample), false, true); !slices.Equal(tcp6Ports, []int{8080}) {
		t.Fatalf("parseProcNetPorts(tcp6) = %v, want [8080]", tcp6Ports)
	}

	udpSample := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue",
		"   0: 00000000:00A1 00000000:0000 07 00000000:00000000", // 0.0.0.0:161 unconnected LISTEN
		"   1: 3500007F:0035 00000000:0000 07 00000000:00000000", // 127.0.0.53:53 loopback (ignored)
		"   2: 030200C0:9C40 010200C0:0035 01 00000000:00000000", // connected UDP client (ignored)
	}, "\n")
	if udpPorts := parseProcNetPorts(strings.NewReader(udpSample), true, false); !slices.Equal(udpPorts, []int{161}) {
		t.Fatalf("parseProcNetPorts(udp) = %v, want [161]", udpPorts)
	}
}

func TestApplyDarkIPCommandUnionsExcludedPorts(t *testing.T) {
	prevCollect := collectLocalListenPorts
	collectLocalListenPorts = func() []int { return []int{5432, 31337} }
	t.Cleanup(func() { collectLocalListenPorts = prevCollect })

	dir := t.TempDir()
	cfg := config.Config{
		ServerURL:  "https://server.example.invalid",
		AgentURL:   "https://127.0.0.1:18443",
		NodeID:     "node-excl",
		StateDir:   filepath.Join(dir, "state"),
		ConfigPath: filepath.Join(dir, "agent.json"),
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(&cfg, "0.28.2-test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.darkip.Shutdown()

	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var env wsEnvelope
		_ = conn.ReadJSON(&env)
	}))
	defer srv.Close()

	wsConn, _, err := websocket.DefaultDialer.Dial("ws"+srv.URL[4:], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()

	session := &wsSession{conn: wsConn, heartbeatNow: make(chan struct{}, 1)}
	// Verify server-excluded + live local listen ports are unioned before CatchAll starts.
	payload, _ := json.Marshal(darkIPApplyWire{
		DarkIPApply: protocol.DarkIPApply{
			NodeID:   "node-excl",
			Revision: 1,
			Leases: []protocol.DarkIPTarget{{
				LeaseID:   "lease-excl-1",
				DomainID:  "dom-1",
				IP:        "198.51.100.42",
				PrefixLen: 32,
				Mode:      protocol.DarkIPModeL3Sinkhole,
			}},
		},
		CatchAllPorts:         true,
		CatchAllFallbackPorts: []int{2222, 5432, 31337},
		CatchAllExcludedPorts: []int{2222},
	})
	// Check union directly via mergeCatchAllExcludedPorts matching applyDarkIPCommand behavior.
	merged := mergeCatchAllExcludedPorts([]int{2222}, c.cfg, nil, collectLocalListenPorts())
	wantMerged := []int{22, 2222, 5432, 18443, 31337}
	if !slices.Equal(merged, wantMerged) {
		t.Fatalf("merged excluded ports = %v, want %v", merged, wantMerged)
	}
	if err := c.applyDarkIPCommand(context.Background(), session, wsEnvelope{
		ID:      "ref-excl-1",
		Type:    protocol.DarkIPApplyCommand,
		Payload: payload,
	}); err != nil {
		t.Fatal(err)
	}
}

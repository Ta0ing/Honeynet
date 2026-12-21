package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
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

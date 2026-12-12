package client

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	agentruntime "github.com/honeynet/honeynet/internal/agent/runtime"
)

func potTestClient(t *testing.T, dir string) *Client {
	t.Helper()
	c := &Client{
		cfg:     &config.Config{NodeID: "local", StateDir: dir},
		runtime: agentruntime.New(func(protocol.Event) {}),
	}
	t.Cleanup(c.runtime.Shutdown)
	return c
}

func TestInteractivePotSnapshotReplay(t *testing.T) {
	dir := t.TempDir()
	cmd := protocol.PotApply{NodeID: "local", Revision: 1, Pots: []protocol.PotTarget{
		{ID: "z", Service: "interactive.telnet", Port: 2323, DesiredStatus: "stopped", Config: map[string]any{"ai_terminal": true}},
		{ID: "a", Service: "interactive.http", Port: 8080, DesiredStatus: "stopped", Config: map[string]any{"ai_chat": true, "ai_defense": true, "ai_interaction": true}},
	}}
	before, _ := json.Marshal(cmd)
	for _, ref := range []string{"first", "replay"} {
		receipt := potTestClient(t, dir).reconcilePots(t.Context(), &wsSession{}, ref, cmd)
		after, _ := json.Marshal(cmd)
		if !receipt.Success || receipt.RefID != ref || len(receipt.Results) != 2 || !bytes.Equal(before, after) {
			t.Fatalf("snapshot replay changed its meaning: %+v", receipt)
		}
	}
}

func TestUnmarkedInteractionSnapshot(t *testing.T) {
	c := potTestClient(t, t.TempDir())
	s := &wsSession{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	// A legacy server can preserve unknown flags. Its ordinary service code
	// must not activate either a simulation or a raw-input collector.
	cmd := protocol.PotApply{NodeID: "local", Revision: 1, Pots: []protocol.PotTarget{
		{ID: "a", Service: "telnet", Port: port, DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1", "ai_terminal": true}},
		{ID: "b", Service: "http", Port: port, DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1", "ai_defense": true, "ai_interaction": true, "ai_chat": true}},
		{ID: "c", Service: "http", Port: port, DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1"}},
	}}
	result := c.reconcilePots(t.Context(), s, "legacy", cmd)
	if result.Success || len(result.Results) != 3 || result.Results[0].Status != "unsupported" ||
		result.Results[1].Status != "unsupported" || !result.Results[2].Success || c.runtime.Count() != 1 {
		t.Fatalf("unmarked target was activated or affected a sibling: %+v", result)
	}
	cmd.Pots[0] = cmd.Pots[0].WireTarget()
	cmd.Pots[1].DesiredStatus, cmd.Pots[2].DesiredStatus = "stopped", "stopped"
	if got := c.reconcilePots(t.Context(), s, "conflict", cmd); got.Success || len(got.Results) != 0 || c.runtime.Count() != 1 {
		t.Fatalf("changed snapshot at same revision should fail: %+v", got)
	}
	cmd.Revision++
	if got := c.reconcilePots(t.Context(), s, "migrated", cmd); !got.Success || got.Results[0].Status != "running" || c.runtime.Count() != 1 {
		t.Fatalf("explicit new revision did not recover: %+v", got)
	}
}

func controlTestPair(t *testing.T) (*wsSession, *websocket.Conn) {
	t.Helper()
	upgrader := websocket.Upgrader{}
	peer := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			peer <- conn
		}
	}))
	t.Cleanup(server.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	reader := <-peer
	t.Cleanup(func() { _ = reader.Close() })
	_ = reader.SetReadDeadline(time.Now().Add(3 * time.Second))
	return &wsSession{conn: conn}, reader
}

func TestPotCommandLegacyToVersioned(t *testing.T) {
	c := potTestClient(t, t.TempDir())
	s, reader := controlTestPair(t)
	apply := func(id, body string) {
		t.Helper()
		if err := c.applyPotCommand(t.Context(), s, wsEnvelope{ID: id, Payload: json.RawMessage(body)}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(result any) {
		t.Helper()
		var frame wsEnvelope
		if err := reader.ReadJSON(&frame); err != nil || frame.Type != "result" {
			t.Fatalf("read result: %q %v", frame.Type, err)
		}
		if err := json.Unmarshal(frame.Payload, result); err != nil {
			t.Fatal(err)
		}
	}
	const old = `{"revision":1760000000000000000,"pots":[{"id":"site","port":8080,"service":"http","desired_status":"stopped"}]}`
	apply("old", old)
	var legacy struct {
		RefID     string `json:"ref_id"`
		Operation string `json:"operation"`
		protocol.PotResult
	}
	read(&legacy)
	if legacy.RefID != "old" || legacy.Operation != "" || legacy.PotID != "site" || !legacy.Success || s.potRevision != 0 {
		t.Fatalf("incompatible legacy result: %+v", legacy)
	}
	apply("new", `{"node_id":"local","revision":1,"pots":[]}`)
	var receipt protocol.PotReceipt
	read(&receipt)
	if receipt.Operation != "pot" || receipt.RefID != "new" || receipt.Revision != 1 || !receipt.Success || receipt.Results == nil {
		t.Fatalf("incomplete snapshot result: %+v", receipt)
	}
	apply("late", old)
	if s.potRevision != 1 || s.potRefID != "new" {
		t.Fatal("legacy timestamp superseded a versioned target")
	}
	if err := c.applyPotCommand(t.Context(), s, wsEnvelope{ID: "bad", Payload: json.RawMessage(`{"pots":false}`)}); err == nil {
		t.Fatal("malformed snapshot did not interrupt confirmation")
	}
}

func TestSnapshotRetryAndEmptyReceipt(t *testing.T) {
	c := potTestClient(t, t.TempDir())
	session := &wsSession{}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cmd := protocol.PotApply{NodeID: "local", Revision: 8, Pots: []protocol.PotTarget{{
		ID: "demo", Service: "http", Port: busy.Addr().(*net.TCPAddr).Port,
		DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1", "title": "private-title"},
	}}}
	failed := c.reconcilePots(t.Context(), session, "attempt", cmd)
	if failed.Success || failed.Error == "" || len(failed.Results) != 1 || failed.Results[0].Status != "error" || c.runtime.Ready() {
		t.Fatalf("failed bind acknowledged: %+v", failed)
	}
	if session.potRevision != 8 || session.potRefID != "attempt" {
		t.Fatal("failed apply was not correlated with the received command")
	}
	busy.Close()
	retry := c.reconcilePots(t.Context(), session, "retry", cmd)
	if !retry.Success || retry.RefID != "retry" || retry.Revision != 8 || retry.NodeID != "local" || !c.runtime.Ready() {
		t.Fatalf("retry was not applied: %+v", retry)
	}
	for _, invalid := range []protocol.PotApply{
		{NodeID: "foreign", Revision: 9, Pots: []protocol.PotTarget{}},
		{NodeID: "local", Revision: 7, Pots: []protocol.PotTarget{}},
		{NodeID: "local", Revision: 8, Pots: []protocol.PotTarget{}},
		{NodeID: "local", Revision: 9, Pots: nil},
		{NodeID: "local", Revision: 9, Pots: []protocol.PotTarget{cmd.Pots[0], cmd.Pots[0]}},
		{NodeID: "local", Revision: 9, Pots: []protocol.PotTarget{{ID: "demo", DesiredStatus: "invalid"}}},
		{NodeID: "local", Revision: 0, Pots: []protocol.PotTarget{}},
		{Pots: []protocol.PotTarget{}},
	} {
		result := c.reconcilePots(t.Context(), session, "ignored", invalid)
		if result.Success || result.Error == "" || c.runtime.Count() != 1 || session.potRevision != 8 || session.potRefID != "retry" {
			t.Fatalf("invalid snapshot changed the live state: %+v", result)
		}
	}
	data, err := os.ReadFile(filepath.Join(c.cfg.StateDir, "pot-revision.json"))
	if err != nil || bytes.Contains(data, []byte("private-title")) {
		t.Fatalf("unexpected local config storage: %v", err)
	}
	empty := protocol.PotApply{NodeID: "local", Revision: 9, Pots: []protocol.PotTarget{}}
	result := c.reconcilePots(t.Context(), session, "delete", empty)
	if !result.Success || result.Results == nil || len(result.Results) != 0 || c.runtime.Count() != 0 || !c.runtime.Ready() {
		t.Fatalf("no explicit deletion receipt: %+v", result)
	}
}

func TestPotRevisionSurvivesRestartButIsNotReadinessEvidence(t *testing.T) {
	dir := t.TempDir()
	c := potTestClient(t, dir)
	target := protocol.PotTarget{ID: "a", Port: 8888, Service: "http", DesiredStatus: "stopped"}
	second := target
	second.ID, second.Port = "b", 8889
	cmd := protocol.PotApply{NodeID: "local", Revision: 3, Pots: []protocol.PotTarget{target, second}}
	if result := c.reconcilePots(t.Context(), &wsSession{}, "before", cmd); !result.Success {
		t.Fatal(result.Error)
	}
	c = potTestClient(t, dir)
	s := &wsSession{}
	cmd.Revision = 2
	if result := c.reconcilePots(t.Context(), s, "old", cmd); result.Success || c.runtime.Ready() || s.potRevision != 0 {
		t.Fatalf("a stale replay became a readiness signal: %+v", result)
	}
	cmd.Revision, cmd.Pots = 3, []protocol.PotTarget{second, target}
	if result := c.reconcilePots(t.Context(), s, "after", cmd); !result.Success || len(result.Results) != 2 || s.potRefID != "after" {
		t.Fatalf("equivalent replay rejected: %+v", result)
	}
	if err := os.WriteFile(filepath.Join(dir, "pot-revision.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd.Revision = 4
	if result := c.reconcilePots(t.Context(), s, "corrupt", cmd); result.Success || s.potRevision != 3 {
		t.Fatalf("lost high-water mark ignored: %+v", result)
	}
}

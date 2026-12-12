package client

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/detection"
)

func pendingUpgrade(t *testing.T, baseline *agentupdate.Health) *Client {
	t.Helper()
	dir := t.TempDir()
	state := agentupdate.State{
		TaskID: "task", RolloutID: "rollout", Attempt: 1, PreviousVersion: "1", TargetVersion: "2",
		ExecutablePath: filepath.Join(dir, "agent"), BackupPath: filepath.Join(dir, "agent.bak"),
		Status: "awaiting_health", InstalledAt: time.Now(), HealthDeadline: time.Now().Add(2 * time.Minute), Baseline: baseline,
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string][]byte{state.ExecutablePath: []byte("new"), state.BackupPath: []byte("old"), filepath.Join(dir, "update-state.json"): data} {
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := New(&config.Config{NodeID: "node", StateDir: dir, TemplateRoot: dir}, "2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.runtime.Shutdown)
	return c
}

func assertPending(t *testing.T, c *Client, reason string) {
	t.Helper()
	state := c.updater.Status()
	if state == nil || state.Status != "awaiting_health" || state.BusinessReady || !strings.Contains(state.LastError, reason) {
		t.Fatalf("expected pending with reason %q, got %+v", reason, state)
	}
	if _, err := os.Stat(state.BackupPath); err != nil {
		t.Fatalf("lost pending backup: %v", err)
	}
}

func TestHandshakeAloneCannotConfirmUpgrade(t *testing.T) {
	c := pendingUpgrade(t, nil)
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var hello, heartbeat wsEnvelope
		if conn.ReadJSON(&hello) != nil || hello.Type != "hello" || conn.ReadJSON(&heartbeat) != nil || heartbeat.Type != "heartbeat" {
			t.Error("missing initial hello or heartbeat")
			return
		}
		frames := []wsEnvelope{
			{Type: "hello.ack", Payload: json.RawMessage(`{"node_id":"node"}`)},
			{Type: "heartbeat.ack", Payload: json.RawMessage(`{"ref_id":"` + heartbeat.ID + `"}`)},
			{Type: "cmd.rules.apply", Payload: json.RawMessage(`{"revision":1,"rules":[{}]}`)},
		}
		for _, frame := range frames {
			if err := conn.WriteJSON(frame); err != nil {
				t.Error(err)
				return
			}
		}
		var response wsEnvelope
		if err := conn.ReadJSON(&response); err != nil || response.Type != "result" || !strings.Contains(string(response.Payload), `"success":false`) {
			t.Errorf("invalid rules accepted: %s %v", response.Payload, err)
		}
	}))
	defer server.Close()
	c.cfg.AgentURL, c.tls = server.URL, &tls.Config{MinVersion: tls.VersionTLS13}
	if established, err := c.connect(t.Context()); !established || err == nil {
		t.Fatalf("expected closed connection: %v, %v", established, err)
	}
	assertPending(t, c, "waiting for detection rules")
}

func TestUpgradeRequiresCompleteRecoveryAndStableLocalQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		baseline := &agentupdate.Health{PotRevision: 7, RunningPots: []string{"required"}, RuleDigest: detection.Digest(nil), QueueReady: true}
		c := pendingUpgrade(t, baseline)
		session := &wsSession{heartbeatNow: make(chan struct{}, 1)}
		r := &session.readiness
		r.connected, r.health.RuleDigest = true, detection.Digest(nil)
		check := func(revision int64) {
			cmd := protocol.PotApply{NodeID: "node", Revision: revision, Pots: []protocol.PotTarget{}}
			if result := c.reconcilePots(t.Context(), session, "apply", cmd); !result.Success {
				t.Fatal(result.Error)
			}
			c.observeUpgrade(session)
		}
		c.observeUpgrade(session)
		assertPending(t, c, "waiting for complete pot snapshot")
		check(7)
		assertPending(t, c, "baseline")
		check(8) // A newer explicit deletion supersedes the old target.
		assertPending(t, c, "stable")
		time.Sleep(agentupdate.ObservationWindow)
		temp := filepath.Join(c.cfg.StateDir, "pending-events.json.tmp")
		if err := os.Mkdir(temp, 0700); err != nil {
			t.Fatal(err)
		}
		c.observeUpgrade(session)
		assertPending(t, c, "local event queue")
		if err := os.Remove(temp); err != nil {
			t.Fatal(err)
		}
		c.observeUpgrade(session)
		assertPending(t, c, "stable")
		time.Sleep(agentupdate.ObservationWindow - time.Nanosecond)
		c.observeUpgrade(session)
		assertPending(t, c, "stable")
		time.Sleep(time.Nanosecond)
		c.observeUpgrade(session)
		ready, report := c.checkReadiness(session)
		if !ready || report == nil || !report.BusinessReady || report.TaskID != "task" || report.PotRevision != 8 ||
			report.RuleDigest != baseline.RuleDigest || c.queue.Len() != 0 || len(session.heartbeatNow) != 1 {
			t.Fatalf("idle recovery lacked readiness: ready=%v report=%+v", ready, report)
		}
		if _, err := os.Stat(c.updater.Status().BackupPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup was not released: %v", err)
		}
	})
}

func TestListenerFailureRollsBackWithTaskAndReason(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	synctest.Test(t, func(t *testing.T) {
		c := pendingUpgrade(t, nil)
		s := &wsSession{}
		s.readiness.connected = true
		s.readiness.health.RuleDigest = detection.Digest(nil)
		cmd := protocol.PotApply{NodeID: "node", Revision: 4, Pots: []protocol.PotTarget{
			{ID: "http-1", Service: "http", Port: busy.Addr().(*net.TCPAddr).Port, Config: map[string]any{"bind": "127.0.0.1"}, DesiredStatus: "running"},
		}}
		if result := c.reconcilePots(t.Context(), s, "bind", cmd); result.Success {
			t.Fatal("listener unexpectedly started")
		}
		c.observeUpgrade(s)
		assertPending(t, c, "http-1")
		if err := c.updater.WaitForHealth(t.Context()); !errors.Is(err, agentupdate.ErrRollbackRequired) {
			t.Fatalf("watchdog returned %v", err)
		}
		c.updater.CurrentVersion = "1"
		if err := c.updater.CheckStartup(); err != nil {
			t.Fatal(err)
		}
		state := c.updater.Status()
		if state.Status != "rolled_back" || state.TaskID != "task" || state.RolloutID != "rollout" || !strings.Contains(state.LastError, "http-1") {
			t.Fatalf("insufficient rollback evidence: %+v", state)
		}
		if got, err := os.ReadFile(state.ExecutablePath); err != nil || string(got) != "old" {
			t.Fatalf("did not restore previous Agent: %q, %v", got, err)
		}
	})
}

func TestSameVersionTaskUsesFreshObservationWithoutReplacingFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		signer, err := agentupdate.LoadOrCreateSigner(dir)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(&config.Config{StateDir: dir, NodeID: "node", UpdatePublicKey: signer.PublicKey()}, "2")
		if err != nil {
			t.Fatal(err)
		}
		defer c.runtime.Shutdown()
		descriptor := agentupdate.Descriptor{Version: "2", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: strings.Repeat("a", 64), Size: 1}
		sig, err := signer.Sign(descriptor)
		if err != nil {
			t.Fatal(err)
		}
		cmd := agentupdate.Command{Version: "2", OS: descriptor.OS, Arch: descriptor.Arch, Size: 1, SHA256: descriptor.SHA256, Signature: sig,
			TaskID: "new", RolloutID: "rollout", Attempt: 2}
		s := &wsSession{heartbeatNow: make(chan struct{}, 1)}
		if err := c.beginUpgrade(t.Context(), s, cmd); err == nil {
			t.Fatal("upgrade started without baseline")
		}
		s.readiness.connected, s.readiness.health.RuleDigest = true, detection.Digest(nil)
		c.reconcilePots(t.Context(), s, "ref", protocol.PotApply{NodeID: "node", Revision: 1, Pots: []protocol.PotTarget{}})
		if err := c.beginUpgrade(t.Context(), s, cmd); err != nil {
			t.Fatal(err)
		}
		if len(s.heartbeatNow) != 1 || c.pendingCheck == nil {
			t.Fatal("same-version command did not initiate a heartbeat")
		}
		c.observeUpgrade(s)
		if healthy, report := c.checkReadiness(s); !healthy || report == nil || report.BusinessReady || report.Status != "awaiting_health" {
			t.Fatalf("first sample confirmed verification: %+v", report)
		}
		deadline := c.pendingCheck.deadline
		time.Sleep(agentupdate.ObservationWindow)
		fresh := &wsSession{}
		fresh.resumeCheck(c.pendingCheck)
		c.observeUpgrade(fresh)
		if !fresh.readiness.since.IsZero() || fresh.readiness.verify.deadline != deadline {
			t.Fatal("reconnect reused a sample or extended the original deadline")
		}
		fresh.readiness.connected, fresh.readiness.health.RuleDigest = true, detection.Digest(nil)
		c.reconcilePots(t.Context(), fresh, "ref2", protocol.PotApply{NodeID: "node", Revision: 1, Pots: []protocol.PotTarget{}})
		c.observeUpgrade(fresh)
		if _, report := c.checkReadiness(fresh); report.BusinessReady {
			t.Fatal("connection downtime counted as healthy observation")
		}
		if err := c.beginUpgrade(t.Context(), fresh, cmd); err != nil || c.pendingCheck.deadline != deadline {
			t.Fatalf("duplicate command reset verification: %v", err)
		}
		time.Sleep(agentupdate.ObservationWindow)
		c.observeUpgrade(fresh)
		healthy, report := c.checkReadiness(fresh)
		if !healthy || !report.BusinessReady || report.TaskID != cmd.TaskID || report.Attempt != 2 || c.updater.Status() != nil {
			t.Fatalf("invalid observation-only report: %+v", report)
		}
		if _, old := c.checkReadiness(s); old.BusinessReady {
			t.Fatal("old session shared mutable observation state")
		}
		// A delayed terminal ACK cannot clear a newer verification attempt.
		fresh.heartbeatID, fresh.heartbeatReport = "terminal", report
		cmd.Attempt++
		if err := c.beginUpgrade(t.Context(), fresh, cmd); err != nil {
			t.Fatal(err)
		}
		if !c.acceptHeartbeat(fresh, json.RawMessage(`{"ref_id":"terminal"}`)) || c.pendingCheck == nil || c.pendingCheck.Attempt != 3 {
			t.Fatal("old heartbeat cleared newer verification")
		}
		time.Sleep(2 * time.Minute)
		late := &wsSession{}
		late.resumeCheck(c.pendingCheck)
		c.observeUpgrade(late)
		_, failed := c.checkReadiness(late)
		if failed.Status != "failed" || !strings.Contains(failed.LastError, "deadline") || c.updater.Status() != nil {
			t.Fatalf("expired observation-only task was not bounded: %+v", failed)
		}
		late.heartbeatID, late.heartbeatReport = "done", failed
		if !c.acceptHeartbeat(late, json.RawMessage(`{"ref_id":"done"}`)) || c.pendingCheck != nil {
			t.Fatal("matching terminal ACK did not retire verification")
		}
	})
}

func TestUpgradeStabilityDoesNotCarryAcrossConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := pendingUpgrade(t, nil)
		connect := func(ref string) *wsSession {
			s := &wsSession{heartbeatID: ref}
			s.readiness.connected, s.readiness.health.RuleDigest = true, detection.Digest(nil)
			cmd := protocol.PotApply{NodeID: "node", Revision: 1, Pots: []protocol.PotTarget{}}
			if receipt := c.reconcilePots(t.Context(), s, ref, cmd); !receipt.Success {
				t.Fatal(receipt.Error)
			}
			return s
		}
		first := connect("first")
		c.observeUpgrade(first)
		time.Sleep(agentupdate.ObservationWindow)
		next := connect("next")
		if c.acceptHeartbeat(next, json.RawMessage(`{"ref_id":"first"}`)) {
			t.Fatal("accepted heartbeat from replaced connection")
		}
		ack := json.RawMessage(`{"ref_id":"next"}`)
		if !c.acceptHeartbeat(next, ack) || c.acceptHeartbeat(next, ack) {
			t.Fatal("heartbeat ACK must correlate exactly once")
		}
		c.observeUpgrade(next)
		assertPending(t, c, "stable")
		time.Sleep(agentupdate.ObservationWindow)
		c.observeUpgrade(next)
		healthy, report := c.checkReadiness(next)
		if !healthy || !report.BusinessReady || report.PotRevision != 1 {
			t.Fatalf("expected stable idle recovery: %+v", report)
		}
		// A configuration change cannot be presented as the one observed.
		c.reconcilePots(t.Context(), next, "new", protocol.PotApply{NodeID: "node", Revision: 2, Pots: []protocol.PotTarget{}})
		if _, report := c.checkReadiness(next); report.BusinessReady || report.PotRevision != 1 {
			t.Fatalf("reused confirmation for a new configuration: %+v", report)
		}
	})
}

func TestExplicitObservationPreservesUpgradeWindowAndPendingHeartbeat(t *testing.T) {
	c := pendingUpgrade(t, nil)
	s, peer := controlTestPair(t)
	since := time.Now().Add(-time.Minute)
	s.readiness.since = since
	report := c.updater.Status().Report()
	s.heartbeatID, s.heartbeatReport = "normal", report
	if err := s.write(protocol.ObservationReply, c.observation(s, "manual")); err != nil {
		t.Fatal(err)
	}
	var frame wsEnvelope
	if err := peer.ReadJSON(&frame); err != nil || frame.Type != protocol.ObservationReply {
		t.Fatalf("expected separate observation: %s %v", frame.Type, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(frame.Payload, &payload); err != nil || payload["observation_ref"] != "manual" || payload["healthy"] != false || payload["upgrade"] != nil {
		t.Fatalf("invalid diagnostic reply %s: %v", frame.Payload, err)
	}
	if c.acceptHeartbeat(s, json.RawMessage(`{"ref_id":"`+frame.ID+`"}`)) || s.heartbeatReport != report || !s.readiness.since.Equal(since) {
		t.Fatal("diagnostic interrupted normal heartbeat or changed upgrade window")
	}
	if !c.acceptHeartbeat(s, json.RawMessage(`{"ref_id":"normal"}`)) {
		t.Fatal("lost normal heartbeat")
	}
	assertPending(t, c, "")
}

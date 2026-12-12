package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

type potTestSocket struct {
	sent        []AgentEnvelope
	beforeWrite func() error
}

func (*potTestSocket) SetWriteDeadline(time.Time) error { return nil }
func (*potTestSocket) Close() error                     { return nil }
func (s *potTestSocket) WriteJSON(value any) error {
	if s.beforeWrite != nil {
		if err := s.beforeWrite(); err != nil {
			return err
		}
	}
	s.sent = append(s.sent, value.(AgentEnvelope))
	return nil
}

type potHarness struct {
	*testing.T
	db     *gorm.DB
	api    *API
	router *gin.Engine
	client *agentConnection
	socket *potTestSocket
	nodeID string
	potID  string
}

func newPotHarness(t *testing.T) *potHarness {
	t.Helper()
	db := nodeStabilityTestDB(t)
	if err := db.AutoMigrate(&store.PotService{}, &store.PotTemplate{}, &store.PotInstance{}, &store.DetectionRule{}); err != nil {
		t.Fatal(err)
	}
	node := store.Node{Base: store.NewBase(), Name: "test", Capabilities: normalizeCapabilities([]string{"pot.http", "pot.web-template"})}
	pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, Name: "portal", Port: 8080, ServiceCode: "http", DesiredStatus: "running"}
	for _, row := range []any{&node, &pot, &store.PotService{Code: "http", Name: "HTTP", DefaultPort: 80}} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	api := &API{db: db, hub: NewHub()}
	api.agents = NewAgentGateway(db, api.hub)
	router := gin.New()
	router.POST("/pots", api.createPot)
	router.PUT("/pots/:id", api.updatePot)
	router.POST("/pots/:id/start", api.potAction("running"))
	router.POST("/pots/:id/stop", api.potAction("stopped"))
	router.DELETE("/pots/:id", api.deletePot)
	router.PUT("/templates/:id", api.updatePotTemplate)
	router.DELETE("/templates/:id", api.deletePotTemplate)
	h := &potHarness{T: t, db: db, api: api, router: router, nodeID: node.ID, potID: pot.ID}
	h.connect()
	return h
}

func (h *potHarness) connect() {
	g := h.api.agents
	g.nextGeneration++
	h.socket = &potTestSocket{}
	h.client = &agentConnection{nodeID: h.nodeID, generation: g.nextGeneration, conn: h.socket}
	g.connections[h.nodeID] = h.client
	g.generations[h.nodeID] = h.client.generation
}

func (h *potHarness) request(method, path, body string, want int) {
	h.Helper()
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	if rec.Code != want {
		h.Fatalf("%s %s: got %d, want %d: %s", method, path, rec.Code, want, rec.Body)
	}
}

func (h *potHarness) send() {
	h.Helper()
	if err := h.api.agents.SendPotApply(h.nodeID); err != nil {
		h.Fatal(err)
	}
}

func (h *potHarness) latest() (protocol.PotApply, protocol.PotReceipt) {
	h.Helper()
	if len(h.socket.sent) == 0 {
		h.Fatal("expected a pot command")
	}
	envelope := h.socket.sent[len(h.socket.sent)-1]
	var cmd protocol.PotApply
	if err := json.Unmarshal(envelope.Payload, &cmd); err != nil || envelope.Type != "cmd.pot.apply" || cmd.NodeID != h.nodeID || cmd.Pots == nil {
		h.Fatalf("invalid snapshot: %+v (%v)", envelope, err)
	}
	r := protocol.PotReceipt{Operation: "pot", NodeID: cmd.NodeID, Revision: cmd.Revision, RefID: envelope.ID, Success: true, Results: []protocol.PotResult{}}
	for _, p := range cmd.Pots {
		r.Results = append(r.Results, protocol.PotResult{PotID: p.ID, Success: true, Status: p.DesiredStatus})
	}
	return cmd, r
}

func (h *potHarness) receive(kind string, payload any) {
	h.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		h.Fatal(err)
	}
	if h.api.agents.receive(h.client, AgentEnvelope{Type: kind, Payload: raw}) {
		h.send()
	}
}

func (h *potHarness) heartbeat(r protocol.PotReceipt, observed ...potObservation) {
	h.Helper()
	h.receive("heartbeat", gin.H{"healthy": true, "capabilities": []string{"pot.http", "pot.web-template", protocol.PotReceiptCapability},
		"pot_revision": r.Revision, "pot_ref_id": r.RefID, "pots": observed})
}

func (h *potHarness) check(target, applied int64, status, actual string) store.Node {
	h.Helper()
	var node store.Node
	if err := h.db.First(&node, "id = ?", h.nodeID).Error; err != nil {
		h.Fatal(err)
	}
	if node.PotRevision != target || node.PotAppliedRevision != applied || node.PotSyncStatus != status || (node.PotSyncedAt == nil) != (applied == 0) {
		h.Fatalf("got target %d applied %d at %v status %s (%s), want %d/%d %s", node.PotRevision, node.PotAppliedRevision, node.PotSyncedAt, node.PotSyncStatus, node.PotSyncError, target, applied, status)
	}
	if actual != "" {
		var pot store.PotInstance
		if err := h.db.First(&pot, "id = ?", h.potID).Error; err != nil || pot.ActualStatus != actual {
			h.Fatalf("got pot status %q, want %q (%v)", pot.ActualStatus, actual, err)
		}
	}
	return node
}

func TestPotReceiptFencesSocketCommandAndRevision(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, old := h.latest()
	oldSocket := h.client
	h.connect()
	h.send()
	_, current := h.latest()
	oldRaw, _ := json.Marshal(old)
	h.api.agents.receive(oldSocket, AgentEnvelope{Type: "result", Payload: oldRaw})
	h.api.agents.receive(oldSocket, AgentEnvelope{Type: "heartbeat", Payload: json.RawMessage(`{"version":"stale"}`)})
	for _, edit := range []func(*protocol.PotReceipt){
		func(r *protocol.PotReceipt) { r.RefID = old.RefID },
		func(r *protocol.PotReceipt) { r.NodeID = "wrong" },
		func(r *protocol.PotReceipt) { r.Revision++ },
		func(r *protocol.PotReceipt) { r.Results = nil },
		func(r *protocol.PotReceipt) { r.Results = []protocol.PotResult{} },
		func(r *protocol.PotReceipt) {
			r.Results = []protocol.PotResult{{PotID: "unrelated", Success: true, Status: "running"}}
		},
	} {
		bad := current
		edit(&bad)
		h.receive("result", bad)
	}
	if h.check(1, 0, "pending", "pending").Version == "stale" {
		t.Fatal("superseded heartbeat persisted")
	}
	h.receive("result", current)
	h.check(1, 1, "synced", "running")
	h.request("PUT", "/pots/"+h.potID, `{"config":{"title":"new title"}}`, 200)
	command, next := h.latest()
	if command.Revision != 2 || command.Pots[0].Config["title"] != "new title" || command.Pots[0].Config["ai_defense"] == true {
		t.Fatalf("wrong configuration-only update: %+v", command)
	}
	h.receive("result", current)
	h.heartbeat(current, potObservation{ID: h.potID, Status: "stopped"})
	h.check(2, 1, "pending", "pending")
	h.receive("result", next)
	next.Success = false
	next.Error = "duplicate"
	h.receive("result", next)
	h.heartbeat(current, potObservation{ID: h.potID, Status: "stopped"})
	h.receive("result", gin.H{"ref_id": next.RefID, "pot_id": h.potID, "success": false, "status": "error"})
	h.check(2, 2, "synced", "running")
}

func TestPotReceiptAndTargetCommitAtomically(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, old := h.latest()
	// Commit a change without dispatch, as if the process lost the send.
	item := store.PotInstance{Base: store.Base{ID: h.potID}, NodeID: h.nodeID}
	if err := h.api.changePot(&item, nil, nil, func(tx *gorm.DB) *gorm.DB {
		return tx.Model(&item).Update("name", "changed")
	}); err != nil {
		t.Fatal(err)
	}
	h.receive("result", old)
	h.check(2, 0, "pending", "pending")
	h.heartbeat(old)
	cmd, fresh := h.latest()
	if cmd.Revision != 2 || cmd.Pots[0].Name != "changed" {
		t.Fatalf("missed committed edit: %+v", cmd)
	}
	if err := h.db.Exec(`CREATE TRIGGER reject_receipt BEFORE UPDATE OF pot_applied_revision ON nodes
		BEGIN SELECT RAISE(ABORT, 'receipt unavailable'); END`).Error; err != nil {
		t.Fatal(err)
	}
	h.receive("result", fresh)
	h.check(2, 0, "pending", "pending")
	if err := h.db.Exec("DROP TRIGGER reject_receipt").Error; err != nil {
		t.Fatal(err)
	}
	h.receive("result", fresh)
	h.check(2, 2, "synced", "running")
}

func TestPotHeartbeatRepairsWriteFailureLostACKAndListenerDrift(t *testing.T) {
	h := newPotHarness(t)
	h.socket.beforeWrite = func() error { return errors.New("temporary failure") }
	if h.api.agents.SendPotApply(h.nodeID) == nil || h.client.bootstrapDone {
		t.Fatal("write failure marked as delivered")
	}
	h.socket.beforeWrite = nil
	h.heartbeat(protocol.PotReceipt{})
	if len(h.socket.sent) != 0 {
		t.Fatal("immediate heartbeat bypassed backoff")
	}
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(protocol.PotReceipt{})
	_, lost := h.latest()
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(lost, potObservation{ID: h.potID, Status: "running"})
	_, retry := h.latest()
	if !h.client.bootstrapDone || retry.RefID == lost.RefID || retry.Revision != lost.Revision {
		t.Fatal("lost receipt was not retried with a fresh request")
	}
	h.receive("result", lost)
	h.check(1, 0, "pending", "pending")
	h.receive("result", retry)
	h.check(1, 1, "synced", "running")
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(lost, potObservation{ID: h.potID, Status: "stopped"})
	h.check(1, 1, "synced", "running")
	_, latest := h.latest()
	h.receive("result", latest)
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(latest)
	h.check(1, 1, "pending", "pending")
	_, repair := h.latest()
	if repair.RefID == latest.RefID || repair.Revision != 1 {
		t.Fatal("missing listener did not trigger same-revision repair")
	}
	h.receive("result", repair)
	h.check(1, 1, "synced", "running")
	sends := len(h.socket.sent)
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(repair, potObservation{ID: h.potID, Status: "running"})
	if len(h.socket.sent) != sends {
		t.Fatal("healthy snapshot redelivered")
	}
}

func TestPotEmptySnapshotRequiresPositiveReceiptAfterStopFailure(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, first := h.latest()
	h.receive("result", first)
	h.request("DELETE", "/pots/"+h.potID, "", 200)
	cmd, empty := h.latest()
	if cmd.Revision != 2 || len(cmd.Pots) != 0 {
		t.Fatalf("expected empty target: %+v", cmd)
	}
	incomplete := empty
	incomplete.Results = nil
	h.receive("result", incomplete)
	h.check(2, 1, "pending", "")
	failed := empty
	failed.Success = false
	failed.Results = []protocol.PotResult{{PotID: h.potID, Status: "error", Error: "listener still active"}}
	h.receive("result", failed)
	h.heartbeat(empty)
	if h.check(2, 1, "error", "").PotSyncError != "listener still active" || len(h.socket.sent) != 2 {
		t.Fatal("stop failure not retained or retried too early")
	}
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(empty)
	_, retry := h.latest()
	h.receive("result", retry)
	if h.check(2, 2, "synced", "").PotSyncError != "" {
		t.Fatal("empty target remained failed after positive receipt")
	}
	node := h.check(2, 2, "synced", "")
	for _, statuses := range [][]potObservation{nil, {}} {
		_, verified := h.api.agents.checkPotHeartbeat(h.client, node, 2, retry.RefID, statuses)
		if verified != (statuses != nil) {
			t.Fatalf("empty runtime verification = %v for %#v", verified, statuses)
		}
	}
}

func TestPotLegacyObservationsNeverConfirmSnapshot(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, cmd := h.latest()
	h.receive("result", gin.H{"ref_id": "other", "pot_id": h.potID, "success": true, "status": "running"})
	h.check(1, 0, "pending", "pending")
	h.receive("result", gin.H{"ref_id": cmd.RefID, "pot_id": h.potID, "success": true, "status": "running"})
	h.receive("heartbeat", gin.H{"healthy": true, "pots": []potObservation{{ID: h.potID, Status: "stopped"}}})
	h.check(1, 0, "pending", "running")
	h.request("DELETE", "/pots/"+h.potID, "", 200)
	h.receive("heartbeat", gin.H{"healthy": true, "pots": []potObservation{}})
	h.check(2, 0, "pending", "")
}

func TestPotConcurrentNotificationsSendCurrentSnapshotInOrder(t *testing.T) {
	h := newPotHarness(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.socket.beforeWrite = func() error {
		once.Do(func() { close(started); <-release })
		return nil
	}
	errs := make(chan error, 9)
	go func() { errs <- h.api.agents.SendPotApply(h.nodeID) }()
	select {
	case <-started:
	case err := <-errs:
		t.Fatalf("send exited before first write: %v", err)
	}
	item := store.PotInstance{Base: store.Base{ID: h.potID}, NodeID: h.nodeID}
	err := h.api.changePot(&item, nil, nil, func(tx *gorm.DB) *gorm.DB {
		return tx.Model(&item).Update("name", "latest")
	})
	for range 8 {
		go func() { errs <- h.api.agents.SendPotApply(h.nodeID) }()
	}
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	for range 9 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	var first protocol.PotApply
	cmd, _ := h.latest()
	if len(h.socket.sent) != 2 || json.Unmarshal(h.socket.sent[0].Payload, &first) != nil || first.Revision != 1 || cmd.Revision != 2 || cmd.Pots[0].Name != "latest" {
		t.Fatalf("wrong snapshots: first=%+v last=%+v count=%d", first, cmd, len(h.socket.sent))
	}
}

func (h *potHarness) reconnect() protocol.PotReceipt {
	h.Helper()
	h.socket = &potTestSocket{}
	h.client = &agentConnection{nodeID: h.nodeID, conn: h.socket, handshaking: true}
	if err := h.api.agents.openSession(h.client, "127.0.0.1"); err != nil {
		h.Fatal(err)
	}
	sent := h.socket.sent
	if len(sent) != 3 || sent[0].Type != "hello.ack" || sent[1].Type != "cmd.rules.apply" || sent[2].Type != "cmd.pot.apply" || !h.client.bootstrapDone {
		h.Fatalf("wrong bootstrap sequence: %+v", sent)
	}
	_, latest := h.latest()
	return latest
}

func TestPotReconnectResendsSnapshotBeforeUpgradeAndRequiresFreshReceipt(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, first := h.latest()
	h.receive("result", first)
	resend := h.reconnect()
	h.receive("result", first)
	h.check(1, 1, "pending", "running")
	resend.Success, resend.Error = false, "cannot save revision"
	resend.Results = []protocol.PotResult{}
	h.receive("result", resend)
	h.check(1, 1, "error", "running")
	last := h.reconnect()
	if h.check(1, 1, "pending", "running").PotSyncError != resend.Error {
		t.Fatal("reconnect erased the previous failure")
	}
	h.receive("result", last)
	if h.check(1, 1, "synced", "running").PotSyncError != "" {
		t.Fatal("successful receipt left a stale error")
	}
}

func TestPotHeartbeatVerifiesOnlyCurrentHealthyReceipt(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, r := h.latest()
	observations := []potObservation{{ID: h.potID, Status: "running"}}
	h.client.supportsPotReceipt = true
	node := h.check(1, 0, "pending", "pending")
	check := func(ref string, revision int64, pots []potObservation, want bool) {
		t.Helper()
		resend, verified := h.api.agents.checkPotHeartbeat(h.client, node, revision, ref, pots)
		if verified != want || resend {
			t.Fatalf("verified=%v, want %v, resend=%v", verified, want, resend)
		}
	}
	check(r.RefID, 1, observations, false)
	h.receive("result", r)
	node = h.check(1, 1, "synced", "running")
	check("old", 1, observations, false)
	check(r.RefID, 0, observations, false)
	check(r.RefID, 1, observations, true)
	check(r.RefID, 1, nil, false)
	h.check(1, 1, "pending", "pending")
}

func TestPotApplyFailuresBackOffUntilNewTarget(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	for i, delay := range []time.Duration{15, 30, 60, 120, 240, 240} {
		_, r := h.latest()
		r.Success = false
		r.Results[0] = protocol.PotResult{PotID: h.potID, Status: "error", Error: "listen failed"}
		h.receive("result", r)
		h.heartbeat(r)
		if len(h.socket.sent) != i+1 || h.client.pots.backoff != delay*time.Second {
			t.Fatalf("attempt %d: %d writes, backoff %s", i+1, len(h.socket.sent), h.client.pots.backoff)
		}
		h.client.pots.retryAt = time.Time{}
		h.heartbeat(r)
	}
	h.check(1, 0, "error", "error")
	h.request("PUT", "/pots/"+h.potID, `{"port":18080}`, 200)
	cmd, r := h.latest()
	if cmd.Revision != 2 || cmd.Pots[0].Port != 18080 || h.client.pots.backoff != 15*time.Second {
		t.Fatal("new target did not supersede a failing revision")
	}
	h.receive("result", r)
	h.check(2, 2, "synced", "running")
}

func TestPotUnsupportedDoesNotBlockOtherListeners(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, first := h.latest()
	h.receive("result", first)
	prior := h.check(1, 1, "synced", "running")
	h.request("POST", "/pots", `{"node_id":"`+h.nodeID+`","service_code":"http","name":"second","port":8081,"desired_status":"running"}`, 201)
	_, receipt := h.latest()
	blocked := protocol.PotResult{Status: "unsupported", Error: "missing service"}
	for _, result := range receipt.Results {
		if result.PotID != h.potID {
			blocked.PotID = result.PotID
		}
	}
	failed := protocol.PotResult{PotID: h.potID, Status: "error", Error: "listen failed"}
	live := potObservation{ID: h.potID, Status: "running"}
	for i, results := range [][]protocol.PotResult{{blocked, failed}, {blocked}} {
		receipt.Success, receipt.Results = false, results
		h.receive("result", receipt)
		h.check(2, 1, "error", "error")
		sent := len(h.socket.sent)
		h.heartbeat(receipt, live)
		if len(h.socket.sent) != sent || h.client.pots.backoff != 15*time.Second<<i {
			t.Fatal("mixed or incomplete failure bypassed retry backoff")
		}
		h.client.pots.retryAt = time.Time{}
		h.heartbeat(receipt, live)
		_, retry := h.latest()
		if retry.Revision != 2 || retry.RefID == receipt.RefID || len(retry.Results) != 2 {
			t.Fatal("missing complete same-revision retry")
		}
		receipt = retry
	}
	receipt.Success = false
	receipt.Results = []protocol.PotResult{blocked, {PotID: h.potID, Success: true, Status: "running"}}
	h.receive("result", receipt)
	node := h.check(2, 1, "error", "running")
	sent := len(h.socket.sent)
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(first)
	if resend, verified := h.api.agents.checkPotHeartbeat(h.client, node, 2, receipt.RefID, []potObservation{live}); resend || verified || len(h.socket.sent) != sent {
		t.Fatal("unsupported listener alone triggered a retry or verified the node")
	}
	h.client.pots.retryAt = time.Now().Add(time.Minute)
	h.heartbeat(receipt) // The supported listener disappeared.
	if len(h.socket.sent) != sent {
		t.Fatal("listener drift bypassed backoff")
	}
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(receipt, live) // A heartbeat cannot replace a fresh receipt.
	_, repair := h.latest()
	node = h.check(2, 1, "error", "pending")
	if repair.RefID == receipt.RefID || node.PotSyncError != blocked.Error || !node.PotSyncedAt.Equal(*prior.PotSyncedAt) {
		t.Fatal("listener drift was ignored or replaced the last good revision or error")
	}
}

func TestPotUnsupportedReconnectAndRestart(t *testing.T) {
	h := newPotHarness(t)
	hello := gin.H{"capabilities": []string{"pot.http", protocol.AIDefenseCapability, protocol.AIInteractionCapability, protocol.AIChatCapability}}
	h.receive("hello", hello)
	path := "/pots/" + h.potID
	h.request("PUT", path, `{"config":{"ai_defense":true,"ai_interaction":true,"ai_chat":true}}`, 200)
	cmd, initial := h.latest()
	if cmd.Pots[0].Service != "interactive.http" {
		t.Fatal("interactive target lost its downgrade guard")
	}
	h.receive("result", initial)
	failed := h.reconnect()
	failed.Success = false
	failed.Results[0] = protocol.PotResult{PotID: h.potID, Status: "unsupported", Error: "missing service"}
	h.receive("result", failed)
	h.check(2, 2, "error", "unsupported")
	recovered := h.reconnect()
	h.receive("hello", hello)
	h.receive("result", initial)
	h.check(2, 2, "pending", "unsupported")
	h.receive("result", recovered)
	if h.check(2, 2, "synced", "running").PotSyncError != "" {
		t.Fatal("successful recovery retained a downgrade error")
	}
	h.request("POST", path+"/stop", "", 200)
	_, stopped := h.latest()
	h.receive("result", stopped)
	h.check(3, 3, "synced", "stopped")
	h.request("POST", path+"/start", "", 200)
	cmd, restarted := h.latest()
	if cmd.Pots[0].Service != "interactive.http" {
		t.Fatal("restart lost the interaction guard")
	}
	h.receive("result", stopped)
	h.check(4, 3, "pending", "pending")
	h.receive("result", restarted)
	h.check(4, 4, "synced", "running")
}

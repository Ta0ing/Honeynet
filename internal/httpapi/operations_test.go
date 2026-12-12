package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

func operationsFixture(t *testing.T) (*potHarness, gin.H) {
	t.Helper()
	h, beat := healthFixture(t)
	if err := h.db.AutoMigrate(&store.Alert{}, &store.Decoy{}, &store.AuditLog{}, &store.NodeSenseConfig{}); err != nil {
		t.Fatal(err)
	}
	beat["capabilities"] = []string{protocol.PotReceiptCapability, protocol.ObservationCapability, "pot.http"}
	h.receive("heartbeat", beat)
	return h, beat
}

func operationsRouter(api *API, user *AuthUser) *gin.Engine {
	router := gin.New()
	group := router.Group("", func(c *gin.Context) { c.Set(userContextKey, *user) }, api.audit())
	api.operationsRoutes(group)
	group.GET("/nodes", api.listNodes)
	group.GET("/pots", api.listPots)
	group.GET("/decoys", api.listDecoys)
	return router
}

func operationsRequest(t *testing.T, router http.Handler, method, path, body string, status int, out any) string {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Fatalf("%s %s: got %d want %d: %s", method, path, rec.Code, status, rec.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), &struct {
			Data any `json:"data"`
		}{out}); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Body.String()
}

func TestOperationsPostureUsesVerifiedTargetsAndFreshTelemetry(t *testing.T) {
	h, beat := operationsFixture(t)
	create := func(v any) {
		t.Helper()
		if err := h.db.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, kind := range []string{"no-target", "stopped", "offline", "revoked", "deleted"} {
		n := store.Node{Base: store.NewBase(), Name: kind, Status: "offline", AgentTokenHash: "secret-value"}
		if kind == "revoked" {
			n.Status = kind
		}
		if kind == "stopped" {
			n.PotRevision, n.PotAppliedRevision, n.PotSyncStatus = 1, 1, "synced"
		}
		create(&n)
		if kind == "deleted" {
			if err := h.db.Delete(&n).Error; err != nil {
				t.Fatal(err)
			}
		}
		if i != 0 {
			status := "running"
			if i == 1 {
				status = kind
			}
			create(&store.PotInstance{Base: store.NewBase(), NodeID: n.ID, ServiceCode: "http", DesiredStatus: status, ActualStatus: status})
		}
	}
	for _, status := range []string{"pending", "passive", "monitoring", "error"} {
		create(&store.Decoy{Base: store.NewBase(), NodeID: h.nodeID, ActualStatus: status, Config: []byte("{}")})
	}
	for _, level := range []string{"critical", "high", "low"} {
		alert := store.Alert{Base: store.NewBase(), Fingerprint: uuid.NewString(), Level: level, Title: "private-title"}
		if level == "critical" {
			alert.CreatedAt = time.Now().Add(-2 * time.Hour)
		}
		if level == "high" {
			alert.Status = "acknowledged"
		}
		create(&alert)
	}
	view := func() operationsSnapshot {
		t.Helper()
		s, err := h.api.operationsSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := view()
	if s.Nodes != 4 || s.Coverage.Confirmed != 1 || s.Coverage.Unverified != 1 || s.Coverage.NoTarget != 2 || s.Coverage.PendingDecoys != 2 ||
		s.Delivery.Unknown != 3 || s.Delivery.Attention != 0 || s.Alerts.Pending != 2 || s.Alerts.Aging != 1 || s.Alerts.Urgent != 1 {
		t.Fatalf("wrong snapshot %+v", s.operationsTotals)
	}
	beat["queued_events"] = 8000
	beat["delivery"] = protocol.DeliveryStatus{Rate: 1, High: true, QueuedBytes: 3 << 20, Failures: 3}
	h.receive("heartbeat", beat)
	s = view()
	if s.Delivery.Queued != 8000 || s.Delivery.Attention != 1 || s.Delivery.High != 1 || s.Delivery.Failures != 1 || s.Coverage.Confirmed != 1 {
		t.Fatalf("pressure counted twice or lost a confirmed listener: %+v", s.operationsTotals)
	}
	user := AuthUser{ID: "test", Role: "viewer"}
	router := operationsRouter(h.api, &user)
	var page struct {
		Items    []nodePosture
		Snapshot operationsSnapshot
		Total    int
	}
	body := operationsRequest(t, router, "GET", "/operations/posture?topic=delivery&page_size=1", "", 200, &page)
	if len(page.Items) != 1 || page.Items[0].ID != h.nodeID || !page.Items[0].CanRecheck || page.Total != 4 || page.Snapshot.Nodes != 4 ||
		strings.Contains(body, "secret-value") || strings.Contains(body, "private-title") {
		t.Fatalf("unexpected posture projection: %s", body)
	}
	operationsRequest(t, router, "GET", "/operations/posture?topic=unknown", "", 400, nil)
	operationsRequest(t, router, "GET", "/operations/posture?page=9223372036854775807", "", 200, &page)
	if len(page.Items) != 0 || page.Snapshot.Nodes != 4 {
		t.Fatalf("overflow page: %+v", page)
	}
	operationsRequest(t, router, "POST", "/operations/nodes/"+h.nodeID+"/recheck", "", 403, nil)
	beat["pot_revision"] = 999
	h.receive("heartbeat", beat)
	if got := view(); got.Coverage.Confirmed != 0 || got.Coverage.Unverified != 2 {
		t.Fatalf("unverified config accepted: %+v", got.operationsTotals)
	}
	h.api.agents.disconnectGrace = 0
	h.api.agents.connectionClosed(h.client)
	if got := view(); got.Delivery.Unknown != 4 || got.Delivery.Queued != 0 || got.Delivery.Attention != 0 {
		t.Fatalf("counted stale evidence: %+v", got.operationsTotals)
	}
}

func TestOperationsFocusAndStorageErrors(t *testing.T) {
	h, _ := operationsFixture(t)
	other := store.Node{Base: store.NewBase(), Name: "other"}
	if err := h.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	router := operationsRouter(h.api, &AuthUser{ID: "test", Role: "operator"})
	for _, path := range []string{"nodes", "pots", "decoys"} {
		var page struct{ Total int }
		body := operationsRequest(t, router, "GET", "/"+path+"?node_id="+h.nodeID, "", 200, &page)
		if strings.Contains(body, other.ID) || path != "decoys" && page.Total != 1 {
			t.Fatalf("focus %s: %s", path, body)
		}
	}
	for _, table := range []any{&store.Decoy{}, &store.PotInstance{}, &store.Node{}} {
		if err := h.db.Migrator().DropTable(table); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/operations/posture", "/nodes", "/pots", "/decoys"} {
		operationsRequest(t, router, "GET", path, "", 503, nil)
	}
}

type checkSocket struct {
	potTestSocket
	request chan AgentEnvelope
}

func (s *checkSocket) WriteJSON(value any) error {
	s.request <- value.(AgentEnvelope)
	return nil
}

func TestNodeRecheckRequiresItsOwnHeartbeat(t *testing.T) {
	h, beat := operationsFixture(t)
	g := h.api.agents
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	socket := &checkSocket{request: make(chan AgentEnvelope, 2)}
	h.client.conn = socket
	router := operationsRouter(h.api, &AuthUser{ID: "operator", Role: "operator"})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, "POST", "/operations/nodes/"+h.nodeID+"/recheck", nil))
		done <- rec
	}()
	var command AgentEnvelope
	select {
	case command = <-socket.request:
	case <-ctx.Done():
		t.Fatal("no observation command")
	}
	if command.Type != "cmd.node.observe" || uuid.Validate(command.ID) != nil || string(command.Payload) != "{}" {
		t.Fatalf("invalid command: %+v", command)
	}
	for _, ref := range []string{"", uuid.NewString()} {
		beat["observation_ref"] = ref
		h.receive("heartbeat", beat)
		if h.client.check == nil {
			t.Fatal("unrelated heartbeat satisfied recheck")
		}
	}
	if _, err := g.observe(ctx, h.nodeID); !errors.Is(err, errCheckBusy) {
		t.Fatalf("parallel check: %v", err)
	}
	beat["observation_ref"] = command.ID
	beat["queued_events"], beat["delivery"] = 8100, protocol.DeliveryStatus{High: true, QueuedBytes: 1 << 20, Rate: 2}
	h.receive(protocol.ObservationReply, beat)
	rec := <-done
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "queue_high") || strings.Contains(rec.Body.String(), command.ID) {
		t.Fatalf("recheck lost current pressure: %d %s", rec.Code, rec.Body.String())
	}
	operationsRequest(t, router, "POST", "/operations/nodes/"+h.nodeID+"/recheck", "", 429, nil)
	var audit store.AuditLog
	if err := h.db.First(&audit).Error; err != nil || !strings.Contains(string(audit.Detail), "queue_high") {
		t.Fatalf("recheck audit missing: %v", err)
	}
}

func TestNodeRecheckUnavailableAndCancelled(t *testing.T) {
	for _, scenario := range []string{"cancel", "disconnect", "revoke", "timeout", "write"} {
		t.Run(scenario, func(t *testing.T) {
			h, beat := healthFixture(t)
			g := h.api.agents
			g.disconnectGrace = 0
			if _, err := g.observe(t.Context(), "missing"); !errors.Is(err, errNodeOffline) {
				t.Fatal(err)
			}
			if _, err := g.observe(t.Context(), h.nodeID); !errors.Is(err, errCheckUnsupported) {
				t.Fatal(err)
			}
			beat["capabilities"] = []string{protocol.ObservationCapability}
			h.receive("heartbeat", beat)
			if scenario == "write" {
				h.socket.beforeWrite = func() error { return errors.New("socket error") }
				if _, err := g.observe(t.Context(), h.nodeID); !errors.Is(err, errCheckFailed) || h.client.check != nil {
					t.Fatal(err)
				}
				return
			}
			socket := &checkSocket{request: make(chan AgentEnvelope, 2)}
			h.client.conn = socket
			wait := 2 * time.Second
			if scenario == "timeout" {
				wait = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), wait)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := g.observe(ctx, h.nodeID); done <- err }()
			select {
			case <-socket.request:
			case <-ctx.Done():
				t.Fatal("did not issue recheck")
			}
			want := errCheckFailed
			switch scenario {
			case "disconnect":
				g.connectionClosed(h.client)
			case "revoke":
				g.Revoke(h.nodeID)
			case "cancel":
				cancel()
				want = context.Canceled
			case "timeout":
				want = context.DeadlineExceeded
			}
			if err := <-done; !errors.Is(err, want) || h.client.check != nil {
				t.Fatalf("got %v want %v", err, want)
			}
		})
	}
}

func TestObservationCannotApplyTargetsOrCompleteUpgrade(t *testing.T) {
	h, beat := operationsFixture(t)
	if err := h.db.AutoMigrate(&store.UpgradeTask{}); err != nil {
		t.Fatal(err)
	}
	g := h.api.agents
	g.SetUpgradeManager(NewUpgradeManager(h.db, h.api.cfg, nil, g, h.api.hub))
	task := store.UpgradeTask{Base: store.NewBase(), NodeID: h.nodeID, RolloutID: "rollout", BuildID: "build",
		FromVersion: "1.0", TargetVersion: "2.0", Status: "restarting", Attempt: 1}
	if err := h.db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	beat["version"] = task.TargetVersion
	beat["upgrade"] = nodeUpgradeReport{TaskID: task.ID, RolloutID: task.RolloutID, TargetVersion: task.TargetVersion, Attempt: 1,
		Status: "healthy", BusinessReady: true, PotRevision: h.client.pots.revision, RuleDigest: h.client.rules.digest}
	old := h.checkHealth("healthy", "ok")
	commands := len(h.socket.sent)
	h.client.pots.retryAt = time.Time{}
	for i, reason := range []string{"ok", "pots_unverified"} {
		check := &nodeCheck{ctx: t.Context(), ref: uuid.NewString(), done: make(chan *nodeView, 1)}
		h.client.check = check
		beat["observation_ref"] = check.ref
		if i == 1 {
			beat["pots"] = []potObservation{}
		}
		h.receive("heartbeat", beat) // invalid mixed frame
		if h.client.check != check {
			t.Fatal("mixed frame completed a diagnostic request")
		}
		h.receive(protocol.ObservationReply, beat)
		select {
		case v := <-check.done:
			if v == nil || v.Health.Reason != reason || !v.LastHeartbeatAt.Equal(*old.LastHeartbeatAt) {
				t.Fatalf("invalid observation %+v", v)
			}
		default:
			t.Fatal("missing observation")
		}
		last := h.client.observedAt
		h.receive(protocol.ObservationReply, beat)
		if !last.Equal(h.client.observedAt) || len(h.socket.sent) != commands {
			t.Fatal("replayed a reply or issued a configuration change")
		}
		h.check(1, 1, "synced", "running")
		if err := h.db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "restarting" {
			t.Fatalf("observation advanced rollout: %v, %v", task.Status, err)
		}
	}
}

func TestNodeRecheckCancellationDoesNotWaitForSocketOrNodeLock(t *testing.T) {
	h, _ := operationsFixture(t)
	writing, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	h.socket.beforeWrite = func() error {
		close(writing)
		<-release
		close(returned)
		return errors.New("socket closed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	unlock := h.api.agents.lockNode(h.nodeID)
	defer unlock()
	defer close(release)
	done := make(chan error, 1)
	go func() { _, err := h.api.agents.observe(ctx, h.nodeID); done <- err }()
	select {
	case <-writing:
	case <-time.After(2 * time.Second):
		t.Fatal("observation blocked on the node lock")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-returned:
		t.Fatal("socket unexpectedly released")
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation blocked on a socket write")
	}
}

func TestOperationsDoesNotHideFailedStopsOrRemovals(t *testing.T) {
	for _, remove := range []bool{false, true} {
		h, _ := operationsFixture(t)
		if remove {
			h.request("DELETE", "/pots/"+h.potID, "", 200)
		} else {
			h.request("POST", "/pots/"+h.potID+"/stop", "", 200)
		}
		_, receipt := h.latest()
		receipt.Success, receipt.Error = false, "stop failed"
		receipt.Results = []protocol.PotResult{{PotID: h.potID, Status: "running", Error: receipt.Error}}
		h.receive("result", receipt)
		s, err := h.api.operationsSnapshot(t.Context())
		if err != nil || s.Coverage.Unverified != 1 || s.Coverage.NoTarget != 0 || s.nodes[0].Desired != 0 || (!remove && s.nodes[0].Running != 1) {
			t.Fatalf("remove=%v unexpected snapshot %+v: %v", remove, s, err)
		}
	}
}

func TestOperationsRecheckDetectsDriftAfterStop(t *testing.T) {
	h, beat := operationsFixture(t)
	h.request("POST", "/pots/"+h.potID+"/stop", "", 200)
	_, receipt := h.latest()
	h.receive("result", receipt)
	beat["pot_revision"], beat["pot_ref_id"] = receipt.Revision, receipt.RefID
	commands := len(h.socket.sent)
	for _, drift := range []bool{true, false} {
		check := &nodeCheck{ctx: t.Context(), ref: uuid.NewString(), done: make(chan *nodeView, 1)}
		h.client.check = check
		beat["observation_ref"] = check.ref
		want := "unverified"
		if !drift {
			beat["pots"] = []potObservation{}
			want = "stopped"
		}
		h.receive(protocol.ObservationReply, beat)
		s, err := h.api.operationsSnapshot(t.Context())
		if err != nil || len(s.nodes) != 1 || s.nodes[0].Coverage != want || len(h.socket.sent) != commands {
			t.Fatalf("drift=%v, want %s without control effects, got %+v: %v", drift, want, s, err)
		}
		h.check(2, 2, "synced", "stopped")
	}
}

func TestOperationsPotFiltersAgreeWithDashboard(t *testing.T) {
	h, _ := operationsFixture(t)
	other := store.Node{Base: store.NewBase(), Name: "other"}
	if err := h.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	for _, p := range []store.PotInstance{
		{Base: store.NewBase(), NodeID: other.ID, DesiredStatus: "running", ActualStatus: "running", ServiceCode: "http", Port: 8090},
		{Base: store.NewBase(), NodeID: h.nodeID, DesiredStatus: "stopped", ActualStatus: "running", ServiceCode: "http", Port: 8091},
		{Base: store.NewBase(), NodeID: h.nodeID, DesiredStatus: "running", ActualStatus: "pending", ServiceCode: "http", Port: 8092},
	} {
		if err := h.db.Create(&p).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := operationsRouter(h.api, &AuthUser{ID: "viewer", Role: "viewer"})
	router.GET("/summary", h.api.dashboardSummary)
	var summary struct {
		Running   int `json:"running_pots"`
		Unsettled int `json:"unsettled_pots"`
	}
	operationsRequest(t, router, "GET", "/summary", "", 200, &summary)
	if summary.Running != 3 || summary.Unsettled != 3 {
		t.Fatal(summary)
	}
	for query, want := range map[string]int{
		"actual_status=running": summary.Running, "unsettled=1": summary.Unsettled,
		"node_id=" + h.nodeID + "&unsettled=1&actual_status=running":                1,
		"node_id=" + h.nodeID + "&status=running&actual_status=running&unsettled=1": 0,
		"node_id=" + other.ID + "&unsettled=1&actual_status=running":                1,
		"status=running&actual_status=pending":                                      1,
	} {
		var page struct {
			Total int
			Items []store.PotInstance
		}
		operationsRequest(t, router, "GET", "/pots?"+query+"&page_size=1", "", 200, &page)
		if page.Total != want || len(page.Items) != min(want, 1) {
			t.Fatalf("%s got %d, want %d", query, page.Total, want)
		}
	}
	for _, invalid := range []string{"actual_status=wrong", "unsettled=2"} {
		operationsRequest(t, router, "GET", "/pots?"+invalid, "", 400, nil)
	}
}

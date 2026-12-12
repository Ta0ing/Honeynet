package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

// Use real command receipts, including the zero-revision empty rule set.
func healthFixture(t *testing.T) (*potHarness, gin.H) {
	t.Helper()
	h := newPotHarness(t)
	if err := h.api.agents.SendDetectionRules(h.nodeID); err != nil {
		t.Fatal(err)
	}
	r := h.client.rules
	h.receive("result", gin.H{"operation": "rules", "ref_id": r.refID, "success": true,
		"revision": r.revision, "rule_count": r.count, "digest": r.digest})
	h.send()
	_, p := h.latest()
	h.receive("result", p)
	return h, gin.H{"healthy": true, "rule_revision": r.revision, "rule_count": r.count,
		"pot_revision": p.Revision, "pot_ref_id": p.RefID, "pots": []potObservation{{ID: h.potID, Status: "running"}},
		"queued_events": 0, "delivery": protocol.DeliveryStatus{Rate: 2}}
}

func (h *potHarness) checkHealth(state, reason string) nodeView {
	h.Helper()
	var node store.Node
	if err := h.db.First(&node, "id = ?", h.nodeID).Error; err != nil {
		h.Fatal(err)
	}
	v := h.api.agents.nodeView(node, time.Now())
	if v.Health.State != state || v.Health.Reason != reason {
		h.Fatalf("health %+v, want %s/%s", v.Health, state, reason)
	}
	return v
}

func TestNodeHealthDeliveryAndRecovery(t *testing.T) {
	h, heartbeat := healthFixture(t)
	d := protocol.DeliveryStatus{Rate: 2, QueuedBytes: 2048, Rejected: 17}
	check := func(n int, state, reason string) {
		t.Helper()
		heartbeat["queued_events"], heartbeat["delivery"] = n, d
		h.receive("heartbeat", heartbeat)
		v := h.checkHealth(state, reason)
		if v.Status != "online" || v.QueuedEvents != n || v.Delivery == nil || *v.Delivery != d {
			t.Fatalf("status %s, queue %d, delivery %+v, want online/%d/%+v", v.Status, v.QueuedEvents, v.Delivery, n, d)
		}
	}
	check(1, "healthy", "ok") // historical rejections and small backlog
	d.High = true
	check(protocol.QueueHighEvents, "degraded", "queue_high")
	check(protocol.QueueLowEvents+1, "degraded", "queue_high")
	d.High = false
	d.Failures = 2
	check(1, "healthy", "ok")
	d.Failures = 3
	check(1, "degraded", "upload_failures")
	d.WriteFailed = true
	check(1, "unhealthy", "queue_write_failed")
	d = protocol.DeliveryStatus{Rate: 1}
	check(0, "healthy", "ok")

	heartbeat["healthy"] = false
	h.receive("heartbeat", heartbeat)
	if v := h.checkHealth("unhealthy", "agent_unhealthy"); v.Status != "degraded" {
		t.Fatalf("lost Agent's original status %s", v.Status)
	}
}

func TestQueueForecastExpiresBeforeHeartbeat(t *testing.T) {
	h, beat := operationsFixture(t)
	now := time.Now()
	h.client.trend = queueTrend{
		recent: queueSample{at: now.Add(-60 * time.Second), events: 5000, bytes: 1 << 20},
		last:   queueSample{at: now.Add(-30 * time.Second), events: 6500, bytes: 1 << 20},
	}
	beat["queued_events"] = 7500
	beat["delivery"] = protocol.DeliveryStatus{Rate: 2, QueuedBytes: 1 << 20}
	h.receive("heartbeat", beat)
	current := h.checkHealth("healthy", "ok")
	if current.Forecast == nil || current.ForecastExpired {
		t.Fatal("missing initial forecast")
	}
	deadline := current.Health.ObservedAt.Add(time.Duration(current.Forecast.Seconds) * time.Second)
	s, err := h.api.operationsSnapshot(t.Context())
	if err != nil || !s.ValidUntil.Equal(deadline) || s.Delivery.Approaching != 1 || s.Delivery.AwaitingSample != 0 {
		t.Fatalf("snapshot should expire with the forecast: %+v (%v)", s, err)
	}
	view := func(at time.Time) nodeView { return h.api.agents.nodeView(current.Node, at) }
	if before := view(deadline.Add(-time.Nanosecond)); before.Forecast == nil || before.ForecastExpired {
		t.Fatal("forecast was discarded early")
	}
	if at := view(deadline); at.Forecast != nil || !at.ForecastExpired || at.Delivery == nil || at.Delivery.High ||
		at.QueuedEvents != 7500 || at.statusMessage()["queue_forecast_expired"] != true {
		t.Fatalf("forecast expiry must preserve the measured queue: %+v", at.statusMessage())
	}
	if stale := view(*current.Health.ExpiresAt); stale.Forecast != nil || stale.ForecastExpired || stale.Delivery != nil {
		t.Fatal("stale heartbeat retained delivery evidence")
	}

	// Age the one stored observation without sleeping or generating a new sample.
	var obs nodeObservation
	if err := json.Unmarshal(current.HealthObservation, &obs); err != nil {
		t.Fatal(err)
	}
	obs.At = now.Add(-45 * time.Second).UTC()
	h.client.observedAt = obs.At
	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&current.Node).Update("health_observation", string(raw)).Error; err != nil {
		t.Fatal(err)
	}
	s, err = h.api.operationsSnapshot(t.Context())
	if err != nil || s.Delivery.Approaching != 0 || s.Delivery.AwaitingSample != 1 || s.Delivery.Attention != 1 ||
		s.Delivery.High != 0 || s.Delivery.Queued != 7500 || !s.nodes[0].ForecastExpired || !s.ValidUntil.Equal(obs.At.Add(nodeObservationTTL)) {
		t.Fatalf("expired forecast needs another sample: %+v (%v)", s, err)
	}
	beat["queued_events"], beat["delivery"] = 0, protocol.DeliveryStatus{Rate: 2}
	h.receive("heartbeat", beat)
	if v := h.checkHealth("healthy", "ok"); v.ForecastExpired || v.Forecast != nil {
		t.Fatal("fresh empty queue retained the old forecast")
	}
}

func TestNodeHealthPressureDoesNotDecideUpgrade(t *testing.T) {
	h, heartbeat := healthFixture(t)
	if err := h.db.AutoMigrate(&store.UpgradeTask{}); err != nil {
		t.Fatal(err)
	}
	h.api.agents.SetUpgradeManager(NewUpgradeManager(h.db, h.api.cfg, nil, h.api.agents, h.api.hub))
	task := store.UpgradeTask{
		Base: store.NewBase(), NodeID: h.nodeID, RolloutID: "rollout", BuildID: "build",
		FromVersion: "1.0.0", TargetVersion: "2.0.0", Status: "restarting", Attempt: 1,
	}
	if err := h.db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	report := nodeUpgradeReport{
		TaskID: task.ID, RolloutID: task.RolloutID, TargetVersion: task.TargetVersion, Attempt: task.Attempt,
		Status: "healthy", PotRevision: h.client.pots.revision, RuleDigest: h.client.rules.digest,
	}
	heartbeat["version"], heartbeat["upgrade"] = task.TargetVersion, &report
	heartbeat["queued_events"] = protocol.QueueHighEvents
	heartbeat["delivery"] = protocol.DeliveryStatus{High: true, QueuedBytes: 10 << 20, Rate: 1, Failures: 3}
	for _, want := range []string{"restarting", "succeeded"} {
		report.BusinessReady = want == "succeeded"
		h.receive("heartbeat", heartbeat)
		h.checkHealth("degraded", "queue_high")
		if err := h.db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != want {
			t.Fatalf("business_ready=%t: task=%s, want %s, err=%v", report.BusinessReady, task.Status, want, err)
		}
	}
}

func TestNodeHealthRejectsIncompleteObservations(t *testing.T) {
	h, heartbeat := healthFixture(t)
	for _, tc := range []struct {
		field string
		value any
	}{
		{"healthy", nil}, {"queued_events", nil}, {"queued_events", -1},
		{"queued_events", protocol.QueueCapacity + 1}, {"queued_events", 1},
		{"delivery", nil}, {"delivery", "malformed"}, {"delivery", gin.H{"rate": 2}},
		{"delivery", protocol.DeliveryStatus{Rate: 2, High: true}},
	} {
		h.receive("heartbeat", heartbeat)
		h.checkHealth("healthy", "ok")
		old := heartbeat[tc.field]
		heartbeat[tc.field] = tc.value
		h.receive("heartbeat", heartbeat)
		v := h.checkHealth("unknown", "incomplete_heartbeat")
		if tc.field != "healthy" && v.Delivery != nil {
			t.Fatalf("accepted invalid %s=%v: %+v", tc.field, tc.value, v.Delivery)
		}
		heartbeat[tc.field] = old
	}
	h.receive("heartbeat", gin.H{"healthy": true, "queued_events": 6})
	if v := h.checkHealth("unknown", "incomplete_heartbeat"); v.QueuedEvents != 6 || v.Delivery != nil {
		t.Fatal("legacy heartbeat lost its independent count or inherited delivery telemetry")
	}
}

func TestNodeHealthRequiresVerifiedTargets(t *testing.T) {
	h, heartbeat := healthFixture(t)
	for _, field := range []string{"rule_count", "rule_revision"} {
		value := heartbeat[field]
		delete(heartbeat, field)
		h.receive("heartbeat", heartbeat)
		h.checkHealth("unknown", "rules_unverified")
		heartbeat[field] = value
	}
	heartbeat["rule_count"] = 1
	h.receive("heartbeat", heartbeat)
	h.checkHealth("unknown", "rules_unverified")
	heartbeat["rule_count"] = 0
	h.receive("heartbeat", heartbeat)
	h.checkHealth("healthy", "ok")

	// Even a successful receipt cannot turn an earlier mismatched heartbeat
	// into evidence of live listeners for a new target.
	h.request("PUT", "/pots/"+h.potID, `{"config":{"title":"changed"}}`, 200)
	h.checkHealth("unknown", "pots_unverified")
	_, p := h.latest()
	h.receive("result", p)
	h.checkHealth("unknown", "pots_unverified")
	h.receive("heartbeat", heartbeat)
	h.checkHealth("unknown", "pots_unverified")
	heartbeat["pot_revision"], heartbeat["pot_ref_id"] = p.Revision, p.RefID
	h.receive("heartbeat", heartbeat)
	h.checkHealth("healthy", "ok")
	heartbeat["pots"] = []potObservation{{ID: h.potID, Status: "error"}}
	h.receive("heartbeat", heartbeat)
	h.checkHealth("unhealthy", "pots_error")
	heartbeat["pots"] = []potObservation{}
	h.receive("heartbeat", heartbeat)
	h.checkHealth("unknown", "pots_unverified")
	h.request("POST", "/pots/"+h.potID+"/start", "", 200)
	_, p = h.latest()
	p.Success, p.Error = false, "listener failed"
	h.receive("result", p)
	h.checkHealth("unhealthy", "pots_error")
}

func TestNodeHealthInvalidatesRuleReceipt(t *testing.T) {
	h, heartbeat := healthFixture(t)
	h.receive("heartbeat", heartbeat)
	h.checkHealth("healthy", "ok")
	if err := h.api.agents.SendDetectionRules(h.nodeID); err != nil {
		t.Fatal(err)
	}
	h.checkHealth("unknown", "rules_unverified")
	r := h.client.rules
	h.receive("result", gin.H{"operation": "rules", "ref_id": r.refID, "success": true,
		"revision": r.revision, "rule_count": r.count, "digest": r.digest})
	h.checkHealth("unknown", "rules_unverified")
	h.receive("heartbeat", heartbeat)
	v := h.checkHealth("healthy", "ok")
	v.DetectionRuleDigest = "old"
	if h.api.agents.nodeView(v.Node, time.Now()).Health.Reason != "rules_unverified" {
		t.Fatal("a different persisted digest was treated as current")
	}
	if err := h.api.agents.SendDetectionRules(h.nodeID); err != nil {
		t.Fatal(err)
	}
	h.receive("result", gin.H{"operation": "rules", "ref_id": h.client.rules.refID, "success": false, "error": "compile failed"})
	h.checkHealth("unhealthy", "rules_error")
}

func TestNodeHealthFencesClockAndSession(t *testing.T) {
	h, heartbeat := healthFixture(t)
	g := h.api.agents
	payload, err := json.Marshal(heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	frame := AgentEnvelope{Type: "heartbeat", TS: time.Now().Add(365 * 24 * time.Hour).Unix(), Payload: payload}
	g.receive(h.client, frame)
	v := h.checkHealth("healthy", "ok")
	start, end := v.Health.ObservedAt, v.Health.ExpiresAt
	if start == nil || end == nil || start.Before(before) || start.After(time.Now()) || end.Sub(*start) != 90*time.Second {
		t.Fatalf("non-server observation clock: %+v", v.Health)
	}
	for _, now := range []time.Time{start.Add(-time.Nanosecond), *end, end.Add(time.Hour)} {
		stale := g.nodeView(v.Node, now)
		if stale.Health.State != "unknown" || stale.Health.Reason != "stale_heartbeat" || stale.Delivery != nil {
			t.Fatalf("clock %v: %+v, delivery %+v", now, stale.Health, stale.Delivery)
		}
	}

	old := h.client
	g.connectionClosed(old)
	if disconnected := h.checkHealth("unknown", "offline"); disconnected.Status != "online" || disconnected.Delivery != nil {
		t.Fatal("disconnect grace retained live telemetry or dropped presence early")
	}
	fresh := &agentConnection{nodeID: h.nodeID, conn: &potTestSocket{}, handshaking: true}
	if err := g.openSession(fresh, ""); err != nil {
		t.Fatal(err)
	}
	g.receive(old, frame)
	g.connectionClosed(old)
	waiting := h.checkHealth("unknown", "no_heartbeat")
	if waiting.Health.ObservedAt != nil || waiting.Delivery != nil || g.nodeView(v.Node, time.Now()).Health.State != "unknown" {
		t.Fatal("new handshake inherited old health")
	}
	h.client = fresh
	heartbeat["healthy"] = false
	h.receive("heartbeat", heartbeat)
	h.checkHealth("unknown", "pots_unverified")
}

func TestNodeHealthLegacyHTTPDoesNotRenewTelemetry(t *testing.T) {
	h, heartbeat := healthFixture(t)
	h.receive("heartbeat", heartbeat)
	active := h.checkHealth("healthy", "ok")
	h.router.POST("/heartbeat", func(c *gin.Context) {
		c.Set("agent.node", active.Node)
		h.api.agentHeartbeat(c)
	})
	send := func() {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/heartbeat", strings.NewReader(`{"healthy":false,"version":"legacy"}`))
		h.router.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("legacy heartbeat: %d %s", rec.Code, rec.Body.String())
		}
	}
	send()
	if v := h.checkHealth("healthy", "ok"); !v.Health.ObservedAt.Equal(*active.Health.ObservedAt) || v.Version == "legacy" {
		t.Fatal("legacy heartbeat overwrote a live WebSocket")
	}
	h.api.agents.disconnectGrace = 0
	h.api.agents.connectionClosed(h.client)
	send()
	if v := h.checkHealth("unknown", "no_heartbeat"); v.Status != "degraded" || v.Version != "legacy" || v.Delivery != nil {
		t.Fatal("legacy-only heartbeat reused WebSocket health or lost presence")
	}
}

func TestNodeHealthAPIAndNotificationUseSameObservation(t *testing.T) {
	h, heartbeat := healthFixture(t)
	if err := h.db.AutoMigrate(&store.NodeSenseConfig{}, &store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	h.router.GET("/nodes", h.api.listNodes)
	h.router.GET("/nodes/:id", h.api.getNode)
	messages := make(chan []byte, 4)
	h.api.hub.clients[&wsClient{send: messages}] = struct{}{}
	d := protocol.DeliveryStatus{Rate: 1, High: true, QueuedBytes: protocol.QueueHighBytes}
	heartbeat["queued_events"], heartbeat["delivery"] = 7, d
	h.receive("heartbeat", heartbeat)
	current := h.checkHealth("degraded", "queue_high")
	check := func(v nodeView) {
		t.Helper()
		if v.ID != h.nodeID || v.Status != "online" || v.QueuedEvents != 7 || v.Delivery == nil || *v.Delivery != d ||
			v.Health.State != "degraded" || v.Health.Reason != "queue_high" ||
			v.Health.ObservedAt == nil || !v.Health.ObservedAt.Equal(*current.Health.ObservedAt) ||
			v.Health.ExpiresAt == nil || !v.Health.ExpiresAt.Equal(*current.Health.ExpiresAt) {
			t.Fatalf("inconsistent node view: %s/%d/%+v/%+v", v.ID, v.QueuedEvents, v.Delivery, v.Health)
		}
	}
	notification := func() nodeView {
		t.Helper()
		var m struct {
			Type    string   `json:"type"`
			Payload nodeView `json:"payload"`
		}
		select {
		case data := <-messages:
			if err := json.Unmarshal(data, &m); err != nil || m.Type != "node.status" {
				t.Fatalf("unexpected notification %s (%v)", data, err)
			}
		default:
			t.Fatal("missing status notification")
		}
		return m.Payload
	}
	check(notification())
	for _, path := range []string{"/nodes", "/nodes/" + h.nodeID} {
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		var result struct {
			Data struct {
				ServerTime time.Time  `json:"server_time"`
				Items      []nodeView `json:"items"`
				Node       nodeView   `json:"node"`
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != 200 ||
			strings.Contains(rec.Body.String(), "health_observation") || result.Data.ServerTime.Before(*current.Health.ObservedAt) {
			t.Fatalf("%s: unexpected response %d %s (%v)", path, rec.Code, rec.Body.String(), err)
		}
		if path == "/nodes" {
			if len(result.Data.Items) != 1 {
				t.Fatal("missing node")
			}
			check(result.Data.Items[0])
		} else {
			check(result.Data.Node)
		}
	}
	h.api.agents.connectionClosed(h.client)
	if v := notification(); v.Status != "online" || v.Health.State != "unknown" || v.Health.Reason != "offline" || v.Delivery != nil || v.QueuedEvents != 0 {
		t.Fatal("grace notification reused the previous delivery status")
	}
}

func TestNodeHealthFailedWriteCannotReusePreviousObservation(t *testing.T) {
	h, heartbeat := healthFixture(t)
	h.receive("heartbeat", heartbeat)
	h.checkHealth("healthy", "ok")
	if err := h.db.Exec(`CREATE TRIGGER fail_heartbeat BEFORE UPDATE OF health_observation ON nodes
		BEGIN SELECT RAISE(ABORT, 'observation unavailable'); END`).Error; err != nil {
		t.Fatal(err)
	}
	heartbeat["healthy"] = false
	h.receive("heartbeat", heartbeat)
	h.checkHealth("unknown", "no_heartbeat")
}

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

func TestPiInteractionActivity(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	api := &API{db: db}
	checkPiInteractionActivity(t, api)
	bad := []store.AttackEvent{
		{EventID: store.NewBase().ID, Timestamp: time.Now().UTC().Add(-time.Minute),
			EventType: protocol.AIDefenseCapability, Service: "http", Payload: []byte("invalid")},
		{EventID: store.NewBase().ID, Timestamp: time.Now().UTC().Add(-time.Minute),
			EventType: protocol.AITerminalCapability, Service: "ssh", SessionID: strings.Repeat("a", 32), Payload: []byte("invalid")},
		{EventID: store.NewBase().ID, Timestamp: time.Now().UTC().Add(-time.Minute),
			EventType: protocol.AITerminalCapability, Service: "ssh",
			Payload: []byte(`{"interaction_id":"","stage":"terminal","intent":"overview","source":"model","reason":"ok"}`)},
	}
	if err := db.Create(&bad).Error; err != nil {
		t.Fatal(err)
	}
	if got := api.piActivity(t.Context(), time.Now()); got == nil || got.Terminal != (analytics.InteractionCounts{Unknown: 2}) ||
		got.Probes != (analytics.ProbeCounts{Unknown: 1}) {
		t.Fatalf("malformed event misclassified: %+v", got)
	}
}

// Shared by the isolated SQLite, MySQL and ClickHouse fixtures.
func checkPiInteractionActivity(t *testing.T, api *API) {
	t.Helper()
	to := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Second).Add(456 * time.Millisecond)
	from := to.Add(-24 * time.Hour)
	const web, chat, terminal = protocol.AIInteractionCapability, protocol.AIChatCapability, protocol.AITerminalCapability
	const id = "1234567890abcdef1234567890abcdef"
	var events []store.AttackEvent
	add := func(at time.Time, service, kind, stage string, intent any, source, reason string) *store.AttackEvent {
		fields := map[string]any{"interaction_id": id, "step": 2, "turn": 2, "page": 1,
			"stage": stage, "source": source, "reason": reason}
		if intent != "" {
			fields["intent"] = intent
		}
		if kind != web { // Legacy web pages have neither intent nor status.
			fields["status"] = "healthy"
		}
		payload, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, store.AttackEvent{EventID: store.NewBase().ID, Timestamp: at, NodeID: store.NewBase().ID,
			PotID: store.NewBase().ID, SessionID: id, EventType: kind, Service: service, Payload: payload, SrcIP: "192.0.2.45"})
		return &events[len(events)-1]
	}
	add(from.Add(-time.Millisecond), "http", chat, "chat", "status", "model", "ok")
	add(to.Add(time.Millisecond), "ssh", terminal, "terminal", "details", "model", "ok")
	add(from, "http", web, "overview", "", "model", "ok")
	add(to, "https", web, "details", nil, "model", "ok")
	add(to, "https", web, "history", "", "fallback", "busy")
	add(from, "http", chat, "chat", "details", "fallback", "timeout")
	add(to, "https", chat, "chat", "history", "fallback", "unconfigured")
	add(to, "https", chat, "chat", "total", "model", "ok")
	add(to, "http", chat, "chat", "status", "model", "ok")
	for _, intent := range []string{"welcome", "help", "unknown"} {
		add(to, "https", chat, "chat", intent, "local", "fixed")
	}
	for _, intent := range []string{"help", "identity", "location", "list", "navigate", "unsupported", "exit"} {
		add(to, "ssh", terminal, "terminal", intent, "local", "fixed")
	}
	add(to, "telnet", terminal, "terminal", "overview", "model", "ok")
	add(to, "telnet", terminal, "terminal", "history", "fallback", "budget")
	add(to, "ssh", terminal, "terminal", "details", "fallback", "unconfigured")
	for _, event := range events {
		if _, key := projectInteraction(event); key != event.SessionID {
			t.Fatalf("activity fixture rejected at ingestion: %s", event.EventType)
		}
	}

	// Corrupt evidence must remain unknown even if it retained a session
	// index. A rejected step without that index is also unverified.
	add(to, "http", web, "overview", "private-intent", "model", "ok")
	add(to, "http", web, "overview", 1, "model", "ok")
	add(to, "http", web, "details", "", "local", "fixed")
	add(to, "http", web, "history", "", "model", "ok").SessionID = ""
	add(to, "http", web, "history", "", "fallback", "busy").SessionID = strings.ToUpper(id)
	add(to, "http", chat, "chat", "status", "private-source", "ok")
	add(to, "http", chat, "chat", "status", "MODEL", "ok")
	add(to, "http", chat, "chat", "welcome", "model", "ok")
	add(to, "http", chat, "chat", "unknown", "fallback", "unconfigured")
	add(to, "http", chat, "chat", "status", "local", "fixed")
	add(to, "http", chat, "chat", "overview", "model", "ok")
	add(to, "http", chat, "chat", "", "model", "ok")
	add(to, "HTTP", chat, "chat", "help", "local", "fixed")
	add(to, "http", terminal, "terminal", "overview", "model", "ok")
	add(to, "ssh", terminal, "chat", "overview", "model", "ok")
	add(to, "ssh", terminal, "terminal", "overview", "model", "private-reason")
	add(to, "ssh", terminal, "terminal", "unsupported", "model", "ok")
	add(to, "ssh", terminal, "terminal", "help", "fallback", "timeout")
	add(to, "ssh", terminal, "terminal", "details", "local", "fixed")
	add(to, "ssh", terminal, "terminal", "private-intent", "local", "fixed")
	add(to, "ssh", terminal, "terminal", "status", "model", "ok")
	// Ordinary events and case variants are not responses.
	add(to, "http", "web.request", "chat", "status", "model", "ok").RawPacket = "private-packet"
	add(to, "http", strings.ToUpper(chat), "chat", "status", "model", "ok")

	// A defense action can predate the very first page, including on a
	// template listener. Never use reported pattern text for classification.
	probe := func(at time.Time, service, action string, hits, threshold, window, retry any) {
		fields := map[string]any{"action": action, "hits": hits, "threshold": threshold, "window_seconds": window,
			"pattern": "private-pattern", "signals": []string{"model_endpoint"}}
		if retry != nil {
			fields["retry_after_seconds"] = retry
		}
		payload, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, store.AttackEvent{EventID: store.NewBase().ID, Timestamp: at, NodeID: store.NewBase().ID,
			PotID: store.NewBase().ID, EventType: protocol.AIDefenseCapability, Service: service, Payload: payload, SrcIP: "192.0.2.45"})
	}
	probe(from.Add(-time.Millisecond), "http", "observe", 1, 3, 30, 0)
	probe(to.Add(time.Millisecond), "https", "rate_limit", 3, 3, 30, 1)
	probe(from, "http", "observe", 1, 3, 30, 0)
	probe(to, "web-template", "observe", 2, 3, 30, 0)
	probe(to, "https", "rate_limit", 3, 3, 30, 1)
	probe(to, "tomcat", "rate_limit", 3, 3, 30, 30)
	invalidStart := len(events)
	add(to, "http", protocol.AIDefenseCapability, "chat", "status", "model", "ok")
	probe(to, "ssh", "observe", 1, 3, 30, 0)
	probe(to, "HTTP", "observe", 1, 3, 30, 0)
	probe(to, "http", "OBSERVE", 1, 3, 30, 0)
	probe(to, "http", "observe", 1, 4, 30, 0)
	probe(to, "http", "observe", 1, 3, 29, 0)
	probe(to, "http", "observe", 1, 3, 30, 1)
	probe(to, "http", "observe", 1, 3, 30, nil)
	probe(to, "http", "observe", true, 3, 30, 0)
	probe(to, "http", "observe", "2", 3, 30, 0)
	probe(to, "http", "observe", 3, 3, 30, 0)
	probe(to, "http", "rate_limit", 2, 3, 30, 1)
	probe(to, "http", "rate_limit", 3, 3, 30, 0)
	probe(to, "http", "rate_limit", 3, 3, 30, 31)
	probe(to, "http", "rate_limit", 3, 3, 30, 1.5)
	if api.analytics != nil {
		var rows []analytics.Event
		for _, event := range events {
			rows = append(rows, analytics.FromAttackEvent(event))
		}
		if err := api.analytics.InsertEvents(t.Context(), rows); err != nil {
			t.Fatal(err)
		}
	} else if err := api.db.Create(&events).Error; err != nil {
		t.Fatal(err)
	}
	want := analytics.InteractionActivity{
		Web:      analytics.InteractionCounts{Model: 2, Fallback: 1, Unknown: 5},
		Chat:     analytics.InteractionCounts{Model: 2, Fallback: 2, Unconfigured: 1, Local: 3, Unknown: 8},
		Terminal: analytics.InteractionCounts{Model: 1, Fallback: 2, Unconfigured: 1, Local: 7, Unknown: 8},
		Probes:   analytics.ProbeCounts{Observed: 2, Limited: 2, Unknown: int64(len(events) - invalidStart)},
	}
	if got := api.piActivity(t.Context(), to); got == nil || *got != want {
		t.Fatalf("wrong time window or classification: got %+v, want %+v", got, want)
	}
}

type piActivityStore struct {
	analytics.Store
	calls int
	fail  bool
}

func (s *piActivityStore) InteractionActivity(ctx context.Context, from, to time.Time) (analytics.InteractionActivity, error) {
	s.calls++
	if _, ok := ctx.Deadline(); !ok || to.Sub(from) != 24*time.Hour || s.fail {
		return analytics.InteractionActivity{}, errors.New("private-error")
	}
	return analytics.InteractionActivity{
		Chat:   analytics.InteractionCounts{Model: int64(s.calls)},
		Probes: analytics.ProbeCounts{Observed: int64(s.calls), Limited: 1, Unknown: 2},
	}, nil
}

func TestPiInteractionReview(t *testing.T) {
	h, beat := operationsFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.db.AutoMigrate(&store.CoverageScope{}, &store.OperationFollowup{}, &store.User{}, &store.AttackEvent{}))
	owner := store.User{Base: store.NewBase(), Username: "pi-staff", Role: "operator", Enabled: true, PasswordHash: "unused"}
	must(h.db.Create(&owner).Error)
	user := AuthUser{ID: owner.ID, Role: owner.Role}
	router := operationsRouter(h.api, &user)
	reader := &piActivityStore{}
	h.api.analytics = reader
	private := func(body string) {
		t.Helper()
		for _, secret := range []string{h.potID, h.nodeID, "private-", "ai_chat", "ai_terminal", "ai_defense", "interaction_id", "decoy.model.", testPiSecret} {
			if strings.Contains(body, secret) {
				t.Errorf("private data %q disclosed", secret)
			}
		}
	}
	withoutReview := func(body string) {
		t.Helper()
		private(body)
		for _, key := range []string{"activity", "fallback", "probes", "model_config", "蜜罐专用模型"} {
			if strings.Contains(body, key) {
				t.Errorf("local interaction data %q disclosed outside the report", key)
			}
		}
	}
	post := func(path, body string, code int, out any) string {
		t.Helper()
		response := operationsRequest(t, router, "POST", path, body, code, out)
		private(response)
		return response
	}
	type report struct {
		RunID        string `json:"run_id"`
		Interactions *piInteractionCoverage
	}
	const pi = "/operations/pi/"
	const objective = `{"objective":"coverage"}`
	snapshot := func() report {
		t.Helper()
		var local report
		post(pi+"snapshot", objective, 200, &local)
		return local
	}
	follow := func(id string, code int, result any) {
		t.Helper()
		post(followupPath, fmt.Sprintf(`{"topic":"interaction","run_id":%q}`, id), code, result)
	}
	caps := []string{protocol.ObservationCapability, protocol.PotReceiptCapability, "pot.http", protocol.AIDefenseCapability, protocol.AIInteractionCapability}
	beat["capabilities"] = append(caps, protocol.AIChatCapability, protocol.DecoyModelConfigured)
	h.receive("heartbeat", beat)
	off := snapshot()
	if off.Interactions != nil || reader.calls != 0 {
		t.Fatal("default-off deployment generated a review or queried events")
	}
	follow(off.RunID, 410, nil)
	follow("", 400, nil)

	h.request("PUT", "/pots/"+h.potID, `{"config":{"title":"private-title","ai_defense":true,"ai_interaction":true,"ai_chat":true}}`, 200)
	_, receipt := h.latest()
	h.receive("result", receipt)
	if w := snapshot().Interactions; w == nil || w.Chat != (piDeployment{Configured: 1}) || w.Web.Applied != 0 ||
		w.ModelConfig != (piModelConfig{Configured: 1}) {
		t.Fatalf("model configuration and deployment receipt conflated: %+v", w)
	}
	beat["pot_revision"], beat["pot_ref_id"], beat["capabilities"] = receipt.Revision, receipt.RefID, caps
	h.receive("heartbeat", beat)
	if w := snapshot().Interactions; w.Web.Applied != 1 || w.Chat.Applied != 0 || w.Activity.Chat.Model != 2 ||
		w.ModelConfig != (piModelConfig{Unverified: 1}) ||
		w.Activity.Probes != (analytics.ProbeCounts{Observed: 2, Limited: 1, Unknown: 2}) {
		t.Fatalf("missing independent chat capability %+v", w)
	}
	reader.fail = true
	beat["capabilities"] = append(caps, protocol.DecoyModelInvalid)
	h.receive("heartbeat", beat)
	if w := snapshot().Interactions; w == nil || w.Activity != nil || w.Web.Applied != 1 || w.ModelConfig != (piModelConfig{Invalid: 1}) {
		t.Fatalf("outage looked like no events or lost deployment %+v", w)
	}
	reader.fail = false
	h.api.analytics = struct{ analytics.Store }{}
	if w := snapshot().Interactions; w.Activity != nil {
		t.Fatal("unsupported projection fell back to stale SQL history")
	}
	h.api.analytics = reader
	post(pi+"snapshot", `{"objective":"delivery"}`, 200, nil)
	if reader.calls != 3 {
		t.Fatal("delivery loaded interaction evidence")
	}
	model := localPiModel(t, h.api, func(n int, body string) string {
		withoutReview(body)
		if strings.Contains(body, "交互") {
			t.Error("interaction data reached model")
		}
		if n == 1 {
			return `{"topics":["coverage"]}`
		}
		return `{"priority":["coverage"]}`
	})
	var plan report
	post(pi+"plan", objective, 200, &plan)
	follow(plan.RunID, 410, nil)
	run := pi + "runs/" + plan.RunID + "/"
	var proof piReceipt
	withoutReview(operationsRequest(t, router, "GET", run+"evidence/coverage", "", 200, &proof))
	body, _ := json.Marshal(map[string]any{"evidence": []piReceipt{proof}})
	beat["capabilities"] = append(caps, protocol.AIChatCapability, protocol.DecoyModelUnconfigured)
	h.receive("heartbeat", beat)
	var result report
	post(run+"summary", string(body), 200, &result)
	if w := result.Interactions; w.Chat.Applied != 0 || w.Activity.Chat.Model != 4 || w.Activity.Probes.Observed != 4 ||
		w.ModelConfig != (piModelConfig{Invalid: 1}) {
		t.Fatal("frozen result replaced by a newer sample")
	}
	user.ID = store.NewBase().ID
	follow(plan.RunID, 410, nil)
	user.ID = owner.ID
	var record struct {
		ID       string
		Baseline []piMetric
	}
	follow(plan.RunID, 201, &record)
	if reader.calls != 4 || len(record.Baseline) != 8 || record.Baseline[2].Value != 1 || record.Baseline[3].Value != 4 {
		t.Fatal("review did not use the frozen counters")
	}
	follow(plan.RunID, 409, nil)
	path := followupPath + "/" + record.ID
	post(path+"/finish", `{"checks":0,"outcome":"verified"}`, 400, nil)
	post(path+"/check", "", 200, nil)
	read := func(change string) {
		t.Helper()
		body := operationsRequest(t, router, "GET", followupPath+"?include_interaction=1", "", 200, nil)
		private(body)
		if !strings.Contains(body, `"change":"`+change+`"`) {
			t.Fatalf("expected %s: %s", change, body)
		}
	}
	read("decreased") // More model events do not cancel a deployment improvement.
	must(h.db.Model(&store.PotInstance{}).Where("id = ?", h.potID).Update("config", `{"ai_defense":true,"ai_interaction":true}`).Error)
	must(h.api.checkDueFollowups(t.Context(), time.Now().Add(10*time.Minute)))
	read("scope_changed")
	post(path+"/finish", `{"checks":1,"outcome":"verified"}`, 409, nil)
	post(path+"/finish", `{"checks":2,"outcome":"verified"}`, 200, nil)
	follow(plan.RunID, 410, nil)
	var logs []store.AuditLog
	must(h.db.Find(&logs).Error)
	for _, log := range logs {
		withoutReview(string(log.Detail))
	}
	if model.Load() != 2 || reader.calls != 6 {
		t.Fatalf("unexpected model calls %d or analytical reads %d", model.Load(), reader.calls)
	}
}

func TestPiTerminalLocalReviewWithoutInventory(t *testing.T) {
	h, beat := operationsFixture(t)
	if err := h.db.AutoMigrate(&store.AttackEvent{}, &store.OperationFollowup{}); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Create(&store.PotService{Code: "ssh", Name: "SSH", DefaultPort: 22}).Error; err != nil {
		t.Fatal(err)
	}
	caps := []string{protocol.PotReceiptCapability, protocol.ObservationCapability, "pot.http", "pot.ssh"}
	beat["capabilities"] = append(caps, protocol.AITerminalCapability, protocol.DecoyModelUnconfigured)
	h.receive("heartbeat", beat)
	h.request("POST", "/pots", fmt.Sprintf(`{"node_id":%q,"service_code":"ssh","name":"private-ssh","port":8222,"desired_status":"running","config":{"ai_terminal":true}}`, h.nodeID), 201)
	cmd, receipt := h.latest()
	h.receive("result", receipt)
	var pots []potObservation
	for _, p := range cmd.Pots {
		pots = append(pots, potObservation{ID: p.ID, Status: "running"})
	}
	beat["pot_revision"], beat["pot_ref_id"], beat["pots"] = receipt.Revision, receipt.RefID, pots
	h.receive("heartbeat", beat)
	router := operationsRouter(h.api, &AuthUser{ID: "operator", Role: "operator"})
	var report struct {
		RunID        string `json:"run_id"`
		Interactions *piInteractionCoverage
	}
	body := operationsRequest(t, router, "POST", "/operations/pi/snapshot", `{"objective":"shift"}`, 200, &report)
	if w := report.Interactions; w == nil || w.Terminal != (piDeployment{Configured: 1, Applied: 1}) ||
		w.ModelConfig != (piModelConfig{Unconfigured: 1}) ||
		w.Activity == nil || *w.Activity != (analytics.InteractionActivity{}) || strings.Contains(body, "private-") || strings.Contains(body, `"probes"`) {
		t.Fatalf("missing local terminal review: %s", body)
	}
	var follow struct{ ID, Source string }
	operationsRequest(t, router, "POST", followupPath, `{"topic":"interaction","run_id":"`+report.RunID+`"}`, 201, &follow)
	if follow.Source != "snapshot" {
		t.Fatal("incorrect source for local review")
	}
	beat["capabilities"] = caps
	h.receive("heartbeat", beat)
	operationsRequest(t, router, "POST", followupPath+"/"+follow.ID+"/check", "", 200, nil)
	body = operationsRequest(t, router, "GET", followupPath+"?include_interaction=1", "", 200, nil)
	if !strings.Contains(body, `"change":"increased"`) || !strings.Contains(body, `"label":"模拟终端待核实","value":1`) {
		t.Fatalf("lost terminal capability missed by review: %s", body)
	}
}

package httpapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func TestPiWebCoverageRequiresCurrentEvidence(t *testing.T) {
	h, beat := operationsFixture(t)
	if err := h.db.AutoMigrate(&store.CoverageScope{}); err != nil {
		t.Fatal(err)
	}
	router := operationsRouter(h.api, &AuthUser{ID: "operator", Role: "operator"})
	const base = "/operations/pi/"
	const objective = `{"objective":"coverage"}`
	private := func(body string) {
		t.Helper()
		for _, value := range []string{h.nodeID, h.potID, "private-", "192.0.2.17", "ai_interaction", "ai_defense", testPiSecret} {
			if strings.Contains(body, value) {
				t.Errorf("unexpected private data %q in briefing", value)
			}
		}
	}
	check := func(metrics []piMetric, running, defense, interaction int64) {
		t.Helper()
		got := map[string]int64{}
		for _, m := range metrics {
			got[m.Label] = m.Value
		}
		for label, want := range map[string]int64{
			"运行已核实 Web 蜜罐": running,
			"AI 探测防护已配置":   1, "AI 探测防护已生效": defense, "AI 探测防护待核实": 1 - defense,
			"动态业务交互已配置": 1, "动态业务交互已生效": interaction, "动态业务交互待核实": 1 - interaction,
		} {
			if value, ok := got[label]; !ok || value != want {
				t.Fatalf("%q should be %d in %+v", label, want, got)
			}
		}
	}
	snapshot := func(running, defense, interaction int64) {
		t.Helper()
		var report struct {
			Records         []struct{ Metrics []piMetric }
			Recommendations []struct{ Topic string }
		}
		private(operationsRequest(t, router, "POST", base+"snapshot", objective, 200, &report))
		if len(report.Records) != 1 || len(report.Recommendations) != int(1-running) {
			t.Fatalf("unexpected coverage report: %+v", report)
		}
		check(report.Records[0].Metrics, running, defense, interaction)
	}

	baseCaps := []string{protocol.ObservationCapability, protocol.PotReceiptCapability, "pot.http"}
	beat["capabilities"] = append(baseCaps, protocol.AIDefenseCapability, protocol.AIInteractionCapability)
	h.receive("heartbeat", beat)
	h.request("PUT", "/pots/"+h.potID, `{"config":{"bind":"192.0.2.17","title":"private-template","ai_defense":true,"ai_interaction":true}}`, 200)
	_, receipt := h.latest()
	snapshot(0, 0, 0)
	h.receive("result", receipt)
	snapshot(0, 0, 0) // The old listener heartbeat predates this receipt.
	beat["pot_revision"], beat["pot_ref_id"] = receipt.Revision, receipt.RefID
	h.receive("heartbeat", beat)
	snapshot(1, 1, 1)

	// A model run keeps the same frozen local evidence as the snapshot, but
	// does not send deployment choices to the model, even with raw data enabled.
	calls := localPiModel(t, h.api, func(n int, body string) string {
		private(body)
		if strings.Contains(body, "动态业务交互") || strings.Contains(body, "AI 探测防护") || strings.Contains(body, "Web 蜜罐") {
			t.Error("console-only metrics reached model")
		}
		if n == 1 {
			return `{"topics":["coverage"]}`
		}
		if !strings.Contains(body, "运行已核实节点") {
			t.Error("missing coverage evidence")
		}
		return `{"priority":["coverage"]}`
	})
	var plan struct {
		ID string `json:"run_id"`
	}
	operationsRequest(t, router, "POST", base+"plan", objective, 200, &plan)
	beat["capabilities"] = append(baseCaps, protocol.AIDefenseCapability)
	h.receive("heartbeat", beat)
	snapshot(1, 1, 0)
	beat["capabilities"] = append(baseCaps, protocol.AIInteractionCapability)
	h.receive("heartbeat", beat)
	snapshot(1, 0, 0)
	h.api.agents.connectionClosed(h.client)
	snapshot(0, 0, 0)

	run := base + "runs/" + plan.ID + "/"
	var record struct {
		piReceipt
		Metrics []piMetric
	}
	private(operationsRequest(t, router, "GET", run+"evidence/coverage", "", 200, &record))
	check(record.Metrics, 1, 1, 1)
	proof, _ := json.Marshal(map[string]any{"evidence": []piReceipt{record.piReceipt}})
	body := operationsRequest(t, router, "POST", run+"summary", string(proof), 200, nil)
	if calls.Load() != 2 || !strings.Contains(body, `"recommendations":[]`) {
		t.Fatal("unexpected inference count or recommendation", body)
	}
}

func TestPiWebCoverageStrictFlagsAndTargets(t *testing.T) {
	h, _ := operationsFixture(t)
	nodes := []nodePosture{{ID: h.nodeID, Coverage: "confirmed", webDefense: true, webInteraction: true}}
	const enabled = `{"ai_defense":true,"ai_interaction":true}`
	for _, tc := range []struct {
		service, config, desired, actual string
		running, defense, interaction    int
	}{
		{"http", enabled, "running", "running", 1, 1, 1},
		{"https", enabled, "running", "running", 1, 1, 1},
		{"web-template", enabled, "running", "running", 1, 1, 0},
		{"wordpress", enabled, "running", "running", 1, 1, 0},
		{"ssh", enabled, "running", "running", 0, 0, 0},
		{"http", `{"ai_defense":true,"ai_interaction":"true"}`, "running", "running", 1, 1, 0},
		{"http", `{"ai_defense":true,"ai_interaction":1}`, "running", "running", 1, 1, 0},
		{"http", `{"ai_defense":false,"ai_interaction":true}`, "running", "running", 1, 0, 0},
		{"http", `{"ai_defense":"true","ai_interaction":true}`, "running", "running", 1, 0, 0},
		{"http", `{"ai_interaction":true}`, "running", "running", 1, 0, 0},
		{"http", `{"ai_defense":[true]}`, "running", "running", 1, 0, 0},
		{"http", `invalid`, "running", "running", 1, 0, 0},
		{"http", enabled, "running", "pending", 0, 1, 1},
		{"http", enabled, "stopped", "running", 0, 0, 0},
		{"http", enabled, "stopped", "stopped", 0, 0, 0},
	} {
		if err := h.db.Model(&store.PotInstance{}).Where("id = ?", h.potID).Updates(map[string]any{
			"service_code": tc.service, "config": tc.config, "desired_status": tc.desired, "actual_status": tc.actual,
		}).Error; err != nil {
			t.Fatal(err)
		}
		var web piInteractionCoverage
		if _, err := matchScopeAddresses(h.db, nodes, nil, &web); err != nil {
			t.Fatal(err)
		}
		if web.running != tc.running || web.defense.Configured != tc.defense || web.Web.Configured != tc.interaction ||
			web.defense.Applied != tc.running*tc.defense || web.Web.Applied != tc.running*tc.interaction {
			t.Fatalf("unexpected deployment evidence %+v for %+v", web, tc)
		}
	}
}

func TestPiWebCoverageReusesListenerScan(t *testing.T) {
	h, _ := operationsFixture(t)
	if err := h.db.AutoMigrate(&store.CoverageScope{}); err != nil {
		t.Fatal(err)
	}
	var pots, web int
	if err := h.db.Callback().Row().Before("gorm:row").Register("test:web-evidence", func(tx *gorm.DB) {
		if tx.Statement.Table == "pot_instances" {
			pots++
			if strings.Contains(strings.Join(tx.Statement.Selects, ","), "$.ai_interaction") {
				web++
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.briefingSnapshot(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if pots != 2 || web != 0 {
		t.Fatalf("expected ordinary aggregate + listener scan for follow-ups, got %d reads (%d with flags)", pots, web)
	}
	router := operationsRouter(h.api, &AuthUser{ID: "operator", Role: "operator"})
	pots = 0
	operationsRequest(t, router, "POST", "/operations/pi/snapshot", `{"objective":"coverage"}`, 200, nil)
	if pots != 2 || web != 1 {
		t.Fatalf("expected one aggregate and one combined listener scan, got %d reads (%d with flags)", pots, web)
	}
	body := operationsRequest(t, router, "POST", "/operations/pi/snapshot", `{"objective":"delivery"}`, 200, nil)
	if pots != 3 || web != 1 || strings.Contains(body, "Web 蜜罐") {
		t.Fatal("delivery snapshot requested deployment evidence")
	}
}

func TestPiInteractionOptInFlagsAndIndependentCapabilities(t *testing.T) {
	h, _ := operationsFixture(t)
	all := nodePosture{ID: h.nodeID, Coverage: "confirmed", webDefense: true, webInteraction: true, webChat: true, aiTerminal: true}
	noChat, noTerminal, noWeb := all, all, all
	noChat.webChat = false
	noTerminal.aiTerminal = false
	noWeb.webInteraction = false
	const chat = `{"ai_defense":true,"ai_interaction":true,"ai_chat":true}`
	const terminal = `{"ai_terminal":true}`
	off, pending, applied := piDeployment{}, piDeployment{Configured: 1}, piDeployment{Configured: 1, Applied: 1}
	for _, tc := range []struct {
		node                             nodePosture
		service, config, desired, actual string
		chat, terminal                   piDeployment
	}{
		{all, "http", chat, "running", "running", applied, off},
		{all, "https", chat, "running", "running", applied, off},
		{all, "web-template", chat, "running", "running", off, off},
		{noChat, "http", chat, "running", "running", pending, off},
		{noWeb, "http", chat, "running", "running", pending, off},
		{all, "http", `{"ai_defense":true,"ai_chat":true}`, "running", "running", off, off},
		{all, "http", `{"ai_interaction":true,"ai_chat":true}`, "running", "running", off, off},
		{all, "http", `{"ai_defense":true,"ai_interaction":true,"ai_chat":1}`, "running", "running", off, off},
		{all, "ssh", terminal, "running", "running", off, applied},
		{all, "telnet", terminal, "running", "running", off, applied},
		{all, "telnet", terminal, "running", "pending", off, pending},
		{all, "ssh", terminal, "stopped", "running", off, off},
		{noTerminal, "ssh", terminal, "running", "running", off, pending},
		{all, "ssh", `{"ai_terminal":"true"}`, "running", "running", off, off},
		{all, "ssh", `{"ai_terminal":true,"ai_defense":true}`, "running", "running", off, off},
		{all, "http", terminal, "running", "running", off, off},
	} {
		if err := h.db.Model(&store.PotInstance{}).Where("id = ?", h.potID).Updates(map[string]any{
			"service_code": tc.service, "config": tc.config, "desired_status": tc.desired, "actual_status": tc.actual,
		}).Error; err != nil {
			t.Fatal(err)
		}
		var review piInteractionCoverage
		if _, err := matchScopeAddresses(h.db, []nodePosture{tc.node}, nil, &review); err != nil {
			t.Fatal(err)
		}
		if review.Chat != tc.chat || review.Terminal != tc.terminal {
			t.Fatalf("unexpected chat/terminal evidence %+v for %+v", review, tc)
		}
	}
}

func TestPiModelConfigCountsInstancesWithCurrentHeartbeat(t *testing.T) {
	h, beat := operationsFixture(t)
	caps := beat["capabilities"].([]string)
	check := func(v nodeView, want piModelConfig) {
		t.Helper()
		node := nodePosture{ID: h.nodeID, Health: v.Health}
		node.readPiCapabilities(v.Capabilities)
		var review piInteractionCoverage
		review.observe(&node, piInteractionTarget{id: "web", service: "http", defense: true, interaction: true, chat: true}, false)
		review.observe(&node, piInteractionTarget{id: "terminal", service: "ssh", terminal: true}, false)
		review.observe(&node, piInteractionTarget{id: "defense", service: "http", defense: true}, false)
		if review.ModelConfig != want {
			t.Fatalf("got %+v for %s, want %+v", review.ModelConfig, v.Health.Reason, want)
		}
	}
	unknown := piModelConfig{Unverified: 2}
	beat["capabilities"] = append(caps, protocol.DecoyModelConfigured, protocol.DecoyModelInvalid)
	h.receive("heartbeat", beat)
	check(h.checkHealth("healthy", "ok"), unknown)
	beat["capabilities"] = append(caps, protocol.DecoyModelConfigured)
	h.receive("heartbeat", beat)
	current := h.checkHealth("healthy", "ok")
	check(current, piModelConfig{Configured: 2})
	check(h.api.agents.nodeView(current.Node, *current.Health.ExpiresAt), unknown)
	h.api.agents.connectionClosed(h.client)
	check(h.api.agents.nodeView(current.Node, *current.Health.ObservedAt), unknown)
}

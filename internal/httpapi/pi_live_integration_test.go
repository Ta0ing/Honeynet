//go:build pi_live

package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/store"
)

func piLiveProvider(t *testing.T, relay *httptest.Server, model string) *aimodule.Runtime {
	t.Helper()
	addr, err := url.Parse(relay.URL)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "fixture-key")
	if err := os.WriteFile(key, []byte(testPiSecret), 0600); err != nil {
		t.Fatal(err)
	}
	local, err := localBriefingProvider(config.Config{PiLocalPort: addr.Port(), PiLocalModel: model, PiLocalKeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	return local
}

// The relay checks the wire payload before forwarding it unchanged. Only a
// numeric port is configurable. RoundTrip uses no proxy and follows no redirects.
func piLiveRelay(t *testing.T, model string, expected <-chan string) *httptest.Server {
	t.Helper()
	port, err := strconv.ParseUint(os.Getenv("PI_LIVE_PORT"), 10, 16)
	if err != nil || port == 0 || model == "" {
		t.Fatal("set PI_LIVE_PORT and PI_LIVE_MODEL for a local OpenAI-compatible model")
	}
	target := fmt.Sprintf("http://127.0.0.1:%d/v1/chat/completions", port)
	// The node, pot, alert, run and receipt identifiers are all UUIDs.
	identifier := regexp.MustCompile(`(?i)[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}`)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reject := func(reason string) {
			t.Error(reason)
			w.WriteHeader(http.StatusBadGateway)
		}
		var want string
		select {
		case want = <-expected:
		default:
			reject("unexpected inference")
			return
		}
		var request struct {
			Model          string
			ResponseFormat json.RawMessage `json:"response_format"`
			Temperature    float64
			Messages       []struct{ Role, Content string }
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
		if err != nil || r.Method != http.MethodPost || r.RequestURI != "/v1/chat/completions" ||
			r.Header.Get("Authorization") != "Bearer "+testPiSecret ||
			!strictPiJSON(bytes.NewReader(body), &request) || request.Model != model || len(request.ResponseFormat) == 0 ||
			len(request.Messages) != 2 || request.Messages[0].Role != "system" || request.Messages[1].Role != "user" {
			reject("unexpected inference request")
			return
		}
		_, evidence, ok := strings.Cut(request.Messages[1].Content, "\n\n证据：\n")
		if !ok || evidence != want || identifier.Match(body) {
			reject("model evidence differs from the permitted synthetic counts")
			return
		}
		for _, marker := range []string{"private-", "192.0.2.77", "receipt", "focus", "live-operator", testPiSecret} {
			if bytes.Contains(body, []byte(marker)) {
				reject("private fixture data in model prompt")
				return
			}
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			reject(err.Error())
			return
		}
		req.Header.Set("Content-Type", "application/json")
		started := time.Now()
		resp, err := transport.RoundTrip(req)
		if err != nil {
			reject(err.Error())
			return
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		var completion struct {
			Model   string
			Choices []struct {
				Finish string `json:"finish_reason"`
			}
			Usage struct {
				Prompt     int `json:"prompt_tokens"`
				Completion int `json:"completion_tokens"`
			}
		}
		if err != nil || resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &completion) != nil ||
			completion.Model != model || len(completion.Choices) != 1 || completion.Choices[0].Finish != "stop" ||
			completion.Usage.Prompt <= 0 || completion.Usage.Completion <= 0 {
			reject("local provider did not return a complete inference with usage for the requested model")
			return
		}
		t.Logf("model=%s prompt_tokens=%d completion_tokens=%d elapsed=%s",
			model, completion.Usage.Prompt, completion.Usage.Completion, time.Since(started).Round(time.Millisecond))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
}

func TestPiLiveBriefing(t *testing.T) {
	testPiLive(t, "shift")
}

func TestPiLiveFocused(t *testing.T) {
	for _, goal := range []string{"coverage", "delivery"} {
		t.Run(goal, func(t *testing.T) { testPiLive(t, goal) })
	}
}

func testPiLive(t *testing.T, goal string) {
	h, beat := operationsFixture(t)
	if err := h.db.AutoMigrate(&store.CoverageScope{}); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).
		Updates(map[string]any{"name": "private-node", "ip": "192.0.2.77", "address_mode": "custom"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&store.PotInstance{}).Where("id = ?", h.potID).
		Update("config", []byte(`{"bind":"192.0.2.77"}`)).Error; err != nil {
		t.Fatal(err)
	}
	if goal == "coverage" {
		addBriefingScope(t, h.db, "private-one", 217, "192.0.2.77", "192.0.2.78")
		addBriefingScope(t, h.db, "private-two", 217, "192.0.2.77")
	}
	beat["queued_events"] = 8615
	beat["delivery"] = protocol.DeliveryStatus{Rate: 1, High: true, QueuedBytes: 3 << 20, Failures: 3}
	h.receive("heartbeat", beat)
	for i := range 13 {
		alert := store.Alert{Base: store.NewBase(), Level: "low", SourceIP: "192.0.2.77",
			Title: "private-title", Description: "private-packet", Fingerprint: fmt.Sprintf("private-id-%d", i)}
		if i < 5 {
			alert.Level = "high"
		}
		if i < 2 {
			alert.CreatedAt = time.Now().Add(-2 * time.Hour)
		}
		if err := h.db.Create(&alert).Error; err != nil {
			t.Fatal(err)
		}
	}
	counts := map[string]map[string]int{
		"alerts": {"待确认告警": 13, "其中高危和紧急": 5, "其中已满一小时": 2},
		"coverage": {
			"纳管节点": 1, "运行已核实节点": 1, "无运行目标节点": 0, "运行待核实节点": 0, "未就绪蜜饵": 0,
			"仅本机监听实例": 0, "通配监听实例": 0, "指定 IP 监听实例": 1, "监听地址不明实例": 0, "运行待核实实例": 0,
			"授权业务 IP（去重）": 0,
		},
		"delivery": {
			"纳管节点": 1, "缺少有效投递数据节点": 0, "需关注节点（去重）": 1, "本地写入失败节点": 0,
			"高水位节点": 1, "连续上传失败节点": 1, "预计五分钟内到高水位节点": 0,
			"预测到期待复核节点": 0, "已报告的排队事件": 8615,
		},
	}
	if goal == "coverage" {
		counts["coverage"]["授权业务 IP（去重）"] = 2
		counts["coverage"]["已确认覆盖 IP"] = 1
		counts["coverage"]["待核实业务 IP"] = 1
	}
	model := os.Getenv("PI_LIVE_MODEL")
	expected := make(chan string, 1)
	relay := piLiveRelay(t, model, expected)
	t.Cleanup(relay.Close)
	h.api.piLocal = piLiveProvider(t, relay, model)
	router := operationsRouter(h.api, &AuthUser{ID: "live-operator", Role: "operator"})
	const base = "/operations/pi/"
	objective := fmt.Sprintf(`{"objective":%q}`, goal)
	var plan struct {
		ID     string `json:"run_id"`
		Topics []string
	}
	expected <- objective
	operationsRequest(t, router, "POST", base+"plan", objective, 200, &plan)
	wantSelection := []string{goal}
	if goal == "shift" {
		wantSelection = []string{"alerts", "coverage", "delivery"}
	}
	selected := slices.Clone(plan.Topics)
	slices.Sort(selected)
	if len(expected) != 0 || plan.ID == "" || !slices.Equal(selected, wantSelection) {
		t.Fatalf("unexpected %s plan: %v", goal, plan.Topics)
	}
	run := base + "runs/" + plan.ID + "/"
	input := map[string]any{"objective": goal}
	var receipts []piReceipt
	for _, topic := range plan.Topics {
		var proof piReceipt
		operationsRequest(t, router, "GET", run+"evidence/"+topic, "", 200, &proof)
		if proof.Topic != topic || proof.Receipt == "" || counts[topic] == nil {
			t.Fatal("missing or unknown evidence")
		}
		input[topic] = counts[topic]
		receipts = append(receipts, proof)
	}
	operationsRequest(t, router, "POST", run+"summary", `{"evidence":[]}`, 400, nil)
	var report struct {
		Summary         string
		Source          string `json:"summary_source"`
		Recommendations []struct{ Topic, Reason, Action, Path string }
	}
	evidence, _ := json.Marshal(input)
	expected <- string(evidence)
	payload, _ := json.Marshal(map[string]any{"evidence": receipts})
	operationsRequest(t, router, "POST", run+"summary", string(payload), 200, &report)
	// A set of allowed numbers would miss swapped counts. Require the exact
	// metric/value pairs and the high-risk topic first for this fixture.
	wantSummary := map[string]string{
		"coverage": "1/1 个节点运行已核实，1/2 个业务 IP 已确认覆盖。",
		"delivery": "已报告的排队事件 8615 条。",
		"shift":    "待确认告警 13 条，已报告的排队事件 8615 条。1/1 个节点运行已核实，暂无授权清单，业务 IP 覆盖未核实。",
	}[goal]
	wantTopics := map[string][]string{"shift": {"alerts", "delivery"}, "delivery": {"delivery"}, "coverage": {"coverage"}}[goal]
	if len(expected) != 0 || report.Summary != wantSummary || report.Source != "model" || len(report.Recommendations) != len(wantTopics) {
		t.Fatalf("missing or ungrounded %s summary: %+v", goal, report)
	}
	t.Logf("topics=%v source=%s summary=%q", plan.Topics, report.Source, report.Summary)
	for i, rec := range report.Recommendations {
		target := piTopics[rec.Topic]
		if rec.Topic == "coverage" {
			target.action, target.path = "核对业务地址清单", "/dashboard?check=addresses"
		}
		if rec.Topic != wantTopics[i] || !slices.Contains(plan.Topics, rec.Topic) || rec.Path != target.path || rec.Action != target.action {
			t.Fatal("unverified recommendation destination or order")
		}
		if rec.Topic == "alerts" && !strings.Contains(rec.Reason, "其中高危和紧急 5 条，已满一小时 2 条") ||
			rec.Topic == "delivery" && !strings.Contains(rec.Reason, "需关注 1 个节点") ||
			rec.Topic == "coverage" && !strings.Contains(rec.Reason, "待核实业务 IP 1 个") {
			t.Fatal("incorrect count attribution")
		}
		t.Logf("topic=%s reason=%q", rec.Topic, rec.Reason)
	}
	operationsRequest(t, router, "POST", run+"summary", string(payload), 410, nil)
	if goal == "delivery" {
		return
	}
	if err := h.db.AutoMigrate(&store.OperationFollowup{}); err != nil {
		t.Fatal(err)
	}
	var followup struct {
		ID       string
		FromPi   bool `json:"from_pi"`
		Baseline []piMetric
	}
	topic := "alerts"
	if goal == "coverage" {
		topic = "coverage"
	}
	start, _ := json.Marshal(map[string]string{"run_id": plan.ID, "topic": topic})
	operationsRequest(t, router, "POST", followupPath, string(start), 201, &followup)
	if followup.ID == "" || !followup.FromPi ||
		topic == "alerts" && (len(followup.Baseline) != 3 || followup.Baseline[0].Value != 13) ||
		topic == "coverage" && (len(followup.Baseline) != 6 || followup.Baseline[5].Value != 1) {
		t.Fatal("missing live Pi follow-up baseline")
	}
	if topic == "coverage" {
		return
	}
	relay.Close()
	body := operationsRequest(t, router, "POST", base+"plan", objective, 502, nil)
	if !strings.Contains(body, "PI_PROVIDER_ERROR") || strings.Contains(body, "run_id") || strings.Contains(body, "summary") {
		t.Fatal("provider outage produced an unverified result")
	}
	// Disconnect the endpoint AND turn off the runtime before checking the
	// new sample. The synthetic acknowledgement is an independent DB change.
	if err := h.api.piLocal.Replace(aimodule.Config{}); err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&store.Alert{}).Where("fingerprint = ?", "private-id-0").Update("status", "acked").Error; err != nil {
		t.Fatal(err)
	}
	path := followupPath + "/" + followup.ID
	operationsRequest(t, router, "POST", path+"/check", "", 200, nil)
	operationsRequest(t, router, "POST", path+"/finish", `{"checks":1,"outcome":"verified"}`, 200, nil)
	var row store.OperationFollowup
	if err := h.db.First(&row, "id = ?", followup.ID).Error; err != nil {
		t.Fatal(err)
	}
	var current followupSample
	if row.Checks != 1 || row.FinishedAt == nil || row.NextCheckAt != nil || row.Active != nil ||
		row.RunID == nil || *row.RunID != plan.ID || json.Unmarshal(row.CurrentSample, &current) != nil ||
		current.Outcome != "verified" || len(current.History) != 1 || current.History[0].Change != "decreased" ||
		len(current.Values) != 3 || current.Values[0].Value != 12 || current.Values[1].Value != 4 || current.Values[2].Value != 1 {
		t.Fatal("offline follow-up did not record and finish the changed sample")
	}
	var logs []store.AuditLog
	if err := h.db.Find(&logs).Error; err != nil || len(logs) != 5 {
		t.Fatalf("expected two Pi and three follow-up audits, got %d: %v", len(logs), err)
	}
	piAudits, followupAudits := 0, 0
	for _, entry := range logs {
		if strings.HasPrefix(entry.Object, base) {
			piAudits++
		}
		if strings.HasPrefix(entry.Object, followupPath) {
			followupAudits++
		}
		detail := string(entry.Detail)
		if strings.Contains(detail, report.Summary) || strings.Contains(detail, receipts[0].Receipt) || strings.Contains(detail, testPiSecret) {
			t.Fatal("provider result, receipt or test secret in audit")
		}
	}
	if piAudits != 2 || followupAudits != 3 {
		t.Fatalf("audit mismatch: %d Pi, %d follow-up", piAudits, followupAudits)
	}
	t.Log("model offline: follow-up 13/5/2 -> 12/4/1, finished, 5 audits")
}

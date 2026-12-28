package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

const testPiSecret = "fake-loopback-model-secret"
const testPiPlan = `{"topics":["delivery","alerts"]}`
const testPiSummary = `{"priority":["alerts","delivery"]}`

func localPiModel(t *testing.T, api *API, reply func(int, string) string) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer "+testPiSecret {
			t.Error("invalid provider request", err)
		}
		answer := reply(int(calls.Add(1)), string(data))
		if answer == "" {
			http.Error(w, testPiSecret, 502)
			return
		}
		_ = json.NewEncoder(w).Encode(gin.H{"choices": []gin.H{{"message": gin.H{"content": answer}}}})
	}))
	t.Cleanup(provider.Close)
	runtime, err := aimodule.NewRuntime(aimodule.Config{Enabled: true, BaseURL: provider.URL + "/v1", APIKey: testPiSecret, Model: "fixture", Timeout: 3 * time.Second, SendRawPacket: true})
	if err != nil {
		t.Fatal(err)
	}
	api.ai = runtime
	return &calls
}

func TestPiBriefingProofIsolationAndAudit(t *testing.T) {
	h, _ := operationsFixture(t)
	user := AuthUser{ID: "operator", Role: "operator", TokenVersion: 2}
	router := operationsRouter(h.api, &user)
	post := func(path, body string, want int, out any) string {
		t.Helper()
		return operationsRequest(t, router, "POST", "/operations/pi/"+path, body, want, out)
	}
	const objective = `{"objective":"shift"}`
	post("plan", objective, 409, nil)
	if err := h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).Update("name", "private-node").Error; err != nil {
		t.Fatal(err)
	}
	alert := store.Alert{Base: store.NewBase(), SourceIP: "192.0.2.9", Title: "private-title", Description: "private-packet", Level: "high", Fingerprint: "sensitive-id"}
	if err := h.db.Create(&alert).Error; err != nil {
		t.Fatal(err)
	}
	calls := localPiModel(t, h.api, func(n int, body string) string {
		for _, forbidden := range []string{testPiSecret, h.nodeID, "private-node", alert.SourceIP, alert.Title, alert.Description, alert.Fingerprint, "receipt", "operator", "focus", "urgent", "aging"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("unexpected field %q in model input", forbidden)
			}
		}
		if n == 1 {
			return testPiPlan
		}
		if !strings.Contains(body, "待确认告警") || strings.Contains(body, "运行已核实节点") || !strings.Contains(body, `其中高危和紧急\":1`) {
			t.Errorf("unexpected evidence: %s", body)
		}
		return testPiSummary
	})
	user.Role = "viewer"
	post("plan", objective, 403, nil)
	user.Role = "operator"
	for _, input := range []string{`{"objective":"free"}`, `{"objective":"shift","prompt":"untrusted"}`, objective + "{}", objective + strings.Repeat(" ", 4100)} {
		post("plan", input, 400, nil)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid plan reached model")
	}
	var plan struct {
		RunID      string `json:"run_id"`
		Topics     []string
		ObservedAt time.Time `json:"observed_at"`
		ExpiresAt  time.Time `json:"expires_at"`
	}
	post("plan", objective, 200, &plan)
	if plan.RunID == "" || len(plan.Topics) != 2 || !plan.ExpiresAt.After(plan.ObservedAt) {
		t.Fatalf("invalid plan %+v", plan)
	}
	// A newly acknowledged alert must not rewrite a run already in progress.
	if err := h.db.Model(&alert).Update("status", "acknowledged").Error; err != nil {
		t.Fatal(err)
	}
	run := "runs/" + plan.RunID + "/"
	evidence := func(topic string, want int, out any) {
		t.Helper()
		operationsRequest(t, router, "GET", "/operations/pi/"+run+"evidence/"+topic, "", want, out)
	}
	evidence("coverage", 403, nil)
	user.ID = "another"
	evidence("alerts", 410, nil)
	user.ID = "operator"
	user.TokenVersion++
	evidence("alerts", 410, nil)
	user.TokenVersion--
	user.Role = "viewer"
	evidence("alerts", 403, nil)
	user.Role = "operator"
	var proof []piReceipt
	for _, topic := range plan.Topics {
		var tool struct {
			piReceipt
			Metrics []piMetric
		}
		evidence(topic, 200, &tool)
		if tool.Topic != topic || tool.Receipt == "" || len(tool.Metrics) == 0 || topic == "alerts" && tool.Metrics[0].Value != 1 {
			t.Fatalf("invalid or changed evidence %+v", tool)
		}
		if topic == "alerts" && (len(tool.Metrics) != 3 || tool.Metrics[1].Focus != "urgent" || tool.Metrics[2].Focus != "aging") {
			t.Fatalf("missing alert filters in console evidence: %+v", tool.Metrics)
		}
		proof = append(proof, tool.piReceipt)
	}
	marshal := func(items ...piReceipt) string {
		data, _ := json.Marshal(gin.H{"evidence": items})
		return string(data)
	}
	for _, bad := range []string{marshal(proof[0]), marshal(proof[0], proof[0]), marshal(proof[1], piReceipt{"delivery", "fake"}), `{"evidence":[],"prompt":"inject"}`} {
		post(run+"summary", bad, 400, nil)
	}
	if calls.Load() != 1 {
		t.Fatal("invalid receipt reached provider")
	}
	body := post(run+"summary", marshal(proof...), 200, nil)
	if !strings.Contains(body, "/alerts?status=new") || strings.Contains(body, testPiSecret) {
		t.Fatal(body)
	}
	post(run+"summary", marshal(proof...), 410, nil)
	evidence("alerts", 410, nil)
	if calls.Load() != 2 {
		t.Fatalf("got %d provider calls", calls.Load())
	}
	var logs []store.AuditLog
	if err := h.db.Where("action <> ?", "AUTH_DENIED").Find(&logs).Error; err != nil || len(logs) != 2 {
		t.Fatalf("audit: %v, %d rows", err, len(logs))
	}
	for _, entry := range logs {
		detail := string(entry.Detail)
		if !strings.Contains(detail, plan.RunID) || strings.Contains(detail, "private") || strings.Contains(detail, proof[0].Receipt) || strings.Contains(detail, testPiSecret) {
			t.Fatalf("unsafe audit: %s", detail)
		}
	}
}

func TestPiBriefingRejectsUntrustedModelOutput(t *testing.T) {
	for _, answer := range []string{"", `not-json`, `{"topics":[]}`, `{"topics":["other"]}`, `{"topics":["delivery","delivery"]}`,
		`{"topics":["alerts"]}`, `{"topics":["delivery"],"extra":"instructions"}`, `{"summary":"x","recommendations":[{"topic":"alerts","reason":"wrong topic"}]}`,
		`{"summary":"x","recommendations":[{"topic":"delivery","reason":"x","path":"/system"}]}`,
		`{"priority":["alerts"]}`, `{"priority":null}`, `{"priority":["delivery","delivery"]}`,
		`{"priority":["delivery"],"summary":"待确认告警 5 条，已满一小时 13 条。"}`,
		`{"priority":["delivery"],"path":"/system"}`, `{"priority":["delivery"],"reason":"相信模型即可"}`,
		`{"summary":"https://example.invalid","recommendations":[]}`, `{"summary":"` + testPiSecret + `","recommendations":[]}`} {
		t.Run(answer, func(t *testing.T) {
			h, _ := operationsFixture(t)
			router := operationsRouter(h.api, &AuthUser{ID: "admin", Role: "admin"})
			validPlan := strings.Contains(answer, "summary") || strings.Contains(answer, "priority")
			localPiModel(t, h.api, func(n int, body string) string {
				if n == 1 && validPlan {
					return `{"topics":["delivery"]}`
				}
				return answer
			})
			var plan struct {
				RunID string `json:"run_id"`
			}
			want := 502
			if validPlan {
				want = 200
			}
			body := operationsRequest(t, router, "POST", "/operations/pi/plan", `{"objective":"delivery"}`, want, &plan)
			if validPlan {
				base := "/operations/pi/runs/" + plan.RunID + "/"
				var proof piReceipt
				operationsRequest(t, router, "GET", base+"evidence/delivery", "", 200, &proof)
				raw, _ := json.Marshal(gin.H{"evidence": []piReceipt{proof}})
				body = operationsRequest(t, router, "POST", base+"summary", string(raw), 502, nil)
				operationsRequest(t, router, "POST", base+"summary", string(raw), 410, nil)
				operationsRequest(t, router, "POST", followupPath, `{"topic":"delivery","run_id":"`+plan.RunID+`"}`, 410, nil)
			}
			if strings.Contains(body, testPiSecret) || strings.Contains(body, "example.invalid") {
				t.Fatal("returned provider content")
			}
		})
	}
}

func TestPiBriefingExpiresAndHonorsDisable(t *testing.T) {
	h, _ := operationsFixture(t)
	user := AuthUser{ID: "operator", Role: "operator"}
	router := gin.New()
	p := h.api.piRoutes(router.Group("", func(c *gin.Context) { c.Set(userContextKey, user) }))
	calls := localPiModel(t, h.api, func(int, string) string { return testPiPlan })
	var plan struct {
		RunID string `json:"run_id"`
	}
	const input = `{"objective":"shift"}`
	operationsRequest(t, router, "POST", "/pi/plan", input, 200, &plan)
	p.runs[plan.RunID].expires = time.Now().Add(-time.Minute)
	operationsRequest(t, router, "GET", "/pi/runs/"+plan.RunID+"/evidence/delivery", "", 410, nil)
	p.active[user.ID] = true
	operationsRequest(t, router, "POST", "/pi/plan", input, 429, nil)
	delete(p.active, user.ID)
	operationsRequest(t, router, "POST", "/pi/plan", input, 200, &plan)
	if err := h.api.ai.Replace(aimodule.Config{}); err != nil {
		t.Fatal(err)
	}
	operationsRequest(t, router, "GET", "/pi/runs/"+plan.RunID+"/evidence/delivery", "", 409, nil)
	operationsRequest(t, router, "POST", "/pi/runs/"+plan.RunID+"/summary", "{}", 409, nil)
	if calls.Load() != 2 {
		t.Fatalf("unexpected inference count %d", calls.Load())
	}
}

func TestPiCannotContinueAfterProviderKeyRotation(t *testing.T) {
	h, _ := operationsFixture(t)
	router := operationsRouter(h.api, &AuthUser{ID: "operator", Role: "operator"})
	calls := localPiModel(t, h.api, func(int, string) string { return testPiPlan })
	var plan struct {
		ID string `json:"run_id"`
	}
	operationsRequest(t, router, "POST", "/operations/pi/plan", `{"objective":"shift"}`, 200, &plan)
	run := "/operations/pi/runs/" + plan.ID + "/"
	var receipts []piReceipt
	for _, topic := range []string{"delivery", "alerts"} {
		var receipt piReceipt
		operationsRequest(t, router, "GET", run+"evidence/"+topic, "", 200, &receipt)
		receipts = append(receipts, receipt)
	}
	proof, _ := json.Marshal(gin.H{"evidence": receipts})
	previous := h.api.ai.Status()
	err := h.api.ai.Replace(aimodule.Config{
		Enabled: true, BaseURL: previous.BaseURL, APIKey: "replacement-fixture-key", Model: previous.Model,
		Provider: previous.Provider, Timeout: time.Duration(previous.TimeoutSeconds) * time.Second, SendRawPacket: previous.SendRawPacket,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.ai.AnalyzeAt(t.Context(), aimodule.Request{}, previous); err == nil {
		t.Fatal("rotated provider accepted an old analysis")
	}
	operationsRequest(t, router, "GET", run+"evidence/delivery", "", 410, nil)
	operationsRequest(t, router, "POST", run+"summary", string(proof), 410, nil)
	if calls.Load() != 1 {
		t.Fatalf("old run reached provider %d times", calls.Load())
	}
}

func TestPiRejectsResultWhenModelIsDisabledDuringInference(t *testing.T) {
	h, _ := operationsFixture(t)
	router := operationsRouter(h.api, &AuthUser{ID: "admin", Role: "admin"})
	started, release := make(chan struct{}), make(chan struct{})
	localPiModel(t, h.api, func(int, string) string {
		close(started)
		<-release
		return testPiPlan
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest("POST", "/operations/pi/plan", strings.NewReader(`{"objective":"shift"}`)))
		done <- rec
	}()
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		close(release)
		t.Fatal("model did not start")
	}
	err := h.api.ai.Replace(aimodule.Config{})
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if rec := <-done; rec.Code != 410 || strings.Contains(rec.Body.String(), "run_id") {
		t.Fatalf("model change did not invalidate run: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPiDoesNotPublishPlanWhenDisabledDuringSnapshot(t *testing.T) {
	h, _ := operationsFixture(t)
	user := AuthUser{ID: "operator", Role: "operator"}
	router := gin.New()
	p := h.api.piRoutes(router.Group("", func(c *gin.Context) { c.Set(userContextKey, user) }))
	calls := localPiModel(t, h.api, func(int, string) string { return testPiPlan })
	if err := h.db.Callback().Query().Before("gorm:query").Register("test:pi-revoke", func(tx *gorm.DB) {
		if tx.Statement.Table == "nodes" {
			tx.AddError(h.api.ai.Replace(aimodule.Config{}))
		}
	}); err != nil {
		t.Fatal(err)
	}
	body := operationsRequest(t, router, "POST", "/pi/plan", `{"objective":"shift"}`, 410, nil)
	if calls.Load() != 1 || len(p.runs) != 0 || strings.Contains(body, "run_id") {
		t.Fatalf("stale plan published after configuration change: %s", body)
	}
}

func TestPiRotationReclaimsCapacity(t *testing.T) {
	h, _ := operationsFixture(t)
	user := AuthUser{ID: "operator", Role: "operator"}
	router := gin.New()
	p := h.api.piRoutes(router.Group("", func(c *gin.Context) { c.Set(userContextKey, user) }))
	localPiModel(t, h.api, func(int, string) string { return testPiPlan })
	status := h.api.ai.Status()
	for range 128 {
		p.runs[uuid.NewString()] = &piRun{model: status, expires: time.Now().Add(time.Minute)}
	}
	const input = `{"objective":"shift"}`
	operationsRequest(t, router, "POST", "/pi/plan", input, 429, nil)
	if err := h.api.ai.Replace(aimodule.Config{Enabled: true, BaseURL: status.BaseURL, APIKey: testPiSecret, Model: "new-fixture"}); err != nil {
		t.Fatal(err)
	}
	operationsRequest(t, router, "POST", "/pi/plan", input, 200, nil)
	if len(p.runs) != 1 {
		t.Fatalf("expected a single current run, got %d", len(p.runs))
	}
}

func TestPiRenderBindsCountsToMetrics(t *testing.T) {
	s := operationsTotals{Nodes: 8}
	s.Alerts.Pending = 21
	s.Alerts.Urgent = 7
	s.Coverage.Confirmed = 8
	s.Alerts.Aging = 3
	headline, reason := s.reasons("alerts")
	if headline != "待确认告警 21 条" || reason != "其中高危和紧急 7 条，已满一小时 3 条。两项可能重叠。" {
		t.Fatal("misattributed counters", headline, reason)
	}
	if !s.needsReview("alerts") || s.needsReview("coverage") || s.needsReview("delivery") {
		t.Fatal("incorrect review triggers")
	}
	s.Delivery.Unknown = 1
	s.Coverage.PendingDecoys = 1
	if !s.needsReview("coverage") || !s.needsReview("delivery") {
		t.Fatal("unknowns and pending decoys must remain visible")
	}
}

func TestPiZeroSignalIsNotActionable(t *testing.T) {
	h, _ := operationsFixture(t)
	router := operationsRouter(h.api, &AuthUser{ID: uuid.NewString(), Role: "operator"})
	calls := localPiModel(t, h.api, func(n int, _ string) string {
		if n == 1 {
			return `{"topics":["alerts"]}`
		}
		return `{"priority":["alerts"]}`
	})
	var plan struct {
		ID string `json:"run_id"`
	}
	operationsRequest(t, router, "POST", "/operations/pi/plan", `{"objective":"shift"}`, 200, &plan)
	path := "/operations/pi/runs/" + plan.ID + "/"
	var proof piReceipt
	operationsRequest(t, router, "GET", path+"evidence/alerts", "", 200, &proof)
	raw, _ := json.Marshal(gin.H{"evidence": []piReceipt{proof}})
	body := operationsRequest(t, router, "POST", path+"summary", string(raw), 200, nil)
	if !strings.Contains(body, `"recommendations":[]`) || !strings.Contains(body, `"summary_source":"snapshot"`) || strings.Contains(body, "核对未处置") {
		t.Fatal(body)
	}
	operationsRequest(t, router, "POST", followupPath, `{"topic":"alerts","run_id":"`+plan.ID+`"}`, 410, nil)
	if calls.Load() != 2 {
		t.Fatal("unexpected provider call")
	}
}

func TestPiSnapshotOfflineFollowup(t *testing.T) {
	h, _ := operationsFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.db.AutoMigrate(&store.OperationFollowup{}))
	user := AuthUser{ID: uuid.NewString(), Role: "viewer", TokenVersion: 4}
	router := operationsRouter(h.api, &user)
	h.api.ai = nil
	alert := store.Alert{Base: store.NewBase(), Fingerprint: uuid.NewString(), Title: "private-alert", Level: "high", SourceIP: "192.0.2.77"}
	must(h.db.Create(&alert).Error)
	post := func(path, input string, want int, out any) string {
		t.Helper()
		return operationsRequest(t, router, "POST", "/operations/"+path, input, want, out)
	}
	const shift = `{"objective":"shift"}`
	post("pi/snapshot", shift, 403, nil)
	user.Role = "operator"
	for _, body := range []string{`{"objective":"unknown"}`, `{"objective":"shift","topic":"alerts"}`, shift + shift} {
		post("pi/snapshot", body, 400, nil)
	}
	var brief struct {
		ID      string    `json:"run_id"`
		Source  string    `json:"summary_source"`
		At      time.Time `json:"observed_at"`
		Expires time.Time `json:"expires_at"`
		Summary string
		Records []struct {
			Topic   string
			Metrics []piMetric
		}
		Recommendations []struct{ Topic, Action, Path string }
	}
	body := post("pi/snapshot", shift, 200, &brief)
	if brief.ID == "" || brief.Source != "snapshot" || brief.Expires.Sub(brief.At) != 3*time.Minute || len(brief.Records) != 3 ||
		brief.Records[0].Topic != "alerts" || brief.Records[0].Metrics[0].Value != 1 || brief.Summary != "待确认告警 1 条。" ||
		len(brief.Recommendations) != 1 || brief.Recommendations[0].Path != "/alerts?status=new" ||
		strings.Contains(body, "receipt") || strings.Contains(body, alert.Title) || strings.Contains(body, alert.SourceIP) {
		t.Fatal("unexpected local snapshot", body)
	}
	first := brief.ID
	calls := localPiModel(t, h.api, func(int, string) string { return "" })
	post("pi/snapshot", shift, 200, &brief)
	if calls.Load() != 0 || first == brief.ID {
		t.Fatal("snapshot unexpectedly invoked model or reused ID")
	}
	operationsRequest(t, router, "GET", "/operations/pi/runs/"+brief.ID+"/evidence/alerts", "", 410, nil)
	post("pi/runs/"+brief.ID+"/summary", `{"evidence":[]}`, 410, nil)
	post("pi/plan", shift, 502, nil)
	if calls.Load() != 1 {
		t.Fatal("unexpected model calls")
	}
	must(h.api.ai.Replace(aimodule.Config{}))
	must(h.db.Model(&alert).Update("status", "acked").Error)
	start := func(id, topic string, status int, out any) string {
		t.Helper()
		return post("followups", `{"run_id":"`+id+`","topic":"`+topic+`"}`, status, out)
	}
	start(first, "alerts", 410, nil)
	start(brief.ID, "coverage", 410, nil)
	user.TokenVersion++
	start(brief.ID, "alerts", 410, nil)
	user.TokenVersion--
	var item struct {
		ID, Source, Outcome, Change string
		FromPI                      bool `json:"from_pi"`
		Baseline, Current           []piMetric
		History                     []followupCheck
		Checks                      int
		Finished                    *time.Time `json:"finished_at"`
	}
	body = start(brief.ID, "alerts", 201, &item)
	if item.Source != "snapshot" || item.FromPI || item.Baseline[0].Value != 1 || strings.Contains(body, brief.ID) || strings.Contains(body, alert.Title) {
		t.Fatal(body)
	}
	start(brief.ID, "alerts", 409, nil)
	path := "followups/" + item.ID
	post(path+"/finish", `{"outcome":"verified","checks":0}`, 400, nil)
	post(path+"/finish", `{"outcome":"resolved","checks":0}`, 400, nil)
	post(path+"/finish", `{"outcome":"handed_off","comment":"private","checks":0}`, 400, nil)
	post(path+"/finish", `{"outcome":"stopped"}`, 400, nil)
	for range followupHistoryLimit + 1 {
		post(path+"/check", "", 200, nil)
	}
	post(path+"/finish", `{"outcome":"verified","checks":5}`, 409, nil)
	post(path+"/finish", `{"outcome":"verified","checks":6}`, 200, nil)
	start(brief.ID, "alerts", 410, nil)
	var list struct{ Items []json.RawMessage }
	body = operationsRequest(t, router, "GET", followupPath, "", 200, &list)
	if len(list.Items) != 1 || strings.Contains(body, brief.ID) || strings.Contains(body, "scope") || strings.Contains(body, alert.Title) {
		t.Fatal(body)
	}
	must(json.Unmarshal(list.Items[0], &item))
	if item.Change != "decreased" || item.Outcome != "verified" || item.Finished == nil || item.Checks != 6 ||
		len(item.History) != followupHistoryLimit || item.History[0].Via != "manual" || item.History[0].Values[0].Value != 0 ||
		item.History[0].Change != "decreased" || item.Current[0].Value != 0 || calls.Load() != 1 {
		t.Fatal(body)
	}
	var logs []store.AuditLog
	must(h.db.Find(&logs).Error)
	var archived, snapshot bool
	for _, entry := range logs {
		detail := string(entry.Detail)
		if strings.Contains(detail, alert.Title) || strings.Contains(detail, alert.SourceIP) {
			t.Fatal("raw data in audit")
		}
		snapshot = snapshot || strings.Contains(detail, brief.ID) && strings.Contains(detail, "snapshot")
		archived = archived || strings.Contains(detail, item.ID) && strings.Contains(detail, "verified")
	}
	if !snapshot || !archived {
		t.Fatal("missing snapshot or archive audit")
	}
}

func TestPiSnapshotExpiresAndNoNodes(t *testing.T) {
	h, _ := operationsFixture(t)
	user := AuthUser{ID: uuid.NewString(), Role: "admin"}
	router := gin.New()
	staff := router.Group("", func(c *gin.Context) { c.Set(userContextKey, user) })
	p := h.api.piRoutes(staff)
	p.followupRoutes(staff)
	if err := h.db.Create(&store.Alert{Base: store.NewBase(), Fingerprint: uuid.NewString(), Level: "high"}).Error; err != nil {
		t.Fatal(err)
	}
	var result struct {
		ID string `json:"run_id"`
	}
	operationsRequest(t, router, "POST", "/pi/snapshot", `{"objective":"shift"}`, 200, &result)
	p.runs[result.ID].expires = time.Now().Add(-time.Minute)
	operationsRequest(t, router, "POST", "/followups", `{"topic":"alerts","run_id":"`+result.ID+`"}`, 410, nil)
	if err := h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).Update("status", "revoked").Error; err != nil {
		t.Fatal(err)
	}
	body := operationsRequest(t, router, "POST", "/pi/snapshot", `{"objective":"coverage"}`, 200, nil)
	if !strings.Contains(body, "暂无纳管节点") || !strings.Contains(body, `"recommendations":[]`) || strings.Contains(body, "投递") {
		t.Fatal(body)
	}
}

package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
)

const followupPath = "/operations/followups"

func TestFollowups(t *testing.T) {
	h, _ := operationsFixture(t)
	checkFollowups(t, h.api)
}

// This exercise is shared by the SQLite and MySQL suites. Other operators'
// alerts may exist already, so compare the delta rather than absolute values.
func checkFollowups(t *testing.T, api *API) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db := api.db
	must(db.AutoMigrate(&store.User{}, &store.AuditLog{}, &store.OperationFollowup{}))
	account := store.User{Base: store.NewBase(), Username: uuid.NewString(), Role: "operator", Enabled: true, PasswordHash: "unused"}
	must(db.Create(&account).Error)
	alert := store.Alert{Base: store.NewBase(), Fingerprint: uuid.NewString(), Level: "high", Title: "private-alert-title"}
	must(db.Create(&alert).Error)
	t.Cleanup(func() {
		db.Unscoped().Where("owner_id = ?", account.ID).Delete(&store.OperationFollowup{})
		db.Unscoped().Delete(&account)
		db.Unscoped().Delete(&alert)
	})
	owner := AuthUser{ID: account.ID, Username: account.Username, Role: account.Role}
	user := owner
	router := operationsRouter(api, &user)
	send := func(method, path, body string, status int, out any) string {
		t.Helper()
		return operationsRequest(t, router, method, followupPath+path, body, status, out)
	}
	const topic = `{"topic":"alerts"}`
	user.Role = "viewer"
	send("GET", "", "", 403, nil)
	send("POST", "", topic, 403, nil)
	user = owner
	for _, body := range []string{`{"topic":"settings"}`, `{"topic":"alerts","baseline":[]}`, topic + topic} {
		send("POST", "", body, 400, nil)
	}
	send("POST", "", `{"topic":"coverage","run_id":"invalid"}`, 410, nil)
	var first struct {
		ID, Change string
		Baseline   []piMetric
		FromPi     bool `json:"from_pi"`
	}
	reply := send("POST", "", topic, 201, &first)
	if first.ID == "" || first.Change != "pending" || first.FromPi || len(first.Baseline) != 3 || first.Baseline[0].Value < 1 || strings.Contains(reply, alert.Title) {
		t.Fatal("invalid follow-up baseline", reply)
	}
	send("POST", "", topic, 409, nil)
	id := "/" + first.ID
	user.ID = uuid.NewString()
	user.Role = "admin"
	if strings.Contains(send("GET", "", "", 200, nil), first.ID) {
		t.Fatal("other owner's row visible")
	}
	send("POST", id+"/check", "", 404, nil)
	send("POST", id+"/finish", "", 404, nil)
	user = owner
	read := func(checks int) store.OperationFollowup {
		t.Helper()
		var row store.OperationFollowup
		must(db.First(&row, "id = ?", first.ID).Error)
		if row.Checks != checks {
			t.Fatalf("checks=%d, want %d", row.Checks, checks)
		}
		return row
	}
	original := read(0)
	if original.NextCheckAt == nil || original.RunID != nil || original.Active == nil || !*original.Active {
		t.Fatal("bad schedule")
	}
	due := original.NextCheckAt.Add(time.Second)
	must(api.checkDueFollowups(t.Context(), time.Now().UTC()))
	read(0)
	must(db.Model(&account).Update("enabled", false).Error)
	must(api.checkDueFollowups(t.Context(), due))
	read(0)
	must(db.Model(&account).Updates(map[string]any{"enabled": true, "role": "viewer"}).Error)
	must(api.checkDueFollowups(t.Context(), due))
	read(0)
	must(db.Model(&account).Update("role", "operator").Error)
	must(db.Model(&alert).Update("status", "acked").Error)
	must(api.checkDueFollowups(t.Context(), due))
	checked := read(1)
	var automatic followupSample
	must(json.Unmarshal(checked.CurrentSample, &automatic))
	if len(automatic.History) != 1 || automatic.History[0].Via != "scheduled" || automatic.History[0].Change != "decreased" {
		t.Fatal("scheduled sample missing from follow-up history")
	}
	var listing struct {
		Items []struct {
			Change  string
			Current []piMetric
		}
	}
	reply = send("GET", "", "", 200, &listing)
	if len(listing.Items) != 1 || listing.Items[0].Change != "decreased" || listing.Items[0].Current[0].Value != first.Baseline[0].Value-1 || strings.Contains(reply, alert.ID) {
		t.Fatal("invalid update", reply)
	}
	send("POST", id+"/check", "", 200, nil)
	updated, err := api.recordFollowup(t.Context(), checked, followupSample{Outcome: "stopped"}, "manual")
	must(err)
	if updated {
		t.Fatal("late write replaced newer review")
	}
	latest := read(2)
	send("POST", id+"/finish", "", 200, nil)
	updated, err = api.recordFollowup(t.Context(), latest, followupSample{At: time.Now()}, "scheduled")
	must(err)
	if updated {
		t.Fatal("late sample revived completed followup")
	}
	closed := read(2)
	if closed.Active != nil || closed.NextCheckAt != nil || closed.FinishedAt == nil {
		t.Fatal("incomplete close")
	}
	send("POST", id+"/check", "", 404, nil)
	send("POST", "", topic, 201, nil)
	var audit []store.AuditLog
	must(db.Where("user_id = ?", account.ID).Find(&audit).Error)
	found := false
	for _, a := range audit {
		if strings.Contains(string(a.Detail), alert.Title) {
			t.Fatal("raw evidence in audit")
		}
		if strings.Contains(string(a.Detail), "operations_followup") && strings.Contains(string(a.Detail), first.ID) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing follow-up audit")
	}
}

func TestFollowupPiSuggestionBoundToFrozenEvidence(t *testing.T) {
	h, _ := operationsFixture(t)
	if err := h.db.AutoMigrate(&store.OperationFollowup{}); err != nil {
		t.Fatal(err)
	}
	user := AuthUser{ID: uuid.NewString(), Role: "operator", TokenVersion: 1}
	router := operationsRouter(h.api, &user)
	calls := localPiModel(t, h.api, func(n int, _ string) string {
		if n == 1 {
			return testPiPlan
		}
		return testPiSummary
	})
	alert := store.Alert{Base: store.NewBase(), Fingerprint: uuid.NewString(), Level: "high", Title: "sensitive-alert"}
	if err := h.db.Create(&alert).Error; err != nil {
		t.Fatal(err)
	}
	var plan struct {
		ID       string    `json:"run_id"`
		Observed time.Time `json:"observed_at"`
	}
	operationsRequest(t, router, "POST", "/operations/pi/plan", `{"objective":"shift"}`, 200, &plan)
	start := func(topic string, want int, out any) string {
		t.Helper()
		return operationsRequest(t, router, "POST", followupPath, `{"topic":"`+topic+`","run_id":"`+plan.ID+`"}`, want, out)
	}
	start("alerts", 410, nil)
	path := "/operations/pi/runs/" + plan.ID + "/"
	var proof []piReceipt
	for _, topic := range []string{"delivery", "alerts"} {
		var r piReceipt
		operationsRequest(t, router, "GET", path+"evidence/"+topic, "", 200, &r)
		proof = append(proof, r)
	}
	raw, _ := json.Marshal(gin.H{"evidence": proof})
	operationsRequest(t, router, "POST", path+"summary", string(raw), 200, nil)
	operationsRequest(t, router, "GET", path+"evidence/alerts", "", 410, nil)
	operationsRequest(t, router, "POST", path+"summary", string(raw), 410, nil)
	if err := h.db.Model(&alert).Update("status", "acked").Error; err != nil {
		t.Fatal(err)
	}
	start("delivery", 410, nil)
	user.TokenVersion++
	start("alerts", 410, nil)
	user.TokenVersion--
	var item struct {
		ID       string
		Baseline []piMetric
		FromPi   bool      `json:"from_pi"`
		Started  time.Time `json:"started_at"`
	}
	reply := start("alerts", 201, &item)
	if !item.FromPi || !item.Started.Equal(plan.Observed) || item.Baseline[0].Value != 1 || strings.Contains(reply, alert.Title) || strings.Contains(reply, plan.ID) {
		t.Fatal("untrusted baseline", reply)
	}
	start("alerts", 409, nil)
	operationsRequest(t, router, "POST", followupPath+"/"+item.ID+"/check", "", 200, nil)
	operationsRequest(t, router, "POST", followupPath+"/"+item.ID+"/finish", "", 200, nil)
	start("alerts", 410, nil)
	var row store.OperationFollowup
	if err := h.db.First(&row, "id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if row.RunID == nil || *row.RunID != plan.ID || strings.Contains(string(row.Baseline), "当前有一条") || calls.Load() != 2 {
		t.Fatal("unexpected model calls or retained free text")
	}
}

func TestFollowupChangesRequireComparableCounters(t *testing.T) {
	scope := func(a, b string) string {
		return (operationsSnapshot{nodes: []nodePosture{{ID: a}, {ID: b}}}).scopeHash()
	}
	if scope("a", "b") != scope("b", "a") || scope("a", "b") == scope("a", "c") {
		t.Fatal("incorrect scope fingerprint")
	}
	totals := operationsTotals{Nodes: 2}
	totals.Delivery.Attention = 1
	at := time.Now()
	before := takeSample(totals, "delivery", scope("a", "b"), at)
	check := func(want string) {
		t.Helper()
		s := takeSample(totals, "delivery", scope("a", "b"), at)
		if got := s.changeFrom(before); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
	check("stable")
	totals.Delivery.Queued = 1
	check("increased")
	totals.Delivery.Attention = 0
	check("mixed")
	totals.Delivery.Unknown = 1
	check("unknown")
	if takeSample(totals, "delivery", scope("b", "c"), at).changeFrom(before) != "scope_changed" {
		t.Fatal("changed scope treated as improvement")
	}
	empty := takeSample(operationsTotals{}, "coverage", "", at)
	if empty.changeFrom(empty) != "unknown" {
		t.Fatal("no nodes counted as measured")
	}
}

func TestFollowupLegacySource(t *testing.T) {
	sample := takeSample(operationsTotals{}, "alerts", "", time.Now()).encode()
	row := store.OperationFollowup{Baseline: sample, CurrentSample: sample}
	view, err := followupView(row)
	if err != nil || view["source"] != "manual" || view["from_pi"] != false || view["outcome"] != "" {
		t.Fatal("unexpected legacy manual source", view, err)
	}
	id := uuid.NewString()
	row.RunID = &id
	view, err = followupView(row)
	if err != nil || view["source"] != "model" || view["from_pi"] != true {
		t.Fatal("unexpected legacy Pi source", view, err)
	}
}

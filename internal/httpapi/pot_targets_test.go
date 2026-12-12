package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

func TestPotMutationsAdvanceOnceAndRollbackTogether(t *testing.T) {
	h := newPotHarness(t)
	path := "/pots/" + h.potID
	h.send()
	_, current := h.latest()
	h.receive("result", current)
	h.check(1, 1, "synced", "running")
	if err := h.db.Exec(`CREATE TRIGGER reject_stop BEFORE UPDATE OF desired_status ON pot_instances
		BEGIN SELECT RAISE(ABORT, 'failure after revision update'); END`).Error; err != nil {
		t.Fatal(err)
	}
	h.request("POST", path+"/stop", "", 500)
	h.check(1, 1, "synced", "running")
	if err := h.db.Exec("DROP TRIGGER reject_stop").Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Exec(`CREATE TRIGGER reject_revision BEFORE UPDATE OF pot_revision ON nodes
		BEGIN SELECT RAISE(ABORT, 'revision unavailable'); END`).Error; err != nil {
		t.Fatal(err)
	}
	h.request("DELETE", path, "", 500)
	h.check(1, 1, "synced", "running")
	if err := h.db.Exec("DROP TRIGGER reject_revision").Error; err != nil {
		t.Fatal(err)
	}
	h.request("POST", "/pots", `{"node_id":"`+h.nodeID+`","service_code":"http","name":"conflict","port":8080}`, 409)
	h.check(1, 1, "synced", "running")
	if len(h.socket.sent) != 1 {
		t.Fatal("rolled-back edit sent to Agent")
	}
	h.request("POST", path+"/stop", "", 200)
	_, stopped := h.latest()
	h.receive("result", stopped)
	h.check(2, 2, "synced", "stopped")
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(stopped)
	if len(h.socket.sent) != 2 {
		t.Fatal("absence of a stopped listener triggered a resend")
	}
	h.request("POST", path+"/start", "", 200)
	h.check(3, 2, "pending", "pending")
	h.request("PUT", path, `{"name":"renamed","port":8081}`, 200)
	h.check(4, 2, "pending", "pending")
	h.request("POST", "/pots", `{"node_id":"`+h.nodeID+`","service_code":"http","name":"second","port":8080}`, 201)
	h.check(5, 2, "pending", "pending")
	cmd, receipt := h.latest()
	if cmd.Revision != 5 || len(cmd.Pots) != 2 {
		t.Fatalf("incomplete target: %+v", cmd)
	}
	duplicate := receipt
	duplicate.Results = []protocol.PotResult{receipt.Results[0], receipt.Results[0]}
	h.receive("result", duplicate)
	h.check(5, 2, "pending", "pending")
	h.receive("result", receipt)
	h.check(5, 5, "synced", "running")
	h.request("DELETE", path, "", 200)
	h.check(6, 5, "pending", "")
}

func TestPotTemplateUpdatesAllReferencingNodesAtomically(t *testing.T) {
	h := newPotHarness(t)
	template := store.PotTemplate{Base: store.NewBase(), Name: "old", YAML: "old", Version: 1}
	other := store.Node{Base: store.Base{ID: "zz-last"}, Name: "other"}
	unrelated := store.Node{Base: store.NewBase(), Name: "unrelated"}
	for _, row := range []any{&template, &other, &unrelated} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{h.nodeID, h.nodeID, other.ID} {
		pot := store.PotInstance{Base: store.NewBase(), NodeID: id, TemplateID: &template.ID, ServiceCode: "web-template",
			Name: "template", Port: 8100 + i, DesiredStatus: "running", ActualStatus: "running"}
		if err := h.db.Create(&pot).Error; err != nil {
			t.Fatal(err)
		}
	}
	h.send()
	_, old := h.latest()
	h.receive("result", old)
	path := "/templates/" + template.ID
	const body = `{"name":"changed","yaml":"name: changed\nlisten: {port: 8080}\npages: [{path: /}]\n"}`
	h.request("DELETE", path, "", 409)
	if err := h.db.Exec(`CREATE TRIGGER reject_last BEFORE UPDATE OF pot_revision ON nodes
		WHEN OLD.id = 'zz-last' BEGIN SELECT RAISE(ABORT, 'cannot commit'); END`).Error; err != nil {
		t.Fatal(err)
	}
	h.request("PUT", path, body, 500)
	h.check(1, 1, "synced", "running")
	if err := h.db.First(&template).Error; err != nil || template.Version != 1 || template.Name != "old" || len(h.socket.sent) != 1 {
		t.Fatalf("rolled-back template: %+v (%v)", template, err)
	}
	if err := h.db.Exec("DROP TRIGGER reject_last").Error; err != nil {
		t.Fatal(err)
	}
	h.request("PUT", path, body, 200)
	h.check(2, 1, "pending", "running")
	if err := h.db.First(&other).Error; err != nil || other.PotRevision != 2 || other.PotSyncStatus != "pending" {
		t.Fatalf("offline target not advanced: %+v (%v)", other, err)
	}
	if err := h.db.First(&unrelated).Error; err != nil || unrelated.PotRevision != 1 {
		t.Fatalf("unrelated node changed: %+v (%v)", unrelated, err)
	}
	cmd, latest := h.latest()
	if len(cmd.Pots) != 3 || len(h.socket.sent) != 2 || cmd.Revision != 2 {
		t.Fatalf("expected exactly one full snapshot: %+v", cmd)
	}
	for _, p := range cmd.Pots {
		if p.Service == "web-template" && (p.Template == nil || p.Template.Name != "changed" || p.Template.Version != 2) {
			t.Fatalf("missing template update: %+v", p.Template)
		}
	}
	h.receive("result", latest)
	h.check(2, 2, "synced", "running")
}

func TestPotUnsupportedWaitsForNewRevision(t *testing.T) {
	h := newPotHarness(t)
	h.send()
	_, failed := h.latest()
	failed.Success = false
	failed.Results[0] = protocol.PotResult{PotID: h.potID, Status: "unsupported", Error: "missing service"}
	h.receive("result", failed)
	h.client.pots.retryAt = time.Time{}
	h.heartbeat(failed)
	if h.check(1, 0, "error", "unsupported").PotSyncError != "missing service" || len(h.socket.sent) != 1 {
		t.Fatal("unsupported service was retried or its error was lost")
	}
	h.request("POST", "/pots/"+h.potID+"/stop", "", 200)
	_, stopped := h.latest()
	h.receive("result", stopped)
	h.check(2, 2, "synced", "stopped")
}

func TestPotDashboardCountsMatchingStatusWithUnconfirmedRevision(t *testing.T) {
	h := newPotHarness(t)
	if err := h.db.AutoMigrate(&store.Alert{}, &store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.GET("/summary", h.api.dashboardSummary)
	check := func(want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest("GET", "/summary", nil))
		var body struct {
			Data struct {
				Count *int `json:"unsettled_pots"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Data.Count == nil || *body.Data.Count != want {
			t.Fatalf("unexpected summary: %s", rec.Body)
		}
	}
	h.send()
	_, r := h.latest()
	h.receive("result", r)
	check(0)
	if err := store.AdvancePotRevision(h.db, h.nodeID); err != nil {
		t.Fatal(err)
	}
	h.check(2, 1, "pending", "running")
	check(1)
}

func TestPotTemplateBindingTracksOnlyTheSelectedTemplate(t *testing.T) {
	h := newPotHarness(t)
	a := store.PotTemplate{Base: store.NewBase(), Name: "first", YAML: "first"}
	b := store.PotTemplate{Base: store.NewBase(), Name: "second", YAML: "second"}
	for _, row := range []any{&a, &b, &store.PotService{Code: "web-template", Name: "web-template", DefaultPort: 9090}} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	h.request("POST", "/pots", `{"node_id":"`+h.nodeID+`","service_code":"web-template","name":"web","template_id":"`+a.ID+`"}`, 201)
	check := func(revision int64, templateID string) string {
		t.Helper()
		cmd, _ := h.latest()
		for _, p := range cmd.Pots {
			if p.Template != nil && p.Template.ID == templateID && cmd.Revision == revision {
				return p.ID
			}
		}
		t.Fatalf("unexpected binding at %d: %+v", revision, cmd)
		return ""
	}
	path := "/pots/" + check(2, a.ID)
	h.request("PUT", path, `{"template_id":"missing"}`, 404)
	h.check(2, 0, "pending", "pending")
	h.request("PUT", path, `{"template_id":"`+b.ID+`"}`, 200)
	check(3, b.ID)
	h.request("DELETE", "/templates/"+a.ID, "", 200)
	h.request("DELETE", "/templates/"+b.ID, "", 409)
	h.check(3, 0, "pending", "pending")
}

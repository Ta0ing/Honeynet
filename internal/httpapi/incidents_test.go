package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

type incidentFixture struct {
	*testing.T
	db     *gorm.DB
	router http.Handler
	tokens map[string]string
}

func incidentTestRouter(t *testing.T, db *gorm.DB, users map[string]string) *incidentFixture {
	api := &API{db: db, tokens: NewTokenManager("incident-test-secret", time.Minute)}
	api.cfg.CORSOrigins = []string{"http://localhost"}
	f := &incidentFixture{t, db, api.consoleRouter(), map[string]string{}}
	for role := range users {
		token, _, err := api.tokens.Issue(AuthUser{ID: users[role], Role: role})
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[role] = token
	}
	return f
}

func newIncidentFixture(t *testing.T) *incidentFixture {
	t.Helper()
	db := authTestDB(t)
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	if err := db.AutoMigrate(&store.Alert{}, &store.Incident{}, &store.IncidentAlert{}); err != nil {
		t.Fatal(err)
	}
	f := incidentTestRouter(t, db, map[string]string{"operator": "operator-account", "admin": "admin-account", "viewer": "viewer-account", "unknown": "unknown-account"})
	now := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)
	for _, v := range []struct {
		id, event, ip, service string
		offset                 time.Duration
	}{
		{"a", "event-a", "192.0.2.10", "http", 0},
		{"b", "event-b", "192.0.2.10", "http", 15 * time.Minute},
		{"c", "event-c", "192.0.2.10", "http", -15 * time.Minute},
		{"d", "event-c", "192.0.2.10", "http", -15 * time.Minute},
		{"old", "event-old", "192.0.2.10", "http", -15*time.Minute - time.Second},
		{"ip", "event-ip", "192.0.2.100", "http", 0},
		{"service", "event-service", "192.0.2.10", "https", 0},
		{"same", "event-a", "192.0.2.10", "http", 0},
		{"missing", "", "192.0.2.10", "http", 0},
		{"invalid", "event-x", "private-ip", "http", 0},
	} {
		a := store.Alert{Base: store.Base{ID: v.id, CreatedAt: now.Add(v.offset)}, RuleID: "r-" + v.id, Fingerprint: "private-" + v.id,
			EventID: v.event, SourceIP: v.ip, Service: v.service, Level: "high", Title: "private-name", Description: "private-credentials"}
		if err := db.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *incidentFixture) request(role, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if role != "" {
		req.Header.Set("Authorization", "Bearer "+f.tokens[role])
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *incidentFixture) check(role, method, path, body string, status int, result any) string {
	f.Helper()
	rec := f.request(role, method, path, body)
	if rec.Code != status || strings.Contains(rec.Body.String(), "private-") || strings.Contains(rec.Body.String(), "-account") {
		f.Fatalf("%s %s returned %d, expected %d: %s", method, path, rec.Code, status, rec.Body)
	}
	if result != nil {
		if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			f.Fatal("incident response must be private")
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &struct{ Data any }{result}); err != nil {
			f.Fatal(err)
		}
	}
	return rec.Body.String()
}

const incidentSelection = `{"anchor_id":"a","alert_ids":["b","c","d"]}`

func TestIncidentReviewArchiveAndAccess(t *testing.T) {
	f := newIncidentFixture(t)
	const path = "/alerts/a/related"
	f.check("", "GET", "/incidents", "", 401, nil)
	f.check("unknown", "GET", "/incidents", "", 403, nil)
	f.check("viewer", "GET", path, "", 403, nil)
	f.check("viewer", "POST", "/incidents", incidentSelection, 403, nil)
	f.check("admin", "GET", "/alerts/invalid/related", "", 400, nil)
	f.check("admin", "GET", "/alerts/none/related", "", 404, nil)
	for i, id := range []string{"b", "d", "c"} {
		var got struct {
			Anchor store.IncidentAlert
			Items  []store.IncidentAlert
			Total  int
		}
		f.check("operator", "GET", fmt.Sprintf("%s?page_size=1&page=%d", path, i+1), "", 200, &got)
		if got.Anchor.AlertID != "a" || got.Total != 3 || len(got.Items) != 1 || got.Items[0].AlertID != id {
			t.Fatalf("incorrect candidate page %+v", got)
		}
	}
	var item store.Incident
	f.check("operator", "POST", "/incidents", incidentSelection, 201, &item)
	if item.ID == "" || item.AlertCount != 4 || item.EventCount != 3 || item.LastAt.Sub(item.FirstAt) != 30*time.Minute {
		t.Fatalf("incorrect snapshot %+v", item)
	}
	detail := "/incidents/" + item.ID
	if !strings.Contains(f.check("admin", "GET", "/alerts/c/related", "", 200, nil), item.ID) {
		t.Fatal("linked alert did not resolve to the original incident")
	}
	f.check("viewer", "PUT", detail+"/archive", "", 403, nil)
	f.check("admin", "PUT", detail+"/archive", "", 200, nil)
	f.check("operator", "PUT", detail+"/archive", "", 409, nil)
	f.check("admin", "PUT", "/incidents/gone/archive", "", 404, nil)
	f.check("viewer", "GET", "/incidents/gone", "", 404, nil)
	f.check("viewer", "GET", "/incidents?status=other", "", 400, nil)
	for _, state := range []string{"open", "archived"} {
		var page struct{ Total int }
		f.check("viewer", "GET", "/incidents?status="+state, "", 200, &page)
		if (state == "open" && page.Total != 0) || (state == "archived" && page.Total != 1) {
			t.Fatal("wrong archive filter")
		}
	}
	var changed int64
	if err := f.db.Model(&store.Alert{}).Where("status <> 'new' OR acked_at IS NOT NULL").Count(&changed).Error; err != nil || changed != 0 {
		t.Fatal("archiving acknowledged an alert", err)
	}
	if err := f.db.Delete(&store.Alert{}, "id = ?", "b").Error; err != nil {
		t.Fatal(err)
	}
	var got struct {
		Incident store.Incident
		Items    []store.IncidentAlert
	}
	f.check("viewer", "GET", detail, "", 200, &got)
	if got.Incident.ArchivedAt == nil || len(got.Items) != 4 || got.Items[3].EventID != "event-b" || got.Items[3].RuleID != "r-b" {
		t.Fatalf("lost archive membership %+v", got)
	}
	var logs []store.AuditLog
	if err := f.db.Where("action <> ?", "AUTH_DENIED").Order("created_at").Find(&logs).Error; err != nil || len(logs) != 2 || logs[0].UserID != "operator-account" || logs[1].UserID != "admin-account" {
		t.Fatalf("incorrect audits %v, %d", err, len(logs))
	}
	for _, log := range logs {
		s := string(log.Detail)
		if !strings.Contains(s, item.ID) || strings.Contains(s, "private-") || strings.Contains(s, "192.0.2.") {
			t.Fatal("unsafe or incomplete audit")
		}
	}
}

func TestIncidentRejectsInvalidAndStaleSelections(t *testing.T) {
	f := newIncidentFixture(t)
	for _, input := range []string{`{}`, `{"anchor_id":"a","alert_ids":["a"]}`, `{"anchor_id":"a","alert_ids":["b","b"]}`,
		`{"anchor_id":"a","alert_ids":["b"],"ack":true}`, incidentSelection + "{}"} {
		f.check("operator", "POST", "/incidents", input, 400, nil)
	}
	for _, id := range []string{"gone", "old", "ip", "service", "same", "missing", "invalid"} {
		f.check("operator", "POST", "/incidents", fmt.Sprintf(`{"anchor_id":"a","alert_ids":["b",%q]}`, id), 409, nil)
	}
	if err := f.db.Exec("CREATE TRIGGER fail_link BEFORE INSERT ON incident_alerts BEGIN SELECT RAISE(ABORT, 'private-sql'); END").Error; err != nil {
		t.Fatal(err)
	}
	f.check("admin", "POST", "/incidents", incidentSelection, 503, nil)
	var total int64
	if err := f.db.Model(&store.Incident{}).Count(&total).Error; err != nil || total != 0 {
		t.Fatal("partial or rejected incident persisted", err)
	}
	if err := f.db.Migrator().DropTable(&store.IncidentAlert{}); err != nil {
		t.Fatal(err)
	}
	f.check("operator", "GET", "/alerts/a/related", "", 503, nil)
}

func TestIncidentConcurrentSelectionAndArchive(t *testing.T) {
	f := newIncidentFixture(t)
	checkIncidents(t, &API{db: f.db})
}

// Exercise the same race on SQLite and the MySQL upgrade fixture. Each run
// owns a separate synthetic service, user IDs and alert IDs.
func checkIncidents(t *testing.T, api *API) {
	t.Helper()
	users := map[string]string{"admin": uuid.NewString(), "operator": uuid.NewString()}
	f := incidentTestRouter(t, api.db, users)
	service := "http-" + uuid.NewString()
	now := time.Now().UTC().Truncate(time.Second)
	ids := []string{uuid.NewString(), uuid.NewString(), uuid.NewString()}
	t.Cleanup(func() {
		for _, err := range []error{
			f.db.Where("alert_id IN ?", ids).Delete(&store.IncidentAlert{}).Error,
			f.db.Unscoped().Where("anchor_id IN ?", ids).Delete(&store.Incident{}).Error,
			f.db.Unscoped().Where("id IN ?", ids).Delete(&store.Alert{}).Error,
			f.db.Unscoped().Where("user_id IN ?", []string{users["admin"], users["operator"]}).Delete(&store.AuditLog{}).Error,
		} {
			if err != nil {
				t.Error(err)
			}
		}
	})
	for i, id := range ids {
		a := store.Alert{Base: store.Base{ID: id, CreatedAt: now}, SourceIP: "2001:db8::100", Service: service,
			EventID: uuid.NewString(), Fingerprint: id, Level: "medium"}
		if i == 2 {
			a.Service = strings.ToUpper(service)
		}
		if err := f.db.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
	}
	var related struct {
		Items []store.IncidentAlert
		Total int
	}
	f.check("operator", "GET", "/alerts/"+ids[0]+"/related", "", 200, &related)
	if related.Total != 1 || len(related.Items) != 1 || related.Items[0].AlertID != ids[1] {
		t.Fatalf("unexpected related alerts %+v", related)
	}
	race := func(method, path, payload string, want int) {
		t.Helper()
		results := make(chan int, 2)
		for _, role := range []string{"admin", "operator"} {
			go func() { results <- f.request(role, method, path, payload).Code }()
		}
		a, b := <-results, <-results
		if !(a == want && b == 409 || b == want && a == 409) {
			t.Fatalf("concurrent %s returned %d and %d", method, a, b)
		}
	}
	selection := func(a, b string) string {
		return fmt.Sprintf(`{"anchor_id":%q,"alert_ids":[%q]}`, a, b)
	}
	race("POST", "/incidents", selection(ids[0], ids[1]), 201)
	var rows []store.Incident
	if err := f.db.Where("anchor_id = ?", ids[0]).Find(&rows).Error; err != nil || len(rows) != 1 || rows[0].EventCount != 2 {
		t.Fatal("missing or duplicate incident", err)
	}
	race("PUT", "/incidents/"+rows[0].ID+"/archive", "", 200)
	f.check("operator", "POST", "/incidents", selection(ids[1], ids[0]), 409, nil)
}

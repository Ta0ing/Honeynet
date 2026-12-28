package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func soarConsole(t *testing.T, api *API, prefix string) func(string, string, string, string, int, any) {
	t.Helper()
	api.cfg.CORSOrigins = []string{"http://localhost"}
	router := api.consoleRouter()
	return func(role, method, path, body string, status int, out any) {
		t.Helper()
		token, _, err := api.tokens.Issue(AuthUser{ID: "account", Role: role})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, "/api/v1"+prefix+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s returned %d; expected %d", method, path, rec.Code, status)
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), &struct{ Data any }{out}); err != nil {
				t.Fatal(err)
			}
		}
		raw := rec.Body.String()
		if strings.Contains(raw, "private-") || strings.Contains(raw, "https://") {
			t.Fatal("SOAR endpoint or secret exposed")
		}
	}
}

func TestSOARChannelRequiresExplicitActivation(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AlertChannel{}); err != nil {
		t.Fatal(err)
	}
	var traces bytes.Buffer
	db = db.Session(&gorm.Session{Logger: logger.New(log.New(&traces, "", 0), logger.Config{LogLevel: logger.Info})})
	api := &API{db: db, tokens: NewTokenManager("soar-test-secret", time.Minute)}
	call := soarConsole(t, api, "/alert-channels")
	const config = `{"url":"https://127.0.0.1:1/private-hook","secret":"private-synthetic-key-for-testing-only"}`
	body := fmt.Sprintf(`{"type":"soar","name":"SOAR","config":%s}`, config)
	for _, role := range []string{"operator", "viewer"} {
		call(role, "POST", "", body, 403, nil)
		call(role, "PUT", "/id", body, 403, nil)
		call(role, "POST", "/id/test", "", 403, nil)
	}
	type view struct {
		ID        string
		Enabled   bool
		Config    map[string]string
		UpdatedAt time.Time `json:"updated_at"`
	}
	var item view
	call("admin", "POST", "", body, 201, &item)
	if item.Enabled || item.ID == "" || item.Config["url"] != "********" || item.Config["secret"] != "********" {
		t.Fatal("SOAR enabled by default or unmasked")
	}
	path := "/" + item.ID
	initial := item.UpdatedAt
	call("admin", "POST", path+"/test", "", 409, nil)
	call("admin", "PUT", path, `{"type":"webhook"}`, 400, nil)
	call("admin", "PUT", path, `{"enabled":true,"config":{"url":"","secret":"********"}}`, 200, &item)
	if !item.Enabled {
		t.Fatal("SOAR was not explicitly enabled")
	}
	call("admin", "PUT", path, `{"enabled":false}`, 200, &item)
	if initial.IsZero() || !item.UpdatedAt.After(initial) {
		t.Fatal("SOAR edit version did not advance")
	}
	stale := fmt.Sprintf(`{"name":"stale edit","enabled":true,"updated_at":%q}`, initial.Format(time.RFC3339Nano))
	call("admin", "PUT", path, stale, 409, nil)
	// Simulate another admin rotating the key after our read but before the
	// UPDATE. Even clients without an edit timestamp cannot undo that write.
	rotated := strings.Replace(config, "private-synthetic", "private-rotated", 1)
	if err := db.Callback().Update().Before("gorm:update").Register("test:rotate-channel", func(tx *gorm.DB) {
		if tx.Statement.Table == "alert_channels" {
			tx.AddError(tx.Session(&gorm.Session{NewDB: true}).Exec(
				"UPDATE alert_channels SET config = ?, updated_at = ? WHERE id = ?",
				rotated, item.UpdatedAt.Add(time.Second), item.ID).Error)
		}
	}); err != nil {
		t.Fatal(err)
	}
	call("admin", "PUT", path, `{"name":"late rename"}`, 409, nil)
	var latest store.AlertChannel
	if err := db.First(&latest, "id = ?", item.ID).Error; err != nil || string(latest.Config) != rotated || latest.Name != "SOAR" {
		t.Fatal("late edit overwrote the concurrent key rotation")
	}
	var records []view
	call("viewer", "GET", "", "", 200, &records)
	if len(records) != 1 || records[0].Enabled || records[0].Config["secret"] != "********" {
		t.Fatal("SOAR channel state or masking changed")
	}
	var logs []store.AuditLog
	if err := db.Where("action IN ?", []string{"POST", "PUT", "DELETE"}).Find(&logs).Error; err != nil || len(logs) != 3 {
		t.Fatal("SOAR mutation audit count", len(logs), err)
	}
	for _, entry := range logs {
		detail := string(entry.Detail)
		if strings.Contains(detail, "private-") || strings.Contains(detail, "config") || !strings.Contains(detail, item.ID) {
			t.Fatal("SOAR audit disclosed private config or omitted identifier")
		}
	}
	var deniedCount int64
	if err := db.Model(&store.AuditLog{}).Where("action = ?", "AUTH_DENIED").Count(&deniedCount).Error; err != nil || deniedCount == 0 {
		t.Fatal("expected AUTH_DENIED audit entries for forbidden SOAR calls", deniedCount, err)
	}
	if strings.Contains(traces.String(), "private-") {
		t.Fatal("database logs exposed SOAR config")
	}
}

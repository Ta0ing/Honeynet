package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func alertContextTestAPI(t *testing.T) (*gorm.DB, func(string, int) map[string]any) {
	t.Helper()
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.Alert{}, &store.AlertRule{}, &store.DetectionRule{}, &store.AlertDelivery{}); err != nil {
		t.Fatal(err)
	}
	api := &API{db: db, tokens: NewTokenManager("a-test-secret-that-is-long-enough", time.Minute)}
	api.cfg.CORSOrigins = []string{"http://localhost"}
	router := api.consoleRouter()
	token, _, err := api.tokens.Issue(AuthUser{ID: "viewer", Role: "viewer"})
	if err != nil {
		t.Fatal(err)
	}
	return db, func(id string, want int) map[string]any {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/alerts/"+id+"/context?include_sensitive=true", nil)
		if want != http.StatusUnauthorized {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, request)
		if rec.Code != want || strings.Contains(rec.Body.String(), "private") {
			t.Fatalf("status=%d, want %d, body=%s", rec.Code, want, rec.Body)
		}
		if want != http.StatusUnauthorized && !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("alert context should not be cached")
		}
		var response map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if want != http.StatusOK {
			if response["data"] != nil {
				t.Fatalf("partial context on error: %v", response)
			}
			return response
		}
		return response["data"].(map[string]any)
	}
}

func TestAlertContextProjection(t *testing.T) {
	db, get := alertContextTestAPI(t)
	when := time.Date(2026, 12, 12, 3, 30, 0, 0, time.UTC)
	stamp := when.Format(time.RFC3339)
	for _, record := range []any{
		&store.Alert{Base: store.Base{ID: "a"}, RuleID: "rule", Title: "private historical name", Status: "acked", AckedAt: &when, AckedBy: "private user", Description: "private description"},
		&store.DetectionRule{Base: store.Base{ID: "rule"}, Name: "现用名称", RuleKey: "key", Patterns: []byte("[]"), OriginalCondition: "private content"},
		&store.AlertDelivery{Base: store.Base{ID: "1", CreatedAt: when}, AlertID: "a", ChannelID: "private-id", ChannelName: "值班组", ChannelType: "wecom", Status: "sent", Attempt: 2, LastAttempt: &when, DeliveredAt: &when, NextAttempt: when},
		&store.AlertDelivery{Base: store.Base{ID: "2", CreatedAt: when}, AlertID: "a", ChannelID: "2", ChannelName: "https://private.invalid", ChannelType: "webhook", Status: "retrying", Attempt: 1, LastAttempt: &when, NextAttempt: when, LastError: "private token"},
		&store.AlertDelivery{Base: store.Base{ID: "3", CreatedAt: when}, AlertID: "a", ChannelID: "3", ChannelName: "private@example.org", ChannelType: "email", Status: "pending", LastAttempt: &when, NextAttempt: when},
		&store.AlertDelivery{Base: store.NewBase(), AlertID: "b", ChannelID: "2", ChannelName: "private other alert"},
	} {
		if err := db.Create(record).Error; err != nil {
			t.Fatal(err)
		}
	}
	get("a", http.StatusUnauthorized)
	if err := db.Exec("PRAGMA query_only = ON").Error; err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"alert_id": "a", "status": "acked", "acked_at": stamp,
		"rule": map[string]any{"kind": "detection", "current_name": "现用名称"},
		"deliveries": []any{
			map[string]any{"channel_name": "值班组", "channel_type": "wecom", "status": "sent", "attempt": float64(2), "last_attempt": stamp, "delivered_at": stamp},
			map[string]any{"channel_name": "", "channel_type": "webhook", "status": "retrying", "attempt": float64(1), "last_attempt": stamp, "next_attempt": stamp},
			map[string]any{"channel_name": "", "channel_type": "email", "status": "pending", "attempt": float64(0), "next_attempt": stamp},
		},
	}
	if got := get("a", http.StatusOK); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestAlertContextRuleResolution(t *testing.T) {
	db, get := alertContextTestAPI(t)
	for _, item := range []any{
		&store.Alert{Base: store.Base{ID: "legacy"}, Status: "acked", Fingerprint: "legacy"},
		&store.Alert{Base: store.Base{ID: "a"}, RuleID: "rule", Fingerprint: "a"},
		&store.AlertRule{Base: store.Base{ID: "rule"}, Name: "短时多次访问"},
	} {
		if err := db.Create(item).Error; err != nil {
			t.Fatal(err)
		}
	}
	check := func(id string, rule map[string]any) {
		t.Helper()
		got := get(id, http.StatusOK)
		if !reflect.DeepEqual(got["rule"], rule) || !reflect.DeepEqual(got["deliveries"], []any{}) || got["acked_at"] != nil {
			t.Fatalf("unexpected context: %v", got)
		}
	}
	check("legacy", map[string]any{"kind": "none"})
	check("a", map[string]any{"kind": "threshold", "current_name": "短时多次访问"})
	if err := db.Create(&store.DetectionRule{Base: store.Base{ID: "rule"}, Name: "private collision", RuleKey: "key", Patterns: []byte("[]")}).Error; err != nil {
		t.Fatal(err)
	}
	check("a", map[string]any{"kind": "ambiguous"})
	for _, record := range []any{&store.DetectionRule{}, &store.AlertRule{}} {
		if err := db.Delete(record, "id = ?", "rule").Error; err != nil {
			t.Fatal(err)
		}
	}
	check("a", map[string]any{"kind": "missing"})
	if got := get("gone", http.StatusNotFound); got["code"] != "ALERT_NOT_FOUND" {
		t.Fatalf("unexpected missing alert: %v", got)
	}
}

func TestAlertContextReadFailures(t *testing.T) {
	for _, table := range []string{"alerts", "alert_deliveries"} {
		t.Run(table, func(t *testing.T) {
			db, get := alertContextTestAPI(t)
			if err := db.Create(&store.Alert{Base: store.Base{ID: "a"}}).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Callback().Query().Before("gorm:query").Register("test:alert_context", func(tx *gorm.DB) {
				if tx.Statement.Table == table {
					tx.AddError(errors.New("private database failure"))
				}
			}); err != nil {
				t.Fatal(err)
			}
			if got := get("a", http.StatusServiceUnavailable); got["code"] != "ALERT_QUERY_FAILED" {
				t.Fatalf("unexpected error: %v", got)
			}
		})
	}
}

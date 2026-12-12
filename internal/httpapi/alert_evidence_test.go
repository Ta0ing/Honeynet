package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// The link must identify the one triggering event even if a newer event
// shares the source. A missing reference is never resolved by source.
func TestAlertEvidenceLinkAndDisclosure(t *testing.T) {
	for _, backend := range []string{"mysql", "clickhouse"} {
		t.Run(backend, func(t *testing.T) {
			api, db, event := newEventViewTestAPI(t, backend == "clickhouse")
			api.cfg.RedactSensitiveEvents = true
			other := event
			other.EventID = uuid.NewString()
			other.Timestamp = event.Timestamp.Add(time.Minute)
			if backend == "clickhouse" {
				stub := newIngestAnalyticsStub()
				for _, item := range []store.AttackEvent{event, other} {
					stub.events[item.EventID] = analytics.FromAttackEvent(item)
				}
				api.analytics = stub
			} else if err := db.Create(&other).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.AutoMigrate(&store.Alert{}); err != nil {
				t.Fatal(err)
			}
			alerts := []store.Alert{
				{Base: store.NewBase(), EventID: event.EventID, SourceIP: event.SrcIP, Fingerprint: "linked", Title: "linked"},
				{Base: store.NewBase(), SourceIP: event.SrcIP, Fingerprint: "legacy", Title: "legacy"},
			}
			if err := db.Create(&alerts).Error; err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/alerts", nil)
			api.listAlerts(ctx)
			var result struct{ Data struct{ Items []store.Alert } }
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || len(result.Data.Items) != 2 {
				t.Fatalf("alert list: %s, err=%v", rec.Body, err)
			}
			evidence := map[string]string{}
			for _, item := range result.Data.Items {
				evidence[item.Title] = item.EventID
			}
			if evidence["linked"] != event.EventID || evidence["legacy"] != "" {
				t.Fatalf("incorrect link: %v", evidence)
			}
			path := "/api/v1/events/" + evidence["linked"]
			status, response := callEventViewHandler(t, api, "viewer", path, "", false)
			document := eventResponseDocument(t, response, false)
			if status != http.StatusOK || document["event_id"] != event.EventID {
				t.Fatalf("status=%d, event_id=%v", status, document["event_id"])
			}
			assertEventDocumentRedacted(t, document)
			status, _ = callEventViewHandler(t, api, "viewer", path, "?include_sensitive=true", false)
			if status != http.StatusForbidden {
				t.Fatalf("viewer reveal status=%d", status)
			}
			status, response = callEventViewHandler(t, api, "operator", path, "?include_sensitive=true", false)
			if status != http.StatusOK || eventResponseDocument(t, response, false)["sensitive_reveal_audited"] != true {
				t.Fatalf("operator reveal status=%d", status)
			}
			var logs []store.AuditLog
			if err := db.Where("action = ?", "READ").Find(&logs).Error; err != nil || len(logs) != 1 || !strings.Contains(string(logs[0].Detail), event.EventID) {
				t.Fatalf("expected a single READ for %s, got %d, err=%v", event.EventID, len(logs), err)
			}
			status, response = callEventViewHandler(t, api, "viewer", "/api/v1/events/"+uuid.NewString(), "", false)
			if status != http.StatusNotFound || response["code"] != "EVENT_NOT_FOUND" {
				t.Fatalf("missing event: status=%d, response=%v", status, response)
			}
		})
	}
}

func TestAlertEvidenceQueryUnavailable(t *testing.T) {
	api, db, event := newEventViewTestAPI(t, false)
	if err := db.Callback().Query().Before("gorm:query").Register("test:event_read_error", func(tx *gorm.DB) {
		tx.AddError(errors.New("injected read error"))
	}); err != nil {
		t.Fatal(err)
	}
	status, response := callEventViewHandler(t, api, "viewer", "/api/v1/events/"+event.EventID, "", false)
	if status != http.StatusServiceUnavailable || response["code"] != "EVENT_QUERY_FAILED" {
		t.Fatalf("query failure reported as missing: status=%d response=%v", status, response)
	}
}

func TestAlertEvidenceSourceWindow(t *testing.T) {
	api, db, event := newEventViewTestAPI(t, false)
	for _, change := range []func(*store.AttackEvent){
		func(e *store.AttackEvent) { e.SrcIP += "0" },
		func(e *store.AttackEvent) { e.Timestamp = event.Timestamp.Add(-16 * time.Minute) },
	} {
		other := event
		other.EventID = uuid.NewString()
		change(&other)
		if err := db.Create(&other).Error; err != nil {
			t.Fatal(err)
		}
	}
	from := event.Timestamp.Add(-15 * time.Minute).Truncate(time.Millisecond)
	to := event.Timestamp.Add(15 * time.Minute).Truncate(time.Millisecond)
	query := "?" + url.Values{
		"src_ip": {event.SrcIP},
		"from":   {from.Format(time.RFC3339Nano)},
		"to":     {to.Format(time.RFC3339Nano)},
	}.Encode()
	for _, mode := range []string{"", "&src_ip_match=contains", "&src_ip_match=exact"} {
		status, response := callEventViewHandler(t, api, "viewer", "/api/v1/events", query+mode, true)
		if status != http.StatusOK {
			t.Fatalf("mode=%q: status=%d", mode, status)
		}
		want := 2
		if mode == "&src_ip_match=exact" {
			want = 1
			if eventResponseDocument(t, response, true)["event_id"] != event.EventID {
				t.Fatal("wrong event for exact source and time")
			}
		}
		if total := response["data"].(map[string]any)["total"]; total != float64(want) {
			t.Fatalf("mode=%q total=%v, want %d", mode, total, want)
		}
	}
	stub := &cursorEventAnalyticsStub{event: analytics.FromAttackEvent(event)}
	api.analytics = stub
	for _, bad := range []string{"?src_ip_match=exact", query + "&src_ip_match=unsupported"} {
		if status, _ := callEventViewHandler(t, api, "viewer", "/api/v1/events", bad, true); status != http.StatusBadRequest || stub.calls != 0 {
			t.Fatalf("invalid source filter reached storage: status=%d calls=%d", status, stub.calls)
		}
	}
	status, _ := callEventViewHandler(t, api, "viewer", "/api/v1/events", query+"&src_ip_match=exact", true)
	filter := stub.lastFilter
	if status != http.StatusOK || filter.SourceIP != "" || filter.ExactSourceIP != event.SrcIP || !filter.From.Equal(from) || !filter.To.Equal(to) {
		t.Fatalf("incorrect ClickHouse source filter: status=%d filter=%+v", status, filter)
	}
}

func TestAlertEvidenceNoCacheAndAuditFailure(t *testing.T) {
	for _, backend := range []string{"mysql", "clickhouse"} {
		t.Run(backend, func(t *testing.T) {
			api, db, event := newEventViewTestAPI(t, backend == "clickhouse")
			api.cfg.RedactSensitiveEvents = true
			if err := db.Callback().Create().Before("gorm:create").Register("test:reject_reveal_audit", func(tx *gorm.DB) {
				tx.AddError(errors.New("audit unavailable"))
			}); err != nil {
				t.Fatal(err)
			}
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(userContextKey, AuthUser{ID: "operator-1", Role: "operator"})
			})
			router.GET("/events", api.listEvents)
			router.GET("/events/:id", api.getEvent)
			for _, path := range []string{"/events", "/events/" + event.EventID} {
				for _, reveal := range []bool{false, true} {
					url := path
					if reveal {
						url += "?include_sensitive=true"
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
					if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
						t.Fatalf("%s allows a cached replay", url)
					}
					if strings.Contains(rec.Body.String(), "server-secret") || strings.Contains(rec.Body.String(), "raw-token") {
						t.Fatalf("%s returned unaudited evidence", url)
					}
					if reveal {
						if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "AUDIT_UNAVAILABLE") {
							t.Fatalf("%s: expected a failed audit, got %d", url, rec.Code)
						}
					} else if rec.Code != http.StatusOK {
						t.Fatalf("%s: redacted view failed with %d", url, rec.Code)
					}
				}
			}
		})
	}
}

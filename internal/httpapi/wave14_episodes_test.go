package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type episodeAnalyticsStub struct {
	analytics.Store
	events []analytics.Event
}

func (s episodeAnalyticsStub) List(_ context.Context, f analytics.EventFilter) (analytics.EventPage, error) {
	items := make([]analytics.Event, 0)
	for _, ev := range s.events {
		if f.ExactSourceIP != "" && ev.SourceIP != f.ExactSourceIP {
			continue
		}
		if !f.From.IsZero() && ev.EventTime.Before(f.From) {
			continue
		}
		if !f.To.IsZero() && ev.EventTime.After(f.To) {
			continue
		}
		items = append(items, ev)
	}
	return analytics.EventPage{Items: items, Total: uint64(len(items))}, nil
}

func newWave14EpisodeTestRouter(t *testing.T, withAnalytics bool) (*gin.Engine, *gorm.DB, *API, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&store.User{}, &store.AuditLog{}, &store.Node{}, &store.AttackEvent{}, &store.Alert{}, &store.AttackEpisode{}, &store.AttackerDossier{}); err != nil {
		t.Fatal(err)
	}
	admin := store.User{Base: store.NewBase(), Username: "ep-admin", PasswordHash: "x", Role: "admin", Enabled: true, TokenVersion: 1}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	tm := NewTokenManager("wave14-episode-test-secret-0123456789abcdef", time.Hour).WithUserStore(db)
	token, _, err := tm.Issue(AuthUser{ID: admin.ID, Username: admin.Username, Role: admin.Role, TokenVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	api := &API{cfg: config.Config{Version: "1.1.0", RedactSensitiveEvents: true}, db: db, tokens: tm}
	if withAnalytics {
		api.analytics = episodeAnalyticsStub{}
	}
	r := gin.New()
	r.Use(requestID())
	authed := r.Group("/api/v1")
	authed.Use(tm.Middleware())
	authed.GET("/episodes", api.listEpisodes)
	authed.GET("/episodes/:id", api.getEpisode)
	return r, db, api, token
}

func TestWave14EpisodesFiltersStageCountsAndSummary(t *testing.T) {
	r, db, _, token := newWave14EpisodeTestRouter(t, false)
	now := time.Now().UTC().Truncate(time.Second)

	eps := []store.AttackEpisode{
		{
			Base: store.NewBase(), NetworkDomainID: "dom-a", DossierID: "d-1", SourceIP: "198.51.100.10",
			ActiveSlot: boolPtr(true), Stage: "credential_access", Status: "active", RiskScore: 85,
			ActorClass: "interactive_human", RawEventCount: 12, AlertCount: 3, DistinctServices: 2, DistinctTargets: 2,
			CanaryIDs: datatypes.JSON(`["canary-9"]`), MITRETechniques: datatypes.JSON(`["T1110"]`),
			FirstSeenAt: now.Add(-2 * time.Hour), LastSeenAt: now.Add(-30 * time.Minute),
		},
		{
			Base: store.NewBase(), NetworkDomainID: "dom-a", DossierID: "d-2", SourceIP: "198.51.100.20",
			ActiveSlot: boolPtr(true), Stage: "recon", Status: "active", RiskScore: 30,
			ActorClass: "mass_scanner", RawEventCount: 4, AlertCount: 0, DistinctServices: 1, DistinctTargets: 1,
			CanaryIDs: datatypes.JSON(`[]`), MITRETechniques: datatypes.JSON(`["T1595"]`),
			FirstSeenAt: now.Add(-48 * time.Hour), LastSeenAt: now.Add(-48 * time.Hour),
		},
		{
			Base: store.NewBase(), NetworkDomainID: "dom-b", DossierID: "d-3", SourceIP: "198.51.100.10",
			Stage: "lateral_pivot", Status: "closed", RiskScore: 95,
			ActorClass: "interactive_human", RawEventCount: 20, AlertCount: 5, DistinctServices: 3, DistinctTargets: 4,
			CanaryIDs: datatypes.JSON(`["canary-1"]`), MITRETechniques: datatypes.JSON(`["T1021"]`),
			FirstSeenAt: now.Add(-10 * 24 * time.Hour), LastSeenAt: now.Add(-9 * 24 * time.Hour),
		},
	}
	for i := range eps {
		if err := db.Create(&eps[i]).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Filter by stage=credential_access while stage_counts still reflects ALL non-stage filters.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/episodes?stage=credential_access", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	data := resp["data"].(map[string]any)
	if data["total"].(float64) != 1 || data["stage_total"].(float64) != 3 {
		t.Fatalf("unexpected totals: total=%v stage_total=%v", data["total"], data["stage_total"])
	}
	sc := data["stage_counts"].(map[string]any)
	if sc["recon"].(float64) != 1 || sc["credential_access"].(float64) != 1 || sc["lateral_pivot"].(float64) != 1 || sc["probing"].(float64) != 0 {
		t.Fatalf("unexpected stage_counts: %#v", sc)
	}
	summary := data["summary"].(map[string]any)
	if summary["high_risk"].(float64) != 1 || summary["active_count"].(float64) != 1 || summary["total_targets"].(float64) != 2 {
		t.Fatalf("unexpected summary: %#v", summary)
	}

	// Test window=7d + max_risk=80 + q=canary-9
	req = httptest.NewRequest(http.MethodGet, "/api/v1/episodes?window=7d&max_risk=90&q=canary-9", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	data = resp["data"].(map[string]any)
	if data["total"].(float64) != 1 {
		t.Fatalf("expected 1 match for window+max_risk+q, got %#v", data)
	}

	// Test invalid since/until range
	req = httptest.NewRequest(http.MethodGet, "/api/v1/episodes?since="+now.Format(time.RFC3339)+"&until="+now.Add(-time.Hour).Format(time.RFC3339), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on inverted range, got %d", rec.Code)
	}
}

func TestWave14EpisodeDetailTimelineTargetsAndDisclosure(t *testing.T) {
	r, db, api, token := newWave14EpisodeTestRouter(t, true)
	now := time.Now().UTC().Truncate(time.Second)

	node := store.Node{Base: store.NewBase(), Name: "华东诱捕节点-01", PublicIPs: datatypes.JSON(`[]`), PrivateIPs: datatypes.JSON(`[]`)}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	ep := store.AttackEpisode{
		Base: store.NewBase(), NetworkDomainID: "default", DossierID: "", SourceIP: "203.0.113.55",
		ActiveSlot: boolPtr(true), Stage: "credential_access", Status: "active", RiskScore: 88,
		ActorClass: "interactive_human", RawEventCount: 2, AlertCount: 1, DistinctServices: 2, DistinctTargets: 1,
		FirstSeenAt: now.Add(-10 * time.Minute), LastSeenAt: now.Add(-2 * time.Minute),
	}
	if err := db.Create(&ep).Error; err != nil {
		t.Fatal(err)
	}
	alert := store.Alert{
		Base: store.Base{ID: uuid.NewString(), CreatedAt: now.Add(-5 * time.Minute)}, Title: "SSH 爆破告警", Level: "high", Status: "new",
		SourceIP: "203.0.113.55", NodeID: node.ID, Service: "ssh", Description: "连续认证失败",
	}
	if err := db.Create(&alert).Error; err != nil {
		t.Fatal(err)
	}
	api.analytics = episodeAnalyticsStub{events: []analytics.Event{
		{
			EventID: uuid.NewString(), NodeID: node.ID, Service: "ssh", EventType: "ssh.credential",
			EventTime: now.Add(-8 * time.Minute), SourceIP: "203.0.113.55", TargetIP: "10.0.1.8", TargetPort: 22,
			Payload: json.RawMessage(`{"username":"root","password":"top-secret-value"}`),
		},
		{
			EventID: uuid.NewString(), NodeID: node.ID, Service: "http", EventType: "web.request",
			EventTime: now.Add(-3 * time.Minute), SourceIP: "203.0.113.55", TargetIP: "10.0.1.8", TargetPort: 80,
			Payload: json.RawMessage(`{"method":"GET","path":"/admin"}`),
		},
	}}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/episodes/"+ep.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// RedactSensitiveEvents=true must scrub password in timeline summary.
	if contains := json.Valid(rec.Body.Bytes()); !contains {
		t.Fatal("invalid JSON")
	}
	if stringsContains(body, "top-secret-value") {
		t.Fatalf("sensitive password leaked in episode timeline: %s", body)
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	data := resp["data"].(map[string]any)
	timeline := data["timeline"].([]any)
	if len(timeline) != 3 {
		t.Fatalf("expected 3 timeline items (2 events + 1 alert), got %d: %#v", len(timeline), timeline)
	}
	if timeline[0].(map[string]any)["kind"] != "event" || timeline[1].(map[string]any)["kind"] != "alert" || timeline[2].(map[string]any)["kind"] != "event" {
		t.Fatalf("timeline not chronologically sorted: %#v", timeline)
	}
	targets := data["targets"].([]any)
	if len(targets) != 1 {
		t.Fatalf("expected 1 target rollup, got %#v", targets)
	}
	tg := targets[0].(map[string]any)
	if tg["dst_ip"] != "10.0.1.8" || tg["node_name"] != "华东诱捕节点-01" || tg["event_count"].(float64) != 2 {
		t.Fatalf("unexpected target rollup: %#v", tg)
	}
}

func boolPtr(v bool) *bool { return &v }

func stringsContains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

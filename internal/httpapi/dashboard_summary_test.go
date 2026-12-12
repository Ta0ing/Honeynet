package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

type dashboardAnalyticsStub struct {
	analytics.Store
	err error
}

func (s dashboardAnalyticsStub) Dashboard(context.Context, time.Time, time.Time) (analytics.DashboardStats, error) {
	return analytics.DashboardStats{}, s.err
}
func (s dashboardAnalyticsStub) Status(context.Context) analytics.Status { return analytics.Status{} }

func TestDashboardSummaryDistinguishesZeroFromUnavailable(t *testing.T) {
	for _, mode := range []string{"zero", "analytics unavailable", "business unavailable"} {
		t.Run(mode, func(t *testing.T) {
			db := authTestDB(t)
			if err := db.AutoMigrate(&store.Node{}, &store.PotInstance{}, &store.Alert{}, &store.AttackEvent{}); err != nil {
				t.Fatal(err)
			}
			api := &API{db: db}
			if mode == "analytics unavailable" {
				api.analytics = dashboardAnalyticsStub{err: errors.New("test unavailable")}
			}
			if mode == "business unavailable" {
				if err := db.Migrator().DropTable(&store.Node{}); err != nil {
					t.Fatal(err)
				}
			}
			router := gin.New()
			router.GET("/summary", api.dashboardSummary)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest("GET", "/summary", nil))
			var body struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			available := body.Data["metrics_available"].(map[string]any)
			if mode == "analytics unavailable" {
				if body.Data["events_24h"] != nil || available["events_24h"] != false || body.Data["server_healthy"] != true {
					t.Fatalf("analytics failure obscured: %s", recorder.Body.String())
				}
			} else if mode == "business unavailable" {
				if body.Data["nodes"] != nil || available["nodes"] != false || body.Data["server_healthy"] != false {
					t.Fatalf("business failure obscured: %s", recorder.Body.String())
				}
			} else if body.Data["events_24h"] != float64(0) || available["events_24h"] != true || body.Data["server_healthy"] != true {
				t.Fatalf("empty data not available: %s", recorder.Body.String())
			}
			if body.Data["observed_at"] == nil {
				t.Fatal("missing observation time")
			}
		})
	}
}

func TestDashboardSummaryCountsUnsettledInstancesAndExcludesFutureEvents(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.Node{}, &store.PotInstance{}, &store.Alert{}, &store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []store.PotInstance{
		{Base: store.NewBase(), DesiredStatus: "running", ActualStatus: "running"},
		{Base: store.NewBase(), DesiredStatus: "running", ActualStatus: "pending"},
		{Base: store.NewBase(), DesiredStatus: "stopped", ActualStatus: "stopped"},
	} {
		if err := db.Create(&item).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, delta := range []time.Duration{-time.Hour, -48 * time.Hour, time.Hour} {
		item := store.AttackEvent{EventID: store.NewBase().ID, Timestamp: time.Now().Add(delta)}
		if err := db.Create(&item).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := gin.New()
	router.GET("/summary", (&API{db: db}).dashboardSummary)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest("GET", "/summary", nil))
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data["unsettled_pots"] != float64(1) || body.Data["running_pots"] != float64(1) || body.Data["events_24h"] != float64(1) {
		t.Fatalf("wrong summary: %s", recorder.Body.String())
	}
}

func TestDashboardTrendsReturnsUnavailableOnQueryFailure(t *testing.T) {
	db := authTestDB(t)
	router := gin.New()
	router.GET("/trends", (&API{db: db}).dashboardTrends)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest("GET", "/trends", nil))
	if recorder.Code != 503 {
		t.Fatalf("failed query presented as empty success: %d %s", recorder.Code, recorder.Body.String())
	}
	if err := db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest("GET", "/trends", nil))
	var body struct {
		Data []any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 200 || body.Data == nil || len(body.Data) != 0 {
		t.Fatalf("empty query response: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestDashboardTrendsGroupsUTCDays(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	times := []time.Time{today.Add(-25 * time.Hour), today.Add(-23 * time.Hour), today.Add(time.Hour * 48)}
	for _, timestamp := range times {
		event := store.AttackEvent{EventID: store.NewBase().ID, Timestamp: timestamp}
		if err := db.Create(&event).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := gin.New()
	router.GET("/trends", (&API{db: db}).dashboardTrends)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest("GET", "/trends?days=7", nil))
	var body struct {
		Data []struct {
			Day   string `json:"day"`
			Count int    `json:"count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != 2 || body.Data[0].Day != today.Add(-48*time.Hour).Format("2006-01-02") || body.Data[1].Day != today.Add(-24*time.Hour).Format("2006-01-02") || body.Data[0].Count != 1 || body.Data[1].Count != 1 {
		t.Fatalf("incorrect UTC buckets: %s", recorder.Body.String())
	}
}

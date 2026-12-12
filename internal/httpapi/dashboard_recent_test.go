package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func queryDashboardRecent(t *testing.T, api *API, query string, status int) []map[string]any {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/recent-events"+query, nil)
	api.dashboardRecentEvents(c)
	if recorder.Code != status || recorder.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected dashboard response %d, headers %v: %s", recorder.Code, recorder.Header(), recorder.Body)
	}
	if strings.Contains(recorder.Body.String(), "private-fixture") {
		t.Fatal("dashboard returned private event data or driver errors")
	}
	if status != http.StatusOK {
		return nil
	}
	var result struct{ Data map[string][]map[string]any }
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil || len(result.Data) != 1 || result.Data["items"] == nil {
		t.Fatalf("expected only an items array: %s", recorder.Body)
	}
	return result.Data["items"]
}

func TestDashboardRecentEvents(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}, &store.Node{}); err != nil {
		t.Fatal(err)
	}
	api := &API{db: db}
	if items := queryDashboardRecent(t, api, "", http.StatusOK); len(items) != 0 {
		t.Fatalf("unexpected initial events: %v", items)
	}
	checkDashboardRecentEvents(t, api)
}

// Shared by SQLite and the isolated MySQL and ClickHouse fixtures. Prior
// fixture events may already exist, so place both tie groups at the head.
func checkDashboardRecentEvents(t *testing.T, api *API) {
	t.Helper()
	node := store.Node{Base: store.NewBase(), Name: " 入口 ", IP: "10.0.0.5", PublicIP: "203.0.113.5"}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Delete(&node).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	prefix := store.NewBase().ID[:24]
	var events []store.AttackEvent
	for i := range 15 {
		at := now.Add(-time.Millisecond)
		switch {
		case i < 3:
			at = now
		case i == 13:
			at = time.Unix(0, 0).UTC()
		case i == 14:
			at = now.AddDate(50, 0, 0)
		}
		if i%2 == 0 {
			at = at.In(time.FixedZone("UTC+8", 8*3600))
		}
		events = append(events, store.AttackEvent{
			EventID: fmt.Sprintf("%s%012d", prefix, i), Timestamp: at, NodeID: node.ID,
			SrcIP: "2001:db8::2", SrcPort: 65535 - i, DstIP: "10.10.0.7", DstPort: 8080,
			Service: "http", EventType: "web.request", RawPacket: "private-fixture-packet",
			Payload:    datatypes.JSON(`{"username":"private-fixture-user","password":"private-fixture-pass","path":"private-fixture-path"}`),
			Tags:       datatypes.JSON(`["private-fixture-tag"]`),
			Detections: datatypes.JSON(`[{"rule_key":"private-fixture-rule"}]`),
		})
	}
	if api.analytics == nil {
		if err := api.db.Create(&events).Error; err != nil {
			t.Fatal(err)
		}
	} else {
		var observations []analytics.Event
		for _, event := range events {
			observations = append(observations, analytics.FromAttackEvent(event))
		}
		if err := api.analytics.InsertEvents(t.Context(), observations); err != nil {
			t.Fatal(err)
		}
	}

	// The newest three IDs sort below all older IDs. The second tie group
	// crosses the 12-row limit, and its lowest ID must be omitted.
	var want []map[string]any
	for _, index := range []int{2, 1, 0, 12, 11, 10, 9, 8, 7, 6, 5, 4} {
		event := events[index]
		want = append(want, map[string]any{
			"event_id": event.EventID, "ts": event.Timestamp.UTC().Format(time.RFC3339Nano),
			"node_id": node.ID, "node_name": "入口", "node_address": node.IP,
			"src_ip": event.SrcIP, "src_port": float64(event.SrcPort),
			"dst_ip": event.DstIP, "dst_port": float64(event.DstPort),
			"service": event.Service, "event_type": event.EventType,
		})
	}
	for _, redact := range []bool{false, true} {
		reader := &API{db: api.db, analytics: api.analytics}
		reader.cfg.RedactSensitiveEvents = redact
		for _, query := range []string{"", "?include_sensitive=1&page_size=99&include_total=true&to=2099-01-01T00:00:00Z"} {
			if got := queryDashboardRecent(t, reader, query, http.StatusOK); !reflect.DeepEqual(got, want) {
				t.Fatalf("wrong projection or order (redact=%v, query=%q): %v", redact, query, got)
			}
		}
	}
}

func TestDashboardRecentEventsSQLProjection(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}, &store.Node{}); err != nil {
		t.Fatal(err)
	}
	// A missing node and sparse history must not hide a retained observation.
	event := store.AttackEvent{
		EventID: store.NewBase().ID, NodeID: store.NewBase().ID, Timestamp: time.Unix(0, 0).UTC(),
		SrcPort: -1, DstPort: 65536,
	}
	if err := db.Create(&event).Error; err != nil {
		t.Fatal(err)
	}
	var queries []string
	if err := db.Callback().Query().After("gorm:query").Register("test:recent-queries", func(db *gorm.DB) {
		queries = append(queries, strings.ToLower(db.Statement.SQL.String()))
	}); err != nil {
		t.Fatal(err)
	}
	items := queryDashboardRecent(t, &API{db: db}, "", http.StatusOK)
	if len(items) != 1 || items[0]["event_id"] != event.EventID || items[0]["node_name"] != "" || items[0]["node_address"] != "" {
		t.Fatalf("lost historical event or fabricated node details: %v", items)
	}
	if items[0]["src_port"] != float64(0) || items[0]["dst_port"] != float64(0) {
		t.Fatalf("invalid ports diverged from the analytics adapter: %v", items)
	}
	if len(queries) != 2 || !strings.Contains(queries[0], "limit") {
		t.Fatalf("expected one bounded event read and one node lookup: %v", queries)
	}
	for _, disallowed := range []string{"*", "count(", "payload", "raw_packet", "credential", "detections", "tags", "public_ip", "token"} {
		if strings.Contains(strings.Join(queries, " "), disallowed) {
			t.Fatalf("dashboard read %q: %v", disallowed, queries)
		}
	}
}

type recentEventsStub struct {
	analytics.Store
	err error
}

func (s recentEventsStub) RecentEvents(ctx context.Context, to time.Time) ([]analytics.RecentEvent, error) {
	if _, ok := ctx.Deadline(); !ok || to.IsZero() || to.After(time.Now()) {
		panic("unbounded recent events query")
	}
	return nil, s.err
}

func TestDashboardRecentEventsUnavailable(t *testing.T) {
	api := &API{db: authTestDB(t)}
	queryDashboardRecent(t, api, "", http.StatusServiceUnavailable) // no events table
	if err := api.db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	// The empty SQL table is available, but cannot stand in for analytics.
	api.analytics = dashboardAnalyticsStub{}
	queryDashboardRecent(t, api, "", http.StatusServiceUnavailable)
	api.analytics = recentEventsStub{err: errors.New("private-fixture-driver")}
	queryDashboardRecent(t, api, "", http.StatusServiceUnavailable)
	api.analytics = recentEventsStub{}
	queryDashboardRecent(t, api, "", http.StatusOK)
	api.analytics = nil
	event := store.AttackEvent{EventID: store.NewBase().ID, NodeID: store.NewBase().ID, Timestamp: time.Now().Add(-time.Hour)}
	if err := api.db.Create(&event).Error; err != nil {
		t.Fatal(err)
	}
	queryDashboardRecent(t, api, "", http.StatusServiceUnavailable) // no node directory
}

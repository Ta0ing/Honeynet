package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func queryInsights(t *testing.T, router http.Handler, path string, status int) []byte {
	t.Helper()
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	if recorder.Code != status {
		t.Fatalf("GET %s: got %d, want %d: %s", path, recorder.Code, status, recorder.Body)
	}
	return recorder.Body.Bytes()
}

func TestDashboardInsightsAndDrilldown(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}, &store.Node{}, &store.PotInstance{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&store.PotService{Code: "http", Name: "HTTP"}).Error; err != nil {
		t.Fatal(err)
	}
	checkDashboardInsights(t, &API{db: db})
}

// The isolated MySQL and ClickHouse fixtures also run this contract. Keep
// these events a week away from the live Agent events in the same fixture.
func checkDashboardInsights(t *testing.T, api *API) {
	t.Helper()
	to := time.Now().UTC().Add(-7 * 24 * time.Hour).Truncate(time.Second).Add(456 * time.Millisecond)
	from := to.Add(-24 * time.Hour)
	router := gin.New()
	router.GET("/insights", api.dashboardInsights)
	router.GET("/events", api.listEvents)
	path := "/insights?to=" + url.QueryEscape(to.In(time.FixedZone("UTC+8", 8*3600)).Format(time.RFC3339Nano))
	read := func() dashboardInsightsView {
		body := queryInsights(t, router, path, http.StatusOK)
		var result struct{ Data dashboardInsightsView }
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		if !result.Data.From.Equal(from) || !result.Data.To.Equal(to) || strings.Contains(string(body), "sensitive") {
			t.Fatalf("unexpected response: %s", body)
		}
		return result.Data
	}
	if empty := read(); empty.Total != 0 || empty.Services == nil || empty.Pots == nil || empty.TargetIPs == nil ||
		empty.EventTypes == nil || empty.Risks == nil || len(empty.PotNames) != 0 {
		t.Fatalf("empty groups must be arrays: %+v", empty)
	}

	var events []store.AttackEvent
	node := store.Node{Base: store.NewBase(), Name: "fixture", PublicIP: "203.0.113.99"}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	add := func(at time.Time, service, eventType, hits string) {
		events = append(events, store.AttackEvent{
			EventID: store.NewBase().ID, NodeID: node.ID, Timestamp: at,
			Service: service, EventType: eventType, SrcIP: "192.0.2.5",
			Detections: datatypes.JSON(hits), RawPacket: "sensitive",
		})
	}
	// Both bounds are inclusive. Neighbouring milliseconds must be excluded.
	add(from.Add(-time.Millisecond), "http", "web.request", "[]")
	add(to.Add(time.Millisecond), "http", "web.request", "[]")
	for i := range 12 {
		add(from.Add(time.Duration(i)*time.Millisecond), "http", "web.request", `[{"severity":"low"},{"severity":" HIGH "},{"severity":"info"}]`)
	}
	add(to, "ssh", "ssh.command", `[{"severity":"medium"},{"severity":"critical"}]`)
	add(to, "ssh", "ssh.command", `[{"severity":"urgent"},{"severity":"low"}]`)
	add(to, "ftp", "ftp.credential", `[{"severity":"warning"}]`)
	add(to, "mysql", "mysql.query", `[{"severity":"low"}]`)
	add(to, "redis", "redis.command", `[{"severity":"info"}]`)
	add(to, "dEcOy", "decoy.file", "[]")
	add(to, "sense", "port.scan", "[]")
	add(to, "SENSE", "port.scan", "[]")
	add(to, "", "smtp.request", "null")
	add(to, "kafka", "kafka.message", `[{"severity":"unknown"}]`)

	// Give six instances different IDs and colliding names. The last three
	// tie at the fifth-place cutoff. Empty addresses should not be ranked or
	// replaced by the public IP used for node display.
	ids := make([]string, 6)
	for i := range ids {
		ids[i] = store.NewBase().ID
	}
	slices.Sort(ids)
	for i, name := range []string{"入口", "入口", "旧名称", " "} {
		pot := store.PotInstance{Base: store.Base{ID: ids[i]}, NodeID: node.ID, ServiceCode: "http", Name: name, Port: 8080 + i}
		if err := api.db.Create(&pot).Error; err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			if err := api.db.Delete(&pot).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	addresses := []string{"192.0.2.1", "192.0.2.10", "2001:db8::1", "2001:db8::10", "2001:db8::2", "2001:db8::3"}
	var pots, targets []analytics.NamedCount
	index := 2 // skip the two out-of-window events
	for i, n := range []uint64{7, 4, 2, 1, 1, 1} {
		for range n {
			events[index].PotID = ids[i]
			events[index].DstIP = addresses[i]
			index++
		}
		if i < 5 {
			pots = append(pots, analytics.NamedCount{Name: ids[i], Count: n})
			targets = append(targets, analytics.NamedCount{Name: addresses[i], Count: n})
		}
	}
	events[index].PotID, events[index].DstIP = " ", " "
	if api.analytics != nil {
		observations := make([]analytics.Event, 0, len(events))
		for _, event := range events {
			observations = append(observations, analytics.FromAttackEvent(event))
		}
		if err := api.analytics.InsertEvents(t.Context(), observations); err != nil {
			t.Fatal(err)
		}
		stats, err := api.analytics.Dashboard(t.Context(), from, to)
		if err != nil || stats.Events != 22 {
			t.Fatalf("unexpected dashboard count: %+v, %v", stats, err)
		}
	} else if err := api.db.Create(&events).Error; err != nil {
		t.Fatal(err)
	}

	got := read()
	services := []analytics.NamedCount{
		{Name: "http", Count: 12}, {Name: "ssh", Count: 2}, {Name: "ftp", Count: 1},
		{Name: "kafka", Count: 1}, {Name: "mysql", Count: 1},
	}
	types := []analytics.NamedCount{
		{Name: "web.request", Count: 12}, {Name: "port.scan", Count: 2}, {Name: "ssh.command", Count: 2},
		{Name: "decoy.file", Count: 1}, {Name: "ftp.credential", Count: 1},
	}
	risks := map[string]uint64{}
	for _, row := range got.Risks {
		risks[row.Name] = row.Count
	}
	if got.Total != 22 || !reflect.DeepEqual(got.Services, services) || !reflect.DeepEqual(got.EventTypes, types) ||
		!reflect.DeepEqual(got.Pots, pots) || !reflect.DeepEqual(got.TargetIPs, targets) ||
		!reflect.DeepEqual(got.PotNames, map[string]string{ids[0]: "入口", ids[1]: "入口"}) ||
		!reflect.DeepEqual(risks, map[string]uint64{"critical": 2, "high": 12, "medium": 1, "low": 1, "info": 1, "unrated": 5}) {
		t.Fatalf("incorrect aggregation or ranking: %+v", got)
	}

	// Every displayed number must be independently recoverable by the list
	// endpoint, including totals larger than the first page.
	for key, buckets := range map[string][]analytics.NamedCount{
		"service": got.Services, "pot_id": got.Pots, "dst_ip": got.TargetIPs,
		"event_type": got.EventTypes, "risk_level": got.Risks,
	} {
		for _, bucket := range buckets {
			params := url.Values{key: {bucket.Name}, "from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}, "page_size": {"5"}}
			body := queryInsights(t, router, "/events?"+params.Encode(), http.StatusOK)
			var list struct {
				Data struct {
					Items []store.AttackEvent
					Total uint64
				}
			}
			if err := json.Unmarshal(body, &list); err != nil {
				t.Fatal(err)
			}
			if list.Data.Total != bucket.Count || len(list.Data.Items) != min(int(bucket.Count), 5) {
				t.Fatalf("%s=%s: want %d events, got %s", key, bucket.Name, bucket.Count, body)
			}
		}
	}
}

type insightsStub struct {
	analytics.Store
	err error
}

func (s insightsStub) EventInsights(ctx context.Context, from, to time.Time) (analytics.EventInsights, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		panic("unbounded insights request")
	}
	return analytics.EventInsights{}, s.err
}

func TestDashboardInsightsUnavailabilityAndValidation(t *testing.T) {
	api := &API{db: authTestDB(t)}
	router := gin.New()
	router.GET("/insights", api.dashboardInsights)
	router.GET("/events", api.listEvents)

	queryInsights(t, router, "/insights", http.StatusServiceUnavailable) // no events table
	if err := api.db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	// A missing instance directory must not erase historical observations.
	event := store.AttackEvent{EventID: store.NewBase().ID, Timestamp: time.Now().Add(-time.Hour), PotID: store.NewBase().ID}
	if err := api.db.Create(&event).Error; err != nil {
		t.Fatal(err)
	}
	if body := queryInsights(t, router, "/insights", http.StatusOK); !strings.Contains(string(body), event.PotID) {
		t.Fatalf("missing fallback ID: %s", body)
	}
	api.analytics = dashboardAnalyticsStub{} // no support, never fall back to MySQL
	queryInsights(t, router, "/insights", http.StatusServiceUnavailable)
	api.analytics = insightsStub{err: errors.New("private driver error")}
	body := queryInsights(t, router, "/insights", http.StatusServiceUnavailable)
	if strings.Contains(string(body), "private") {
		t.Fatal("exposed analytics error")
	}
	for _, query := range []string{"to=unparseable", "to=2099-01-01T01:02:03Z", "from=2024-01-01T01:02:03Z", "to=1960-01-01T01:02:03Z"} {
		queryInsights(t, router, "/insights?"+query, http.StatusBadRequest)
	}
	queryInsights(t, router, "/events?risk_level=unknown", http.StatusBadRequest)
}

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

func TestSourceActivity(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}, &store.Node{}); err != nil {
		t.Fatal(err)
	}
	checkSourceActivity(t, &API{db: db})
}

// Shared with the temporary MySQL and ClickHouse containers. This window is
// a month before the unrelated dashboard and live Agent fixture observations.
func checkSourceActivity(t *testing.T, api *API) {
	t.Helper()
	router := gin.New()
	router.GET("/sources", api.sourceActivity)
	router.GET("/events", api.listEvents)
	to := time.Now().UTC().Add(-30 * 24 * time.Hour).Truncate(time.Second).Add(432 * time.Millisecond)
	from := to.Add(-24 * time.Hour)
	week := to.Add(-7 * 24 * time.Hour)
	read := func(window, ip string) []analytics.AttackerCount {
		q := url.Values{"to": {to.In(time.FixedZone("UTC+8", 8*3600)).Format(time.RFC3339Nano)}}
		start := from
		if window != "" {
			q.Set("window", window)
			if window == "7d" {
				start = week
			}
		}
		if ip != "" {
			q.Set("src_ip", ip)
		}
		body := queryInsights(t, router, "/sources?"+q.Encode(), http.StatusOK)
		var response struct {
			Data struct {
				From, To time.Time
				Items    []analytics.AttackerCount
			}
		}
		if err := json.Unmarshal(body, &response); err != nil {
			t.Fatal(err)
		}
		data := response.Data
		if !data.From.Equal(start) || !data.To.Equal(to) || data.Items == nil || strings.Contains(string(body), "private") {
			t.Fatalf("invalid source response: %s", body)
		}
		return data.Items
	}
	if items := read("", ""); len(items) != 0 {
		t.Fatalf("expected empty source window, got %v", items)
	}

	const ipv4, ipv6 = "198.51.100.1", "2001:db8:87::1"
	var events []store.AttackEvent
	add := func(at time.Time, ip, node, service, pot, geo string) {
		events = append(events, store.AttackEvent{
			EventID: fmt.Sprintf("aa000087-1000-4000-8000-%012d", len(events)), EventType: "fixture.request",
			Timestamp: at, SrcIP: ip, NodeID: node, Service: service, PotID: pot, Geo: geo, RawPacket: "private",
		})
	}
	add(week.Add(-time.Millisecond), ipv4, "outside", "smtp", "outside", "exclude")
	add(to.Add(time.Millisecond), ipv4, "outside", "smtp", "outside", "exclude")
	add(week, ipv4, "old", "ftp", "retired", "older")
	add(from.Add(-time.Millisecond), ipv4, "old", "ftp", "retired", "earlier")
	add(from, ipv4, "one", "http", "a", "Z")
	add(from.Add(time.Millisecond), ipv4, "one", "HTTP", "a", "")
	add(to.Add(-3*time.Millisecond), ipv4, "two", "ssh", "b", "C")
	add(to.Add(-2*time.Millisecond), ipv4, "two", "SENSE", "", "B")
	add(to.Add(-2*time.Millisecond), ipv4, "one", "decoy", " ", "A")
	add(to, ipv4, "one", " ", "", " ")
	add(from, ipv6, "one", "sense", "", "")
	add(to, ipv6, "one", "sense", "", "")
	add(to, ipv6+"0", "one", "sense", "", "")
	add(from, ipv4+"0", "one", "ftp", "p", "")
	add(to.Add(-time.Millisecond), ipv4+"0", "two", "ftp", "p", "")
	for i := 20; i <= 31; i++ {
		add(to, fmt.Sprintf("198.51.100.%d", i), "one", "ftp", "", "")
		add(to, " ", "one", "ftp", "", "")
	}
	if api.analytics != nil {
		records := make([]analytics.Event, 0, len(events))
		for _, event := range events {
			records = append(records, analytics.FromAttackEvent(event))
		}
		if err := api.analytics.InsertEvents(t.Context(), records); err != nil {
			t.Fatal(err)
		}
	} else if err := api.db.Create(&events).Error; err != nil {
		t.Fatal(err)
	}
	top := read("", "")
	lead := analytics.AttackerCount{
		SourceIP: ipv4, Geo: "A", Count: 6, FirstSeen: from, LastSeen: to,
		NodeCount: 2, ServiceCount: 2, PotCount: 2,
	}
	if len(top) != 10 || top[0] != lead || top[1].SourceIP != ipv6 || top[1].Geo != "" ||
		top[1].ServiceCount != 0 || top[1].PotCount != 0 || top[2].SourceIP != ipv4+"0" {
		t.Fatalf("unexpected source leaders: %+v", top)
	}
	for i, item := range top[3:] {
		if item.SourceIP != fmt.Sprintf("198.51.100.%d", 20+i) {
			t.Fatalf("unstable tie ordering: %+v", top)
		}
	}
	for _, ip := range []string{ipv4, ipv6, ipv6 + "0"} {
		items := read("24h", ip)
		if len(items) != 1 || items[0].SourceIP != ip {
			t.Fatalf("exact lookup for %s returned %+v", ip, items)
		}
		q := url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}, "src_ip": {ip}, "src_ip_match": {"exact"}}
		body := queryInsights(t, router, "/events?"+q.Encode(), http.StatusOK)
		var response struct{ Data struct{ Total uint64 } }
		if err := json.Unmarshal(body, &response); err != nil || response.Data.Total != items[0].Count {
			t.Fatalf("source %s differs from event drilldown: %+v, %s", ip, items, body)
		}
	}
	lead.Count, lead.FirstSeen = 8, week
	lead.NodeCount, lead.ServiceCount, lead.PotCount = 3, 3, 3
	if items := read("7d", ipv4); len(items) != 1 || items[0] != lead {
		t.Fatalf("incorrect seven-day window: %+v", items)
	}
	if items := read("7d", "198.51.100.255"); len(items) != 0 {
		t.Fatalf("unseen IP returned %+v", items)
	}
}

type sourceActivityStub struct {
	analytics.Store
	from, to time.Time
	source   string
	err      error
}

func (s *sourceActivityStub) TopAttackers(ctx context.Context, from, to time.Time, source string) ([]analytics.AttackerCount, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("source query must be bounded")
	}
	s.from, s.to, s.source = from, to, source
	return nil, s.err
}

func TestSourceActivityValidationAndUnavailable(t *testing.T) {
	api := &API{db: authTestDB(t)}
	router := gin.New()
	router.GET("/sources", api.sourceActivity)
	router.GET("/screen", api.dashboardTopSources)
	for _, query := range []string{"window=8d", "src_ip=198.51", "src_ip=2001:db8::1%2F64", "src_ip=localhost", "to=", "to=invalid", "to=2099-01-01T00:00:00Z"} {
		queryInsights(t, router, "/sources?"+query, http.StatusBadRequest)
	}
	for _, path := range []string{"/sources", "/screen"} {
		queryInsights(t, router, path, http.StatusServiceUnavailable)
	}
	if err := api.db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	if body := queryInsights(t, router, "/screen", http.StatusOK); !strings.Contains(string(body), `"data":[]`) {
		t.Fatalf("dashboard must retain its array response: %s", body)
	}
	stub := &sourceActivityStub{err: errors.New("private database error")}
	api.analytics = stub
	for _, path := range []string{"/sources", "/screen"} {
		if body := queryInsights(t, router, path, http.StatusServiceUnavailable); strings.Contains(string(body), "private") {
			t.Fatalf("exposed analytics error: %s", body)
		}
	}
	stub.err = nil
	queryInsights(t, router, "/sources?src_ip=2001:db8::1&to=2026-01-05T12:34:56.321765Z", http.StatusOK)
	if stub.source != "2001:db8::1" || stub.to.Sub(stub.from) != 24*time.Hour || stub.to.Nanosecond() != 321000000 {
		t.Fatalf("unexpected analytics request %+v", stub)
	}
	before := time.Now().Truncate(time.Millisecond)
	queryInsights(t, router, "/screen", http.StatusOK)
	if stub.source != "" || stub.to.Before(before) || stub.to.After(time.Now()) || stub.to.Sub(stub.from) != 7*24*time.Hour {
		t.Fatalf("wrong screen window %+v", stub)
	}
}

func TestDashboardTopSourcesUsesObservedTimes(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	start, end := now.Add(-4*time.Hour), now.Add(-time.Hour)
	for i, at := range []time.Time{
		now.Add(-8 * 24 * time.Hour), now.Add(time.Hour),
		start.In(time.FixedZone("east", 8*3600)), end.In(time.FixedZone("west", -8*3600)),
	} {
		event := store.AttackEvent{
			EventID: store.NewBase().ID, Timestamp: at, SrcIP: "198.51.100.7",
			NodeID: " ", Geo: fmt.Sprintf("location-%d", i),
		}
		if err := db.Create(&event).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := gin.New()
	router.GET("/screen", (&API{db: db}).dashboardTopSources)
	body := queryInsights(t, router, "/screen", http.StatusOK)
	var response struct{ Data []analytics.AttackerCount }
	if err := json.Unmarshal(body, &response); err != nil || len(response.Data) != 1 {
		t.Fatalf("invalid dashboard source array: %s", body)
	}
	got := response.Data[0]
	if got.Count != 2 || got.Geo != "location-3" || got.NodeCount != 0 || !got.FirstSeen.Equal(start) || !got.LastSeen.Equal(end) {
		t.Fatalf("mixed offsets, expired or future events skewed dashboard: %s", body)
	}
}

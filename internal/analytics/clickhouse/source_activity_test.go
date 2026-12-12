package clickhouse

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTopAttackersSourceActivity(t *testing.T) {
	conn := &eventListConn{}
	repo := &Repository{conn: conn, database: "default", table: "security_events"}
	to := time.Date(2026, 8, 5, 9, 30, 15, 987000000, time.FixedZone("UTC+8", 8*3600))
	from := to.Add(-7 * 24 * time.Hour)
	for _, start := range []time.Time{{}, from.Add(-time.Millisecond), to.Add(time.Second)} {
		if _, err := repo.TopAttackers(context.Background(), start, to, ""); err == nil || conn.query != "" {
			t.Fatalf("unexpected query for invalid interval starting at %s", start)
		}
	}
	for _, source := range []string{"", "198.51.100.1", "2001:db8:87::1"} {
		items, err := repo.TopAttackers(context.Background(), from, to, source)
		if err != nil || items == nil || len(items) != 0 {
			t.Fatalf("empty results for %q: %+v, %v", source, items, err)
		}
		for _, clause := range []string{
			"FINAL", "event_time >= " + eventMillisSQL, "event_time <= " + eventMillisSQL,
			"argMaxIf(trimBoth(geo), tuple(event_time, event_id), trimBoth(geo) != '')",
			"min(event_time)", "max(event_time)", "'sense', 'decoy'",
			"GROUP BY src_ip ORDER BY n DESC, last_seen DESC, src_ip ASC LIMIT 10",
		} {
			if !strings.Contains(conn.query, clause) {
				t.Fatalf("source aggregate missing %q: %s", clause, conn.query)
			}
		}
		if strings.Count(conn.query, "uniqExactIf(") != 3 || strings.Contains(conn.query, "payload") || strings.Contains(conn.query, "raw_packet") {
			t.Fatalf("incorrect source projections: %s", conn.query)
		}
		arguments := []any{from.UnixMilli(), to.UnixMilli()}
		if source == "" {
			if !strings.Contains(conn.query, "trimBoth(src_ip) != ''") {
				t.Fatalf("source aggregate includes blank addresses: %s", conn.query)
			}
		} else {
			if !strings.Contains(conn.query, "src_ip = ?") || strings.Contains(conn.query, source) {
				t.Fatalf("missing bound exact filter: %s", conn.query)
			}
			arguments = append(arguments, source)
		}
		if !reflect.DeepEqual(conn.arguments, arguments) {
			t.Errorf("got query parameters %v, want %v", conn.arguments, arguments)
		}
	}
}

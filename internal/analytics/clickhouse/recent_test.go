package clickhouse

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRecentEventsSelectsOnlyDashboardFields(t *testing.T) {
	conn := &eventListConn{}
	repo := &Repository{conn: conn, database: "default", table: "security_events"}
	to := time.Date(2026, 9, 18, 9, 30, 0, 456999999, time.FixedZone("UTC+8", 8*3600))
	items, err := repo.RecentEvents(t.Context(), to)
	if err != nil || items == nil || len(items) != 0 {
		t.Fatalf("expected empty events: %+v, %v", items, err)
	}
	query := strings.Join(strings.Fields(conn.query), " ")
	want := "SELECT event_id, event_time, node_id, src_ip, src_port, dst_ip, dst_port, service, event_type " +
		"FROM `default`.`security_events` FINAL WHERE event_time <= " + eventMillisSQL +
		" ORDER BY event_time DESC, event_id DESC LIMIT ?"
	if query != want || conn.queryRowCalls != 0 || !reflect.DeepEqual(conn.arguments, []any{to.UnixMilli(), uint64(12)}) {
		t.Fatalf("unexpected recent query %q, arguments %v, count calls %d", query, conn.arguments, conn.queryRowCalls)
	}
}

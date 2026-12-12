package clickhouse

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
)

func TestEventInsightsUsesBoundedFinalGroups(t *testing.T) {
	conn := &eventListConn{}
	repo := &Repository{conn: conn, database: "default", table: "security_events"}
	to := time.Date(2026, 9, 18, 9, 30, 0, 456000000, time.FixedZone("CST", 8*3600))
	from := to.Add(-24 * time.Hour)
	for _, invalid := range []time.Time{{}, from.Add(-time.Second), to.Add(time.Second)} {
		if _, err := repo.EventInsights(context.Background(), invalid, to); err == nil || conn.query != "" {
			t.Errorf("unexpected query for invalid range: %q", conn.query)
		}
	}
	result, err := repo.EventInsights(context.Background(), from, to)
	if err != nil || result.Total != 0 || result.Services == nil || result.Pots == nil || result.TargetIPs == nil || result.EventTypes == nil || result.Risks == nil {
		t.Fatalf("unexpected empty query: %+v, %v", result, err)
	}
	for _, clause := range []string{"FINAL", "pot_id", "dst_ip", "GROUP BY", "LIMIT 6 BY", "ORDER BY dimension, n DESC, bucket ASC", eventRiskSQL} {
		if !strings.Contains(conn.query, clause) {
			t.Errorf("missing %q in insights query %q", clause, conn.query)
		}
	}
	for _, field := range []string{"payload", "raw_packet", "src_ip", "credential_password"} {
		if strings.Contains(conn.query, field) {
			t.Errorf("insights query unnecessarily reads %s", field)
		}
	}
	if want := []any{from.UnixMilli(), to.UnixMilli()}; !reflect.DeepEqual(conn.arguments, want) {
		t.Errorf("range arguments %v, want %v", conn.arguments, want)
	}
}

func TestEventRiskAndMillisecondFilters(t *testing.T) {
	at := time.Date(2026, 9, 18, 9, 30, 0, 456000000, time.UTC)
	builder, err := eventConditions(analytics.EventFilter{
		PotID: "example", ExactTargetIP: "2001:db8::1",
		RiskLevel: "high", From: at.Add(-time.Nanosecond), To: at.Add(999 * time.Microsecond),
		Cursor: &analytics.Cursor{EventTime: at, EventID: "last"},
	})
	if err != nil || !strings.Contains(builder.where(), eventRiskSQL+" = ?") || !strings.Contains(builder.where(), "dst_ip = ?") {
		t.Fatalf("risk expression diverged from distribution: %v, %v", builder, err)
	}
	ms := at.UnixMilli()
	if want := []any{"example", 4, "2001:db8::1", ms, ms, ms, ms, "last"}; !reflect.DeepEqual(builder.arguments, want) {
		t.Errorf("filter arguments %v, want %v", builder.arguments, want)
	}
	if _, err := eventConditions(analytics.EventFilter{RiskLevel: "bogus"}); err == nil {
		t.Error("invalid risk accepted")
	}
}

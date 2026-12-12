package clickhouse

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
)

func TestPiInteractionActivityUsesBoundedFinalGroups(t *testing.T) {
	conn := &eventListConn{}
	repo := &Repository{conn: conn, database: "default", table: "security_events"}
	to := time.Now().UTC().Truncate(time.Millisecond)
	from := to.Add(-24 * time.Hour)
	if _, err := repo.InteractionActivity(t.Context(), from.Add(-time.Millisecond), to); err == nil || conn.query != "" {
		t.Fatal("unbounded interaction query")
	}
	if result, err := repo.InteractionActivity(t.Context(), from, to); err != nil || result != (analytics.InteractionActivity{}) {
		t.Fatalf("unexpected empty activity %+v: %v", result, err)
	}
	if !strings.HasPrefix(conn.query, "SELECT event_type, CASE WHEN ") ||
		!strings.HasSuffix(conn.query, " GROUP BY event_type, response_kind") {
		t.Fatalf("interaction query has unexpected dimensions: %s", conn.query)
	}
	for _, clause := range []string{
		" END AS response_kind, toInt64(count()) FROM ", " FINAL ", analytics.InteractionTypesSQL,
		"event_type = 'web.ai_defense'", "'web-template'", "'tomcat'",
		"JSONExtractString(payload, 'action') = 'observe'", "JSONExtractString(payload, 'action') = 'rate_limit'",
		"toInt32OrNull(JSONExtractRaw(payload, 'retry_after_seconds'))", "BETWEEN 1 AND 30 THEN 'limited'",
		"session_id = JSONExtractString(payload, 'interaction_id')", "JSONExtractString(payload, 'source')",
		`JSONExtractRaw(payload, 'intent') IN ('','null','""')`,
		"JSONExtractString(payload, 'intent') IN ('welcome','help','unknown')",
		"JSONExtractString(payload, 'intent') IN ('overview','details','history')",
	} {
		if !strings.Contains(conn.query, clause) {
			t.Fatalf("missing %q in %s", clause, conn.query)
		}
	}
	for _, field := range []string{"src_ip", "node_id", "pot_id", "raw_packet", "credential", "signals", "pattern"} {
		if strings.Contains(conn.query, field) {
			t.Errorf("unexpected interaction field %s", field)
		}
	}
	if want := []any{from.UnixMilli(), to.UnixMilli()}; !reflect.DeepEqual(conn.arguments, want) {
		t.Fatalf("range arguments %v, want %v", conn.arguments, want)
	}
}

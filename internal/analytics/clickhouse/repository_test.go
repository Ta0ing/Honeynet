package clickhouse

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/honeynet/honeynet/internal/analytics"
)

type fakeBatch struct {
	driver.Batch
	rows [][]any
	sent bool
}

func (b *fakeBatch) Append(v ...any) error {
	row := make([]any, len(v))
	copy(row, v)
	b.rows = append(b.rows, row)
	return nil
}
func (b *fakeBatch) Send() error  { b.sent = true; return nil }
func (b *fakeBatch) Close() error { return nil }

type batchCaptureConn struct {
	driver.Conn
	query string
	batch *fakeBatch
}

func (c *batchCaptureConn) PrepareBatch(_ context.Context, query string, _ ...driver.PrepareBatchOption) (driver.Batch, error) {
	c.query = query
	c.batch = &fakeBatch{}
	return c.batch, nil
}

func TestInsertEventsExtractsCorrelationColumnsAndKeepsDeterministicToken(t *testing.T) {
	conn := &batchCaptureConn{}
	repo, err := New(conn, defaultTable)
	if err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	sha := strings.Repeat("ab", 32)
	events := []analytics.Event{
		{
			EventID:   "evt-corr-1",
			NodeID:    "node-1",
			Service:   "https",
			EventType: "web.credential",
			EventTime: ts,
			SourceIP:  "198.51.100.10",
			Payload: json.RawMessage(`{
				"provenance":{"ingress_mode":"waf_traction","domain_id":"dom-uuid-1"},
				"client_fp":{"kind":"ja3","hash":"0123456789abcdef0123456789abcdef"},
				"stack_hint":"linux",
				"canary_breadcrumb_id":"bc-1234",
				"artifact":{"sha256":"` + strings.ToUpper(sha) + `"},
				"episode_id":"ep-999"
			}`),
			Tags: json.RawMessage(`["waf-traction"]`),
		},
		{
			EventID:   "evt-corr-2",
			NodeID:    "node-1",
			Service:   "ssh",
			EventType: "ssh.connect",
			EventTime: ts,
			SourceIP:  "2001:db8::5",
			Payload:   json.RawMessage(`{}`),
			Tags:      json.RawMessage(`["domain:dom-tag","edge-forward","client_fp:hassh:fedcba9876543210","stack_hint:windows","canary:bc-tag","artifact:` + sha + `","episode:ep-tag"]`),
		},
		{
			EventID:   "evt-corr-3",
			NodeID:    "node-1",
			Service:   "telnet",
			EventType: "telnet.connect",
			EventTime: ts,
			SourceIP:  "192.0.2.5",
			EpisodeID: "ep-direct-field",
			Payload:   json.RawMessage(`{"client_fp":"ja3:directstring","episode_id":"ep-payload-fallback"}`),
			Tags:      json.RawMessage(`[]`),
		},
	}

	if err := repo.InsertEvents(context.Background(), events); err != nil {
		t.Fatalf("InsertEvents failed: %v", err)
	}
	if !conn.batch.sent || len(conn.batch.rows) != 3 {
		t.Fatalf("sent=%v rows=%d, want true and 3", conn.batch.sent, len(conn.batch.rows))
	}
	for _, col := range []string{"network_domain_id", "ingress_mode", "client_fp", "stack_hint", "canary_breadcrumb_id", "artifact_sha256", "episode_id"} {
		if !strings.Contains(conn.query, col) {
			t.Fatalf("INSERT query missing column %q: %s", col, conn.query)
		}
	}

	checkTail := func(idx int, want []any) {
		t.Helper()
		row := conn.batch.rows[idx]
		if len(row) != 34 {
			t.Fatalf("row %d column count = %d, want 34", idx, len(row))
		}
		got := row[27:]
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("row %d corr col %d = %#v, want %#v", idx, i, got[i], want[i])
			}
		}
	}

	checkTail(0, []any{"dom-uuid-1", "waf_traction", "ja3:0123456789abcdef0123456789abcdef", "linux", "bc-1234", sha, "ep-999"})
	checkTail(1, []any{"dom-tag", "edge_forward", "hassh:fedcba9876543210", "windows", "bc-tag", sha, "ep-tag"})
	checkTail(2, []any{"", "direct", "ja3:directstring", "", "", "", "ep-direct-field"})

	// Deduplication token must remain deterministic for identical event slices.
	tok1 := deduplicationToken(events)
	tok2 := deduplicationToken(events)
	if tok1 != tok2 || !strings.HasPrefix(tok1, "honeynet-events-") {
		t.Fatalf("unexpected dedup token: %q vs %q", tok1, tok2)
	}
}

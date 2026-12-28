package clickhouse

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

type wave13Rows struct {
	driver.Rows
	data   [][]any
	idx    int
	err    error
	closed bool
}

func (r *wave13Rows) Next() bool {
	if r.idx >= len(r.data) {
		return false
	}
	r.idx++
	return true
}

func (r *wave13Rows) Scan(dest ...any) error {
	row := r.data[r.idx-1]
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = row[i].(string)
		case *uint64:
			*d = row[i].(uint64)
		case *uint8:
			*d = row[i].(uint8)
		case *uint16:
			*d = row[i].(uint16)
		case *int64:
			*d = row[i].(int64)
		case *time.Time:
			*d = row[i].(time.Time)
		default:
			return errors.New("unsupported scan destination")
		}
	}
	return nil
}

func (r *wave13Rows) Err() error   { return r.err }
func (r *wave13Rows) Close() error { r.closed = true; return nil }

type wave13Row struct {
	values []any
	err    error
}

func (r wave13Row) Err() error           { return r.err }
func (r wave13Row) ScanStruct(any) error { return r.err }
func (r wave13Row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = r.values[i].(string)
		case *uint64:
			*d = r.values[i].(uint64)
		case *uint8:
			*d = r.values[i].(uint8)
		case *uint16:
			*d = r.values[i].(uint16)
		case *int64:
			*d = r.values[i].(int64)
		case *time.Time:
			*d = r.values[i].(time.Time)
		default:
			return errors.New("unsupported row scan destination")
		}
	}
	return nil
}

type wave13Conn struct {
	driver.Conn
	queries  []string
	argsList [][]any
	queryFn  func(query string, args []any) (driver.Rows, error)
	rowFn    func(query string, args []any) driver.Row
	pingErr  error
	closed   bool
}

func (c *wave13Conn) Query(_ context.Context, query string, args ...any) (driver.Rows, error) {
	c.queries = append(c.queries, query)
	c.argsList = append(c.argsList, args)
	if c.queryFn != nil {
		return c.queryFn(query, args)
	}
	return &wave13Rows{}, nil
}

func (c *wave13Conn) QueryRow(_ context.Context, query string, args ...any) driver.Row {
	c.queries = append(c.queries, query)
	c.argsList = append(c.argsList, args)
	if c.rowFn != nil {
		return c.rowFn(query, args)
	}
	return wave13Row{values: []any{uint64(0)}}
}

func (c *wave13Conn) Ping(context.Context) error             { return c.pingErr }
func (c *wave13Conn) ServerVersion() (*driver.ServerVersion, error) { return nil, errors.New("n/a") }
func (c *wave13Conn) Close() error                           { c.closed = true; return nil }

func TestWave13OpenValidationErrors(t *testing.T) {
	if _, err := Open(Config{}); err == nil {
		t.Fatal("expected empty DSN error")
	}
	if _, err := Open(Config{DSN: "://not-a-valid-dsn"}); err == nil {
		t.Fatal("expected invalid DSN error")
	}
	if _, err := New(nil, defaultTable); err == nil {
		t.Fatal("expected nil conn error")
	}
	if _, err := Open(Config{DSN: "clickhouse://127.0.0.1:9000/default", Table: "bad;table"}); err == nil {
		t.Fatal("expected invalid table name error")
	}
}

func TestWave13EventAndCredentialConditionsAndGlobRegex(t *testing.T) {
	from := time.Date(2026, 12, 27, 10, 0, 0, 500000, time.UTC) // +0.5ms -> rounds up
	to := from.Add(2 * time.Hour)
	b, err := eventConditions(analytics.EventFilter{
		NodeID: "n1", PotID: "p1", DecoyID: "d1", Service: "https", EventType: "web.exploit",
		RiskLevel: "high", EventClass: "web", ExactSourceIP: "198.51.100.1", ExactTargetIP: "192.0.2.2",
		EpisodeID: "ep-1", IngressMode: "dark_ip", NetworkDomainID: "dom-1", ClientFP: "ja4:abc",
		StackHint: "linux", CanaryBreadcrumbID: "bc-1", ArtifactSHA256: strings.Repeat("AB", 32),
		ActorClass: "Scanner", From: from, To: to,
	})
	if err != nil {
		t.Fatalf("eventConditions: %v", err)
	}
	w := b.where()
	for _, cond := range []string{
		"node_id = ?", "pot_id = ?", "decoy_id = ?", "service = ?", "event_type = ?",
		"startsWith(event_type, 'web.')", "src_ip = ?", "dst_ip = ?", "episode_id = ?",
		"ingress_mode = ?", "network_domain_id = ?", "client_fp = ?", "stack_hint = ?",
		"canary_breadcrumb_id = ?", "artifact_sha256 = ?", "JSONExtractString(payload, 'client_assessment', 'actor_class')",
	} {
		if !strings.Contains(w, cond) {
			t.Errorf("missing condition %q in %s", cond, w)
		}
	}
	// Verify sub-millisecond lower bound rounded up by 1ms.
	foundMillis := false
	for _, a := range b.arguments {
		if ms, ok := a.(int64); ok && ms == from.UnixMilli()+1 {
			foundMillis = true
		}
	}
	if !foundMillis {
		t.Fatalf("expected rounded-up lower bound %d in args %#v", from.UnixMilli()+1, b.arguments)
	}
	if _, err := eventConditions(analytics.EventFilter{SessionID: "s1", CursorMode: true}); err == nil {
		t.Fatal("expected session + cursorMode error")
	}
	if _, err := eventConditions(analytics.EventFilter{RiskLevel: "bogus"}); err == nil {
		t.Fatal("expected invalid risk level error")
	}
	if _, err := eventConditions(analytics.EventFilter{EventClass: "bogus"}); err == nil {
		t.Fatal("expected invalid event class error")
	}
	decoyB, err := eventConditions(analytics.EventFilter{EventClass: "decoy"})
	if err != nil || !strings.Contains(decoyB.where(), "startsWith(event_type, 'decoy.')") {
		t.Fatalf("unexpected decoy condition: %s %v", decoyB.where(), err)
	}

	// Credential conditions toggle sensitive columns cleanly.
	credPub, err := credentialConditions(analytics.CredentialFilter{Service: "ssh", Keyword: "root", From: from, To: to})
	if err != nil || strings.Contains(credPub.where(), "credential_password") {
		t.Fatalf("non-sensitive credential search must omit password column: %s %v", credPub.where(), err)
	}
	credSens, err := credentialConditions(analytics.CredentialFilter{Keyword: "p@ss", IncludeSensitive: true})
	if err != nil || !strings.Contains(credSens.where(), "credential_password") {
		t.Fatalf("sensitive credential search missing password column: %s %v", credSens.where(), err)
	}
	if _, err := credentialConditions(analytics.CredentialFilter{From: to, To: from}); err == nil {
		t.Fatal("expected inverted range error")
	}

	if got := globRegex("web.auth.*(v1+2)?[a]"); got != `^web\.auth\..*\(v1\+2\)\?\[a\]$` {
		t.Fatalf("globRegex = %q", got)
	}
}

func TestWave13RepositoryQueryAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	conn := &wave13Conn{}
	repo, err := New(conn, "events")
	if err != nil {
		t.Fatal(err)
	}

	// Dashboard & Trends
	conn.rowFn = func(string, []any) driver.Row { return wave13Row{values: []any{uint64(42)}} }
	stats, err := repo.Dashboard(ctx, now.Add(-time.Hour), now)
	if err != nil || stats.Events != 42 {
		t.Fatalf("Dashboard = %+v, %v", stats, err)
	}
	if _, err := repo.Dashboard(ctx, now, now.Add(-time.Hour)); err == nil {
		t.Fatal("expected Dashboard invalid range error")
	}
	conn.queryFn = func(query string, _ []any) (driver.Rows, error) {
		switch {
		case strings.Contains(query, "toStartOfDay"):
			return &wave13Rows{data: [][]any{{now, uint64(7)}}}, nil
		case strings.Contains(query, "GROUP BY node_id"):
			return &wave13Rows{data: [][]any{{"node-1", uint64(13)}}}, nil
		case strings.Contains(query, "GROUP BY credential_username"), strings.Contains(query, "GROUP BY credential_password"):
			return &wave13Rows{data: [][]any{{"admin", uint64(5)}}}, nil
		case strings.Contains(query, "credential_mechanism") && !strings.Contains(query, "raw_packet"):
			return &wave13Rows{data: [][]any{{"ev-1", "node-1", "ssh.auth", now, "198.51.100.1", "CN", "admin", "pw", "", "password", "ssh"}}}, nil
		case strings.Contains(query, "GROUP BY service"), strings.Contains(query, "GROUP BY event_type"):
			return &wave13Rows{data: [][]any{{"ssh", uint64(3)}}}, nil
		default:
			return &wave13Rows{}, nil
		}
	}
	trends, err := repo.Trends(ctx, now.Add(-24*time.Hour), now)
	if err != nil || len(trends) != 1 || trends[0].Day != "2026-12-27" || trends[0].Count != 7 {
		t.Fatalf("Trends = %#v, %v", trends, err)
	}
	counts, err := repo.CountByNodes(ctx, nil)
	if err != nil || len(counts) != 0 {
		t.Fatalf("empty CountByNodes = %#v, %v", counts, err)
	}
	counts, err = repo.CountByNodes(ctx, []string{"node-1"})
	if err != nil || counts["node-1"] != 13 {
		t.Fatalf("CountByNodes = %#v, %v", counts, err)
	}

	// ListCredentials
	credPage, err := repo.ListCredentials(ctx, analytics.CredentialFilter{Limit: 10})
	if err != nil || credPage.Total != 42 || len(credPage.Items) != 1 || len(credPage.TopUsernames) != 1 {
		t.Fatalf("ListCredentials = %#v, %v", credPage, err)
	}

	// AttackerEvidence: validation, zero count ErrNotFound, and success.
	if _, err := repo.AttackerEvidence(ctx, "bad-ip", now.Add(-time.Hour), now, 10); err == nil {
		t.Fatal("expected invalid source IP error")
	}
	conn.rowFn = func(string, []any) driver.Row {
		return wave13Row{values: []any{uint64(0), now, now, "", ""}}
	}
	if _, err := repo.AttackerEvidence(ctx, "198.51.100.1", now.Add(-time.Hour), now, 10); !errors.Is(err, analytics.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	conn.rowFn = func(query string, _ []any) driver.Row {
		if strings.Contains(query, "argMax(geo") {
			return wave13Row{values: []any{uint64(3), now.Add(-time.Hour), now, "US", "AS64512"}}
		}
		return wave13Row{values: []any{uint64(0)}}
	}
	ev, err := repo.AttackerEvidence(ctx, "198.51.100.1", now.Add(-time.Hour), now, 10)
	if err != nil || ev.Count != 3 || ev.Geo != "US" || len(ev.Services) != 1 || len(ev.EventTypes) != 1 {
		t.Fatalf("AttackerEvidence = %#v, %v", ev, err)
	}

	// CountAlertWindow
	conn.rowFn = func(string, []any) driver.Row { return wave13Row{values: []any{uint64(9)}} }
	winCount, err := repo.CountAlertWindow(ctx, analytics.AlertWindowFilter{
		From: now.Add(-time.Minute), To: now, ExcludeEventIDs: []string{"e1"},
		Service: "ssh", SourceIP: "198.51.100.1", EventTypePattern: "ssh.*",
	})
	if err != nil || winCount != 9 {
		t.Fatalf("CountAlertWindow = %d, %v", winCount, err)
	}
	if _, err := repo.CountAlertWindow(ctx, analytics.AlertWindowFilter{From: now, To: now.Add(-time.Minute)}); err == nil {
		t.Fatal("expected CountAlertWindow invalid range error")
	}

	// Get empty ID & Status ping error & Close/accessors.
	if _, err := repo.Get(ctx, "  "); !errors.Is(err, analytics.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for blank event ID, got %v", err)
	}
	conn.pingErr = errors.New("boom")
	st := repo.Status(ctx)
	if st.Healthy || st.Error == "" {
		t.Fatalf("expected unhealthy status on ping error: %+v", st)
	}
	if repo.Table() != "events" || repo.Database() != "default" {
		t.Fatalf("unexpected table/database: %s/%s", repo.Database(), repo.Table())
	}
	if err := repo.InsertAttackEvents(ctx, nil); err != nil {
		t.Fatalf("empty InsertAttackEvents: %v", err)
	}
	if err := repo.AppendBatch(ctx, nil); err != nil {
		t.Fatalf("empty AppendBatch: %v", err)
	}
	if _, _, _, err := repo.ListAttackEvents(ctx, analytics.EventFilter{Limit: 5}); err != nil {
		t.Fatalf("ListAttackEvents: %v", err)
	}
	if _, err := repo.GetAttackEvent(ctx, ""); !errors.Is(err, analytics.ErrNotFound) {
		t.Fatalf("GetAttackEvent blank: %v", err)
	}
	_ = store.AttackEvent{}
	if err := repo.Close(); err != nil || !conn.closed {
		t.Fatalf("Close: err=%v closed=%v", err, conn.closed)
	}
}

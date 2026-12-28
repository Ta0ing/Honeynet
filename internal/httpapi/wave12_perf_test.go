package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/ingest"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type sqlCountLogger struct {
	mu      sync.Mutex
	queries []string
}

func (l *sqlCountLogger) LogMode(logger.LogLevel) logger.Interface { return l }
func (l *sqlCountLogger) Info(context.Context, string, ...any)     {}
func (l *sqlCountLogger) Warn(context.Context, string, ...any)     {}
func (l *sqlCountLogger) Error(context.Context, string, ...any)    {}
func (l *sqlCountLogger) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sqlStr, _ := fc()
	l.mu.Lock()
	l.queries = append(l.queries, sqlStr)
	l.mu.Unlock()
}

func (l *sqlCountLogger) reset() {
	l.mu.Lock()
	l.queries = nil
	l.mu.Unlock()
}

func (l *sqlCountLogger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.queries)
}

func (l *sqlCountLogger) countMatching(substrs ...string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, q := range l.queries {
		upper := strings.ToUpper(q)
		match := true
		for _, s := range substrs {
			if !strings.Contains(upper, strings.ToUpper(s)) {
				match = false
				break
			}
		}
		if match {
			n++
		}
	}
	return n
}

func openWave12TestDB(t *testing.T, sqlLog logger.Interface, models ...any) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"-"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{
		Logger: sqlLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if len(models) > 0 {
		if err := db.AutoMigrate(models...); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestProtectedSetCacheHitInvalidationTTLFailClosed(t *testing.T) {
	tracer := &sqlCountLogger{}
	db := openWave12TestDB(t, tracer,
		&store.NetworkDomain{}, &store.TractionConnector{}, &store.Node{},
		&store.CoverageScope{}, &store.BGPPeer{}, &store.DarkIPLease{},
	)
	if err := store.EnsureDefaultNetworkDomain(db); err != nil {
		t.Fatal(err)
	}
	api := &API{db: db, cfg: config.Config{PublicURL: "https://203.0.113.10"}}

	baseNow := time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	domainProtectedSetCache.mu.Lock()
	origNow := domainProtectedSetCache.now
	curNow := baseNow
	domainProtectedSetCache.now = func() time.Time { return curNow }
	domainProtectedSetCache.mu.Unlock()
	t.Cleanup(func() {
		domainProtectedSetCache.mu.Lock()
		domainProtectedSetCache.now = origNow
		domainProtectedSetCache.mu.Unlock()
	})

	// Prime cache.
	tracer.reset()
	guard1, _, err := api.buildDomainProtectedSetCached(db, store.DefaultNetworkDomainID)
	if err != nil || guard1 == nil {
		t.Fatalf("first build failed: guard=%v err=%v", guard1, err)
	}
	firstQueries := tracer.count()
	if firstQueries == 0 {
		t.Fatalf("expected SQL queries on cache miss")
	}

	// Second call within 3s TTL hits cache with 0 SQL queries.
	tracer.reset()
	guard2, _, err := api.buildDomainProtectedSetCached(db, store.DefaultNetworkDomainID)
	if err != nil || guard2 == nil {
		t.Fatalf("cached build failed: guard=%v err=%v", guard2, err)
	}
	if got := tracer.count(); got != 0 {
		t.Fatalf("expected 0 SQL queries on cache hit, got %d", got)
	}

	// Invalidate on mutation forces fresh rebuild.
	invalidateDomainProtectedSetCache(db, store.DefaultNetworkDomainID)
	tracer.reset()
	if _, _, err := api.buildDomainProtectedSetCached(db, store.DefaultNetworkDomainID); err != nil {
		t.Fatal(err)
	}
	if tracer.count() == 0 {
		t.Fatalf("expected rebuild after domain invalidation")
	}

	// Advance clock past 3s TTL forces refresh.
	domainProtectedSetCache.mu.Lock()
	curNow = baseNow.Add(domainProtectedSetCacheTTL + time.Millisecond)
	domainProtectedSetCache.mu.Unlock()
	tracer.reset()
	if _, _, err := api.buildDomainProtectedSetCached(db, store.DefaultNetworkDomainID); err != nil {
		t.Fatal(err)
	}
	if tracer.count() == 0 {
		t.Fatalf("expected rebuild after TTL expiry")
	}

	// Invalidate all domains clears cache.
	invalidateAllDomainProtectedSetCaches(db)
	tracer.reset()
	if _, _, err := api.buildDomainProtectedSetCached(db, store.DefaultNetworkDomainID); err != nil {
		t.Fatal(err)
	}
	if tracer.count() == 0 {
		t.Fatalf("expected rebuild after global invalidation")
	}

	// Errors fail closed and are NEVER cached.
	errDB := openWave12TestDB(t, nil, &store.NetworkDomain{})
	errAPI := &API{db: errDB}
	sqlDB, _ := errDB.DB()
	_ = sqlDB.Close()
	if blocked, reason, pErr := errAPI.checkResponseIPProtectedCached(errDB, store.DefaultNetworkDomainID, netip.MustParseAddr("198.51.100.7")); !blocked || pErr == nil || reason != "protected_set_error" {
		t.Fatalf("expected fail-closed error, got blocked=%v reason=%q err=%v", blocked, reason, pErr)
	}
	domainProtectedSetCache.mu.RLock()
	for k := range domainProtectedSetCache.entries {
		if k.sqlDB == sqlDB {
			domainProtectedSetCache.mu.RUnlock()
			t.Fatalf("error result must never be cached")
		}
	}
	domainProtectedSetCache.mu.RUnlock()
}

type failingAnalyticsStub struct {
	analytics.Store
	err error
}

func (f *failingAnalyticsStub) InsertEvents(context.Context, []analytics.Event) error {
	return f.err
}

func TestPreCorrTTLCapAndRetryPreservation(t *testing.T) {
	api := &API{}
	base := time.Date(2026, 12, 27, 2, 10, 0, 0, time.UTC)

	// TTL eviction.
	api.storePreCorrAt("old-ev", preCorrEntry{baseAlerts: 1}, base, 15*time.Minute, 4)
	api.storePreCorrAt("fresh-ev", preCorrEntry{baseAlerts: 2}, base.Add(16*time.Minute), 15*time.Minute, 4)
	api.preCorrMu.Lock()
	api.prunePreCorrLocked(base.Add(16*time.Minute), 15*time.Minute, 4)
	_, hasOld := api.preCorrByEvent["old-ev"]
	_, hasFresh := api.preCorrByEvent["fresh-ev"]
	api.preCorrMu.Unlock()
	if hasOld || !hasFresh {
		t.Fatalf("expected old-ev evicted and fresh-ev kept: old=%v fresh=%v", hasOld, hasFresh)
	}

	// Cap eviction keeps size bounded and drops oldest first.
	for i := 0; i < 10; i++ {
		api.storePreCorrAt(fmt.Sprintf("ev-%02d", i), preCorrEntry{}, base.Add(time.Duration(i)*time.Second), 15*time.Minute, 4)
	}
	api.preCorrMu.Lock()
	n := len(api.preCorrByEvent)
	_, hasNewest := api.preCorrByEvent["ev-09"]
	api.preCorrMu.Unlock()
	if n > 4 || !hasNewest {
		t.Fatalf("expected preCorrByEvent bounded <=4 with newest kept, len=%d hasNewest=%v", n, hasNewest)
	}

	// Transient ClickHouse failure MUST preserve preCorrByEvent for WAL retry.
	db := openWave12TestDB(t, nil,
		&store.EventReceipt{}, &store.AttackEvent{}, &store.Alert{},
		&store.AlertRule{}, &store.IOC{}, &store.AuditLog{}, &store.Decoy{},
		&store.AttackEpisode{}, &store.AttackerDossier{}, &store.NetworkDomain{},
	)
	if err := store.EnsureDefaultNetworkDomain(db); err != nil {
		t.Fatal(err)
	}
	retryAPI := &API{
		db:        db,
		analytics: &failingAnalyticsStub{err: context.DeadlineExceeded},
	}
	now := time.Now().UTC()
	evID := uuid.NewString()
	epModel := store.AttackEpisode{Base: store.NewBase(), NetworkDomainID: store.DefaultNetworkDomainID, DossierID: uuid.NewString(), SourceIP: "198.51.100.42", Stage: correlation.StageRecon, Status: correlation.StatusActive, AlertCount: 1, RawEventCount: 1, FirstSeenAt: now, LastSeenAt: now}
	entry := preCorrEntry{
		baseAlerts: 0,
		res: correlation.ProcessResult{
			Episode: &correlation.EpisodeUpdate{StoreModel: epModel},
		},
	}
	retryAPI.storePreCorrAt(evID, entry, now, preCorrEntryTTL, preCorrMaxEntries)
	items := []ingest.EventItem{{
		EventID:   evID,
		NodeID:    "node-retry",
		DomainID:  store.DefaultNetworkDomainID,
		Service:   "ssh",
		EventType: "ssh.login",
		EventTime: now,
		SourceIP:  "198.51.100.42",
	}}
	proc := &serverIngestProcessor{api: retryAPI}
	if err := proc.ProcessBatch(context.Background(), 0, items); err == nil {
		t.Fatalf("expected transient ClickHouse error")
	}
	retryAPI.preCorrMu.Lock()
	_, preserved := retryAPI.preCorrByEvent[evID]
	retryAPI.preCorrMu.Unlock()
	if !preserved {
		t.Fatalf("expected preCorrByEvent entry preserved after transient ClickHouse error")
	}

	// Retry succeeds after analytics recovers, commits durably, and clears preCorrByEvent.
	retryAPI.analytics = nil
	if err := proc.ProcessBatch(context.Background(), 0, items); err != nil {
		t.Fatalf("retry ProcessBatch failed: %v", err)
	}
	retryAPI.preCorrMu.Lock()
	_, stillPresent := retryAPI.preCorrByEvent[evID]
	retryAPI.preCorrMu.Unlock()
	if stillPresent {
		t.Fatalf("expected preCorrByEvent entry cleared after durable commit")
	}
}

func TestHeartbeatWritesMergedToSingleUpdate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tracer := &sqlCountLogger{}
	db := openWave12TestDB(t, tracer, &store.Node{})
	node := store.Node{
		Base:        store.NewBase(),
		Name:        "hb-node",
		Status:      "offline",
		AddressMode: nodeAddressAuto,
		PublicIPs:   datatypes.JSON(`[]`),
		PrivateIPs:  datatypes.JSON(`[]`),
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	hub := NewHub()
	gw := NewAgentGateway(db, hub)
	api := &API{db: db, hub: hub, agents: gw}

	// 1. Legacy HTTP heartbeat: 0 extra SELECTs, 1 single UPDATE on nodes.
	body, _ := json.Marshal(map[string]any{
		"version": "1.1.0", "os": "linux", "arch": "amd64", "healthy": true,
		"ips": []string{"10.10.0.5", "203.0.113.55"},
	})
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/heartbeat", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.RemoteAddr = "203.0.113.55:44321"
	c.Set("agent.node", node)

	tracer.reset()
	api.agentHeartbeat(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("agentHeartbeat status=%d body=%s", rec.Code, rec.Body.String())
	}
	if updates := tracer.countMatching("UPDATE", "nodes"); updates != 1 {
		t.Fatalf("expected 1 UPDATE on nodes in agentHeartbeat, got %d (%v)", updates, tracer.queries)
	}
	if selects := tracer.countMatching("SELECT", "nodes"); selects != 0 {
		t.Fatalf("expected 0 extra SELECTs on nodes in agentHeartbeat, got %d (%v)", selects, tracer.queries)
	}

	// 2. WebSocket handleHeartbeat: 1 SELECT + 1 UPDATE on nodes (down from 2 SELECTs + 2 UPDATEs).
	healthy := true
	hbPayload, _ := json.Marshal(map[string]any{
		"version": "1.1.0", "os": "linux", "arch": "amd64", "healthy": healthy,
		"ips": []string{"10.10.0.6", "203.0.113.56"},
	})
	client := &agentConnection{gateway: gw, nodeID: node.ID, generation: 1}
	gw.mu.Lock()
	gw.connections[node.ID] = client
	gw.generations[node.ID] = 1
	gw.mu.Unlock()

	tracer.reset()
	gw.handleHeartbeat(client, AgentEnvelope{Type: "heartbeat", Payload: hbPayload})
	if updates := tracer.countMatching("UPDATE", "nodes"); updates != 1 {
		t.Fatalf("expected 1 UPDATE on nodes in handleHeartbeat, got %d (%v)", updates, tracer.queries)
	}
	if selects := tracer.countMatching("SELECT", "nodes"); selects != 1 {
		t.Fatalf("expected 1 SELECT on nodes in handleHeartbeat, got %d (%v)", selects, tracer.queries)
	}

	var saved store.Node
	if err := db.First(&saved, "id = ?", node.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Status != "online" || saved.Version != "1.1.0" || !strings.Contains(string(saved.PrivateIPs), "10.10.0.6") {
		t.Fatalf("merged heartbeat lost fields: status=%q version=%q private=%s", saved.Status, saved.Version, string(saved.PrivateIPs))
	}
}

func TestRateLimitersHardCapAndThrottledSweep(t *testing.T) {
	now := time.Date(2026, 12, 27, 2, 20, 0, 0, time.UTC)

	login := newLoginAttemptLimiter()
	login.now = func() time.Time { return now }
	for i := 0; i < loginAttemptMaxEntries+4000; i++ {
		login.failure(fmt.Sprintf("198.51.100.%d-%d", i/250, i%250))
	}
	if got := len(login.attempts); got > loginAttemptMaxEntries {
		t.Fatalf("loginAttemptLimiter exceeded hard cap: %d > %d", got, loginAttemptMaxEntries)
	}
	if got := login.sweepCount; got != 1 {
		t.Fatalf("expected exactly 1 throttled sweep within same instant, got %d", got)
	}
	now = now.Add(loginAttemptSweepInterval + time.Millisecond)
	login.failure("198.51.100.250-1")
	if got := login.sweepCount; got != 2 {
		t.Fatalf("expected second sweep after interval elapsed, got %d", got)
	}

	mcp := newMCPRateLimiter()
	now = time.Date(2026, 12, 27, 2, 25, 0, 0, time.UTC)
	mcp.now = func() time.Time { return now }
	for i := 0; i < mcpRateLimitMaxEntries+4000; i++ {
		if !mcp.allow(fmt.Sprintf("tok-%d", i)) {
			t.Fatalf("first hit for key %d should be allowed", i)
		}
	}
	if got := len(mcp.buckets); got > mcpRateLimitMaxEntries {
		t.Fatalf("mcpRateLimiter exceeded hard cap: %d > %d", got, mcpRateLimitMaxEntries)
	}
	if got := mcp.sweepCount; got != 1 {
		t.Fatalf("expected exactly 1 throttled MCP sweep within same instant, got %d", got)
	}
	now = now.Add(mcpRateLimitSweepInterval + time.Millisecond)
	mcp.allow("tok-next")
	if got := mcp.sweepCount; got != 2 {
		t.Fatalf("expected second MCP sweep after interval elapsed, got %d", got)
	}
}

func TestUpgradesListBatchEquivalenceAndQueryCount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tracer := &sqlCountLogger{}
	db := openWave12TestDB(t, tracer,
		&store.AgentRelease{}, &store.AgentBuild{},
		&store.UpgradeRollout{}, &store.UpgradeTask{}, &store.Node{},
	)
	api := &API{db: db, cfg: config.Config{DownloadsDir: t.TempDir()}}

	for i := 0; i < 5; i++ {
		rel := store.AgentRelease{Base: store.NewBase(), Version: fmt.Sprintf("1.0.%d", i), Status: "active", KeyID: "k1"}
		node := store.Node{Base: store.NewBase(), Name: fmt.Sprintf("n-%d", i), Status: "online", OS: "linux", Arch: "amd64"}
		if err := db.Create(&rel).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&node).Error; err != nil {
			t.Fatal(err)
		}
		b := store.AgentBuild{Base: store.NewBase(), ReleaseID: rel.ID, OS: "linux", Arch: "amd64", Filename: "agent", SHA256: strings.Repeat("a", 64), Signature: "sig", Size: 10}
		ro := store.UpgradeRollout{Base: store.NewBase(), Name: fmt.Sprintf("ro-%d", i), ReleaseID: rel.ID, Version: rel.Version, Strategy: "canary", Status: "running"}
		if err := db.Create(&b).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&ro).Error; err != nil {
			t.Fatal(err)
		}
		tk := store.UpgradeTask{Base: store.NewBase(), RolloutID: ro.ID, NodeID: node.ID, BuildID: b.ID, Wave: 1, TargetVersion: rel.Version, Status: "succeeded"}
		if err := db.Create(&tk).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Releases: 2 SQL queries (1 releases + 1 builds IN), not 1+5.
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/releases", nil)
	tracer.reset()
	api.listAgentReleases(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("listAgentReleases status=%d body=%s", rec.Code, rec.Body.String())
	}
	if q := tracer.count(); q != 2 {
		t.Fatalf("expected 2 batched queries in listAgentReleases, got %d (%v)", q, tracer.queries)
	}
	var relResp struct {
		Data []struct {
			Builds []store.AgentBuild `json:"builds"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &relResp); err != nil || len(relResp.Data) != 5 {
		t.Fatalf("unexpected releases response: len=%d err=%v", len(relResp.Data), err)
	}
	for i, item := range relResp.Data {
		if len(item.Builds) != 1 {
			t.Fatalf("release %d expected 1 build, got %d", i, len(item.Builds))
		}
	}

	// Rollouts: 3 SQL queries (1 rollouts + 1 tasks IN + 1 nodes IN), not 1+2*5.
	rec2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(rec2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/api/v1/upgrades", nil)
	tracer.reset()
	api.listUpgradeRollouts(c2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("listUpgradeRollouts status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if q := tracer.count(); q != 3 {
		t.Fatalf("expected 3 batched queries in listUpgradeRollouts, got %d (%v)", q, tracer.queries)
	}
	var roResp struct {
		Data []struct {
			Tasks    []map[string]any `json:"tasks"`
			Progress struct {
				Total    int `json:"total"`
				Finished int `json:"finished"`
				Percent  int `json:"percent"`
			} `json:"progress"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &roResp); err != nil || len(roResp.Data) != 5 {
		t.Fatalf("unexpected rollouts response: len=%d err=%v", len(roResp.Data), err)
	}
	for i, item := range roResp.Data {
		if len(item.Tasks) != 1 || item.Progress.Total != 1 || item.Progress.Finished != 1 || item.Progress.Percent != 100 {
			t.Fatalf("rollout %d unexpected tasks/progress: %+v", i, item)
		}
	}
}

func TestSchemaCacheAndCompositeIndexes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tracer := &sqlCountLogger{}
	db := openWave12TestDB(t, tracer)
	cfg := config.Config{
		AdminUsername: "admin",
		AdminPassword: "test-password-123",
	}
	if err := store.MigrateAndSeed(db, cfg); err != nil {
		t.Fatal(err)
	}

	// Verify composite indexes exist after store.Migrate.
	wantIndexes := []struct {
		model any
		name  string
	}{
		{&store.Alert{}, "idx_alert_del_status_created_id"},
		{&store.Alert{}, "idx_alert_status_level_created"},
		{&store.Alert{}, "idx_alert_level_created"},
		{&store.AuditLog{}, "idx_audit_del_created"},
		{&store.AttackEvent{}, "idx_event_src_ts"},
		{&store.AttackEvent{}, "idx_event_type_ts"},
		{&store.AttackEvent{}, "idx_event_created"},
		{&store.PotInstance{}, "idx_pot_node_status"},
		{&store.AttackEpisode{}, "idx_ep_domain_status_last"},
		{&store.AttackEpisode{}, "idx_ep_status_risk"},
		{&store.AttackerDossier{}, "idx_dos_status_last"},
		{&store.AttackerDossier{}, "idx_dos_status_risk"},
		{&store.CanaryBreadcrumb{}, "idx_canary_domain_status_trig"},
		{&store.CanaryBreadcrumb{}, "idx_canary_status_expires"},
	}
	for _, spec := range wantIndexes {
		if !db.Migrator().HasIndex(spec.model, spec.name) {
			t.Fatalf("missing composite index %s on %T", spec.name, spec.model)
		}
	}

	// Verify schema_cache avoids repeated sqlite_master metadata probes in MITRE & AI tools.
	api := &API{db: db}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/mitre/matrix", nil)
	api.getMITREMatrix(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("getMITREMatrix status=%d", rec.Code)
	}
	_, _ = api.querySteeringAndResponsePosture(context.Background(), "", nil)

	tracer.reset()
	rec2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(rec2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/api/v1/mitre/matrix", nil)
	api.getMITREMatrix(c2)
	_, _ = api.querySteeringAndResponsePosture(context.Background(), "", nil)
	if metaProbes := tracer.countMatching("SQLITE_MASTER"); metaProbes != 0 {
		t.Fatalf("expected 0 sqlite_master probes on warm schema_cache, got %d (%v)", metaProbes, tracer.queries)
	}
}

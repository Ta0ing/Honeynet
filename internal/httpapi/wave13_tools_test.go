package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type stubToolsAnalytics struct {
	analytics.Store
	listPage analytics.EventPage
	listErr  error
	evidence analytics.AttackerEvidence
	evErr    error
	lastList analytics.EventFilter
}

func (s *stubToolsAnalytics) List(_ context.Context, f analytics.EventFilter) (analytics.EventPage, error) {
	s.lastList = f
	return s.listPage, s.listErr
}

func (s *stubToolsAnalytics) AttackerEvidence(_ context.Context, _ string, _, _ time.Time, _ int) (analytics.AttackerEvidence, error) {
	return s.evidence, s.evErr
}

func newToolsTestDB(t *testing.T, models ...any) *gorm.DB {
	t.Helper()
	dsn := "file:" + uuid.NewString() + "?mode=memory&cache=shared&_busy_timeout=5000"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if len(models) > 0 {
		if err := db.AutoMigrate(models...); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	return db
}

func TestWave13AIRecentEventsAndAttackerEvidenceTools(t *testing.T) {
	ctx := context.Background()
	nilRecent := aiRecentEventsTool{}
	if _, err := nilRecent.Execute(ctx, nil); err == nil {
		t.Fatal("expected error when analytics store is nil")
	}
	nilEvidence := aiAttackerEvidenceTool{}
	if _, err := nilEvidence.Execute(ctx, json.RawMessage(`{"source_ip":"198.51.100.1"}`)); err == nil {
		t.Fatal("expected error when analytics store is nil")
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	stub := &stubToolsAnalytics{
		listPage: analytics.EventPage{
			HasMore: true,
			Items: []analytics.Event{{
				EventID:    "ev-1",
				EventTime:  now,
				NodeID:     "node-1",
				Service:    "ssh",
				EventType:  "ssh.auth",
				SourceIP:   "198.51.100.9",
				TargetIP:   "192.0.2.10",
				TargetPort: 22,
				RawPacket:  "SECRET-RAW-PACKET",
			}},
		},
		evidence: analytics.AttackerEvidence{
			SourceIP:   "198.51.100.9",
			Geo:        "CN",
			ASN:        "AS64512",
			Count:      4,
			FirstSeen:  now.Add(-time.Hour),
			LastSeen:   now,
			Services:   []analytics.NamedCount{{Name: "ssh", Count: 4}},
			EventTypes: []analytics.NamedCount{{Name: "ssh.auth", Count: 4}},
		},
	}

	recentTool := aiRecentEventsTool{analytics: stub}
	for _, bad := range []string{
		`{bad`,
		`{"source_ip":"not-an-ip"}`,
		`{"node_id":"` + strings.Repeat("n", 65) + `"}`,
		`{"hours":0}`,
		`{"hours":721}`,
		`{"limit":0}`,
		`{"limit":101}`,
	} {
		if _, err := recentTool.Execute(ctx, json.RawMessage(bad)); err == nil {
			t.Fatalf("recentTool accepted invalid input %s", bad)
		}
	}
	res, err := recentTool.Execute(ctx, json.RawMessage(`{"source_ip":" 198.51.100.9 ","hours":6,"limit":10}`))
	if err != nil {
		t.Fatalf("recentTool execute: %v", err)
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), "SECRET-RAW-PACKET") {
		t.Fatalf("recentTool leaked raw packet: %s", encoded)
	}
	if stub.lastList.ExactSourceIP != "198.51.100.9" || stub.lastList.Limit != 10 || !stub.lastList.CursorMode {
		t.Fatalf("unexpected filter: %+v", stub.lastList)
	}
	stub.listErr = errors.New("clickhouse down")
	if _, err := recentTool.Execute(ctx, nil); err == nil {
		t.Fatal("expected list error propagation")
	}

	evTool := aiAttackerEvidenceTool{analytics: stub}
	for _, bad := range []string{`{bad`, `{"source_ip":"bad"}`, `{"source_ip":"198.51.100.9","days":0}`, `{"source_ip":"198.51.100.9","days":366}`} {
		if _, err := evTool.Execute(ctx, json.RawMessage(bad)); err == nil {
			t.Fatalf("evTool accepted invalid input %s", bad)
		}
	}
	evRes, err := evTool.Execute(ctx, json.RawMessage(`{"source_ip":"198.51.100.9","days":7}`))
	if err != nil {
		t.Fatalf("evTool execute: %v", err)
	}
	evMap := evRes.(map[string]any)
	if evMap["source_ip"] != "198.51.100.9" || evMap["count"] != uint64(4) {
		t.Fatalf("unexpected evidence result: %#v", evMap)
	}
	stub.evErr = analytics.ErrNotFound
	if _, err := evTool.Execute(ctx, json.RawMessage(`{"source_ip":"198.51.100.9"}`)); !errors.Is(err, analytics.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestWave13AIRuleAndCanaryToolsAndLegacyCopy(t *testing.T) {
	ctx := context.Background()
	emptyDB := newToolsTestDB(t, &store.DetectionRule{})
	emptyAPI := &API{db: emptyDB}

	// Missing CanaryBreadcrumb table returns empty result cleanly.
	bcTool := aiCanaryCausalChainTool{api: emptyAPI}
	if desc := bcTool.Description(); strings.Contains(desc, "染色蜜饵") || strings.Contains(desc, "失陷源节点") ||
		!strings.Contains(desc, "追踪令牌") || !strings.Contains(desc, "泄露源节点") {
		t.Fatalf("unexpected canary tool description: %q", desc)
	}
	out, err := bcTool.Execute(ctx, nil)
	if err != nil {
		t.Fatalf("canary empty table: %v", err)
	}
	if out.(map[string]any)["count"].(int) != 0 {
		t.Fatalf("expected 0 breadcrumbs, got %#v", out)
	}

	ruleTool := aiRuleSummaryTool{api: emptyAPI}
	if _, err := ruleTool.Execute(ctx, json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected JSON error")
	}
	if _, err := ruleTool.Execute(ctx, json.RawMessage(`{"rule_key":"`+strings.Repeat("k", 161)+`"}`)); err == nil {
		t.Fatal("expected rule_key length error")
	}
	if err := emptyDB.Create(&store.DetectionRule{
		Base: store.NewBase(), RuleKey: "r-enabled", Name: "Enabled Rule", Severity: "high", Source: "builtin", Enabled: true, Revision: 3, Patterns: datatypes.JSON(`[]`),
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := emptyDB.Create(&store.DetectionRule{
		Base: store.NewBase(), RuleKey: "r-disabled", Name: "Disabled Rule", Severity: "low", Source: "custom", Enabled: false, Revision: 1, Patterns: datatypes.JSON(`[]`),
	}).Error; err != nil {
		t.Fatal(err)
	}
	rOut, err := ruleTool.Execute(ctx, json.RawMessage(`{"rule_key":"r-enabled"}`))
	if err != nil {
		t.Fatalf("ruleTool execute: %v", err)
	}
	if rOut.(map[string]any)["count"].(int) != 1 {
		t.Fatalf("expected 1 enabled rule, got %#v", rOut)
	}

	// Populated canary breadcrumbs with redaction check and domain filter.
	db := newToolsTestDB(t, &store.CanaryBreadcrumb{})
	api := &API{db: db}
	domA, domB := uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()
	bcA := store.CanaryBreadcrumb{
		Base: store.NewBase(), Name: "token-a", DomainID: domA, TokenKind: "mysql",
		SecretHash: "sha256-secret-must-hide", MySQLNativeHash: "mysql-hash-must-hide", NTHash: "nt-hash-must-hide",
		SourceNodeName: "app-01", DeployedPath: "/etc/app.conf", Status: "triggered", HitCount: 2, LastTriggeredAt: &now,
	}
	bcB := store.CanaryBreadcrumb{
		Base: store.NewBase(), Name: "token-b", DomainID: domB, TokenKind: "ssh",
		SecretHash: "other-secret", Status: "active",
	}
	if err := db.Create(&bcA).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&bcB).Error; err != nil {
		t.Fatal(err)
	}
	bcTool = aiCanaryCausalChainTool{api: api}
	if _, err := bcTool.Execute(ctx, json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected JSON error")
	}
	cOut, err := bcTool.Execute(ctx, json.RawMessage(`{"domain_id":"`+domA+`","breadcrumb_id":"`+bcA.ID+`"}`))
	if err != nil {
		t.Fatalf("bcTool execute: %v", err)
	}
	rawJSON, _ := json.Marshal(cOut)
	for _, secret := range []string{"sha256-secret-must-hide", "mysql-hash-must-hide", "nt-hash-must-hide", bcB.ID} {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("canary output leaked %q: %s", secret, rawJSON)
		}
	}
	if cOut.(map[string]any)["count"].(int) != 1 {
		t.Fatalf("expected 1 filtered breadcrumb, got %#v", cOut)
	}
}

func TestWave13AIArtifactAndSteeringToolsAndNewAIAgent(t *testing.T) {
	ctx := context.Background()
	db := newToolsTestDB(t, &store.Node{}, &store.AttackEvent{}, &store.DarkIPLease{}, &store.TractionLease{}, &store.ResponseLease{}, &store.ResponsePolicy{}, &store.BGPPeer{})
	vaultDir := t.TempDir()
	backend, err := vault.NewLocalFSBackend(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.LoadOrCreateKey(vaultDir + "/master.key")
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(vault.Config{RootDir: vaultDir, MasterKey: key, MaxVaultBytes: 1 << 20, Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	sample := []byte("inert-wave13-sample-bytes")
	sum := sha256.Sum256(sample)
	sampleSHA := hex.EncodeToString(sum[:])
	if _, _, err := v.PutStream(ctx, vault.ObjectHeader{
		ArtifactKind:   vault.ArtifactKindSample,
		OriginalSHA256: sampleSHA,
		OriginalSize:   int64(len(sample)),
		FirstNodeID:    "node-a",
		FirstEventID:   "evt-v1",
		CapturedAtUnix: time.Now().UTC().Unix(),
	}, bytes.NewReader(sample)); err != nil {
		t.Fatalf("vault PutStream: %v", err)
	}

	domA := uuid.NewString()
	domB := uuid.NewString()
	nodeA := store.Node{Base: store.Base{ID: "node-a"}, Name: "edge-a", Status: "online", Role: protocol.AgentRoleEdgeLite, PrimaryDomainID: domA}
	nodeB := store.Node{Base: store.Base{ID: "node-b"}, Name: "full-b", Status: "online", Role: protocol.AgentRoleFull, PrimaryDomainID: domB}
	if err := db.Create(&nodeA).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&nodeB).Error; err != nil {
		t.Fatal(err)
	}
	evSHA := strings.Repeat("cd", 32)
	payload := `{"artifacts":[{"kind":"malware_sample","name":"drop.bin","sha256":"` + evSHA + `","size":123,"content_type":"application/octet-stream"}]}`
	ev := store.AttackEvent{
		EventID: "evt-art-1", NodeID: "node-a", Service: "http", EventType: "web.upload",
		SrcIP: "198.51.100.77", Timestamp: time.Now().UTC(), Payload: datatypes.JSON(payload),
	}
	if err := db.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}

	api := &API{db: db, vault: v}
	artTool := aiArtifactSummaryTool{api: api}
	if _, err := artTool.Execute(ctx, json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected JSON error")
	}
	artRes, err := artTool.Execute(ctx, json.RawMessage(`{"limit":10}`))
	if err != nil {
		t.Fatalf("artTool execute: %v", err)
	}
	if artRes.(map[string]any)["count"].(int) != 2 {
		t.Fatalf("expected 1 vault + 1 event artifact, got %#v", artRes)
	}
	sampleOnly, err := artTool.Execute(ctx, json.RawMessage(`{"kind":"sample","limit":10}`))
	if err != nil || sampleOnly.(map[string]any)["count"].(int) != 1 {
		t.Fatalf("expected 1 vault sample artifact, got %#v err=%v", sampleOnly, err)
	}
	domRes, err := api.queryArtifactSummary(ctx, domB, json.RawMessage(`{"limit":10}`))
	if err != nil {
		t.Fatalf("domain-filtered artifact summary: %v", err)
	}
	if domRes.(map[string]any)["count"].(int) != 0 {
		t.Fatalf("expected 0 artifacts in domB, got %#v", domRes)
	}

	// Steering posture tool redacts BGP MD5Password and filters by domain.
	active := true
	if err := db.Create(&store.DarkIPLease{Base: store.NewBase(), DomainID: domA, DarkIP: "198.51.100.200", ActiveSlot: &active, TargetNodeID: "node-a", NextHopIP: "192.0.2.1", Mode: "l2", Status: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&store.TractionLease{Base: store.NewBase(), DomainID: domA, AttackerIP: "203.0.113.5", ActiveSlot: &active, TargetUpstream: "192.0.2.10:8080", SourceWAF: "nginx", Reason: "probe", Status: "active", TTLSeconds: 300, ExpiresAt: time.Now().Add(time.Minute)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&store.ResponseLease{Base: store.NewBase(), NodeID: "node-a", NetworkDomainID: domA, AttackerIP: "203.0.113.5", Action: "rate_limit", ActiveSlot: &active, Status: "active", ExpiresAt: time.Now().Add(5 * time.Minute)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&store.ResponsePolicy{Base: store.NewBase(), Name: "pol-a", Enabled: true, NetworkDomainID: domA, TriggerStage: "probing", Action: "rate_limit"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&store.BGPPeer{Base: store.NewBase(), Name: "peer-a", DomainID: domA, Enabled: true, PeerIP: "192.0.2.254", PeerASN: 65001, LocalASN: 65000, RouterID: "192.0.2.1", Communities: datatypes.JSON(`[]`), MD5Password: "BGP-SECRET-NEVER-LEAK"}).Error; err != nil {
		t.Fatal(err)
	}
	postureTool := aiSteeringPostureTool{api: api}
	pOut, err := postureTool.Execute(ctx, json.RawMessage(`{"domain_id":"`+domA+`"}`))
	if err != nil {
		t.Fatalf("postureTool execute: %v", err)
	}
	pRaw, _ := json.Marshal(pOut)
	if strings.Contains(string(pRaw), "BGP-SECRET-NEVER-LEAK") {
		t.Fatalf("steering posture leaked BGP MD5Password: %s", pRaw)
	}
	pm := pOut.(map[string]any)
	if pm["active_darkip_leases"].(int64) != 1 || pm["active_traction_leases"].(int64) != 1 ||
		pm["active_response_leases"].(int64) != 1 || pm["enabled_response_policies"].(int64) != 1 ||
		pm["edge_and_sandbox_nodes"].(int64) != 1 {
		t.Fatalf("unexpected posture counts: %#v", pm)
	}

	// Empty DB posture omits optional tables safely.
	bareAPI := &API{db: newToolsTestDB(t)}
	bareOut, err := (aiSteeringPostureTool{api: bareAPI}).Execute(ctx, nil)
	if err != nil || bareOut.(map[string]any)["active_darkip_leases"].(int64) != 0 {
		t.Fatalf("expected zeroed posture on bare DB, got %#v err=%v", bareOut, err)
	}

	// newAIAgent registers 4 tools without analytics and 6 with analytics.
	agNoAnalytics, err := bareAPI.newAIAgent()
	if err != nil || agNoAnalytics == nil {
		t.Fatalf("newAIAgent without analytics failed: %v", err)
	}
	bareAPI.analytics = &stubToolsAnalytics{}
	agWithAnalytics, err := bareAPI.newAIAgent()
	if err != nil || agWithAnalytics == nil {
		t.Fatalf("newAIAgent with analytics failed: %v", err)
	}
}

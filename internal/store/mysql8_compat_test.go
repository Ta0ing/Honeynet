package store_test

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

func allMigratedModels() []any {
	return []any{
		&store.User{},
		&store.AuditLog{},
		&store.PlatformOEMSetting{},
		&store.NetworkDomain{},
		&store.NodeDomainBinding{},
		&store.Node{},
		&store.NodeSenseConfig{},
		&store.PotService{},
		&store.PotTemplate{},
		&store.PotInstance{},
		&store.Decoy{},
		&store.CanaryBreadcrumb{},
		&store.AttackEvent{},
		&store.EventReceipt{},
		&store.EventMigrationCheckpoint{},
		&store.Alert{},
		&store.AlertRule{},
		&store.DetectionRule{},
		&store.AIAnalysis{},
		&store.AIHarnessRun{},
		&store.DetectionRuleProposal{},
		&store.DetectionRuleFeedback{},
		&store.AISetting{},
		&store.OperationFollowup{},
		&store.CoverageScope{},
		&store.AssetMarker{},
		&store.AssetMarkerHit{},
		&store.Incident{},
		&store.IncidentAlert{},
		&store.AlertChannel{},
		&store.AlertDelivery{},
		&store.TractionConnector{},
		&store.TractionPolicy{},
		&store.TractionLease{},
		&store.NetworkDevice{},
		&store.DarkIPLease{},
		&store.BGPPeer{},
		&store.SteeringDelivery{},
		&store.AgentRelease{},
		&store.AgentBuild{},
		&store.UpgradeRollout{},
		&store.UpgradeTask{},
		&store.IOC{},
		&store.IntelFeed{},
		&store.AttackEpisode{},
		&store.AttackerDossier{},
		&store.WebBundle{},
		&store.ResponseLease{},
		&store.ResponsePolicy{},
		&store.ActionProposal{},
		&store.DelegationToken{},
		&store.ServerInstance{},
		&store.ServerLease{},
		&store.ServerCommandOutbox{},
		&store.ConsoleBroadcastLog{},
	}
}

func TestMySQL8SchemaConstraintsIPv6SizesAndIndexKeyBudgets(t *testing.T) {
	cache := &sync.Map{}
	namer := schema.NamingStrategy{}

	schemasByTable := make(map[string]*schema.Schema)
	for _, model := range allMigratedModels() {
		sc, err := schema.Parse(model, cache, namer)
		if err != nil {
			t.Fatalf("parse schema for %T: %v", model, err)
		}
		schemasByTable[sc.Table] = sc

		// 1. MySQL 8 forbids literal SQL DEFAULT values on BLOB, TEXT, or JSON columns (Error 1101).
		for _, field := range sc.Fields {
			dt := strings.ToLower(string(field.DataType))
			gormType := strings.ToLower(string(field.GORMDataType))
			tagType := strings.ToLower(field.TagSettings["TYPE"])
			isBlobTextOrJSON := strings.Contains(tagType, "json") ||
				strings.Contains(tagType, "text") ||
				strings.Contains(tagType, "blob") ||
				dt == "bytes" || gormType == "bytes"
			if isBlobTextOrJSON && field.HasDefaultValue && field.DefaultValueInterface != nil {
				t.Fatalf("MySQL 8 Error 1101 hazard on %s.%s (type=%q): literal default %q on BLOB/TEXT/JSON column",
					sc.Table, field.DBName, tagType, field.DefaultValue)
			}
		}

		// 2. MySQL 8 utf8mb4 InnoDB DYNAMIC index key length must never exceed 3072 bytes (768 chars).
		for _, idx := range sc.ParseIndexes() {
			totalBytes := 0
			for _, opt := range idx.Fields {
				f := opt.Field
				switch {
				case opt.Length > 0:
					totalBytes += opt.Length * 4
				case strings.HasPrefix(strings.ToLower(f.TagSettings["TYPE"]), "char("):
					totalBytes += 36 * 4
				case f.Size > 0 && (f.DataType == schema.String || f.GORMDataType == schema.String):
					totalBytes += f.Size * 4
				case f.DataType == schema.String:
					// GORM MySQL default string size when unspecified on an indexed column is 191 or 256.
					totalBytes += 256 * 4
				default:
					totalBytes += 16
				}
			}
			if totalBytes > 3072 {
				t.Fatalf("MySQL 8 index %s on %s requires %d bytes (> 3072 utf8mb4 limit)",
					idx.Name, sc.Table, totalBytes)
			}
		}
	}

	// 3. Verify every IP / CIDR / hash column can hold full 39-char IPv6, 43-char /128 CIDR, or digest hex without truncation.
	wantMinSizes := []struct {
		table   string
		column  string
		minSize int
	}{
		{"dark_ip_leases", "dark_ip", 64},
		{"dark_ip_leases", "next_hop_ip", 64},
		{"bgp_peers", "peer_ip", 64},
		{"bgp_peers", "explicit_next_hop", 64},
		{"bgp_peers", "router_id", 64},
		{"nodes", "ip", 64},
		{"nodes", "public_ip", 64},
		{"events", "src_ip", 64},
		{"events", "dst_ip", 64},
		{"alerts", "source_ip", 64},
		{"incidents", "source_ip", 64},
		{"audit_logs", "ip", 64},
		{"traction_connectors", "last_pull_ip", 64},
		{"traction_leases", "attacker_ip", 64},
		{"coverage_scopes", "cidr", 64},
		{"canary_breadcrumbs", "source_ip", 64},
		{"canary_breadcrumbs", "last_attacker_ip", 64},
		{"canary_breadcrumbs", "secret_hash", 64},
		{"canary_breadcrumbs", "mysql_native_hash", 40},
		{"canary_breadcrumbs", "nt_hash", 32},
		{"canary_breadcrumbs", "ssh_key_fingerprint", 128},
		{"nodes", "connected_server_id", 36},
		{"attack_episodes", "source_ip", 64},
		{"response_leases", "attacker_ip", 64},
		{"response_leases", "pcap_artifact_sha", 64},
		{"web_bundles", "sha256", 64},
		{"action_proposals", "proposal_sha256", 64},
		{"delegation_tokens", "token_hash", 64},
	}
	for _, tc := range wantMinSizes {
		sc := schemasByTable[tc.table]
		if sc == nil {
			t.Fatalf("missing table schema %s", tc.table)
		}
		field := sc.FieldsByDBName[tc.column]
		if field == nil {
			t.Fatalf("missing column %s.%s", tc.table, tc.column)
		}
		if field.Size < tc.minSize {
			t.Fatalf("%s.%s size = %d, want >= %d", tc.table, tc.column, field.Size, tc.minSize)
		}
	}

	// 4. Verify v0.32.0 CanaryBreadcrumb columns define explicit NOT NULL DEFAULT '' for MySQL 8 INSTANT ADD COLUMN safety.
	canarySchema := schemasByTable["canary_breadcrumbs"]
	for _, col := range []string{"mysql_native_hash", "nt_hash"} {
		f := canarySchema.FieldsByDBName[col]
		if f == nil || !f.NotNull || !f.HasDefaultValue || f.DefaultValue != "" {
			t.Fatalf("canary_breadcrumbs.%s must be NOT NULL DEFAULT '', got NotNull=%v HasDefault=%v Default=%q",
				col, f != nil && f.NotNull, f != nil && f.HasDefaultValue, f.DefaultValue)
		}
	}

	// 5. DetectionRule stores extended YARA boolean condition & MITRE metadata in TEXT/JSON without fixed VARCHAR truncation.
	detSchema := schemasByTable["detection_rules"]
	if f := detSchema.FieldsByDBName["original_condition"]; f == nil || strings.ToLower(f.TagSettings["TYPE"]) != "text" {
		t.Fatalf("detection_rules.original_condition expected type:text, got %+v", f)
	}
	if f := detSchema.FieldsByDBName["patterns"]; f == nil || strings.ToLower(f.TagSettings["TYPE"]) != "json" {
		t.Fatalf("detection_rules.patterns expected type:json, got %+v", f)
	}

	// 6. Verify additive Node HA and role/queue columns are INSTANT ADD COLUMN safe (explicit NOT NULL DEFAULT).
	nodeSchema := schemasByTable["nodes"]
	for col, wantDefault := range map[string]string{"connected_server_id": "", "gateway_epoch": "0", "role": "full", "queued_events": "0"} {
		f := nodeSchema.FieldsByDBName[col]
		if f == nil || !f.NotNull || !f.HasDefaultValue || f.DefaultValue != wantDefault {
			t.Fatalf("nodes.%s must be NOT NULL DEFAULT %q, got NotNull=%v HasDefault=%v Default=%q",
				col, wantDefault, f != nil && f.NotNull, f != nil && f.HasDefaultValue, f.DefaultValue)
		}
	}
	propSchema := schemasByTable["action_proposals"]
	if f := propSchema.FieldsByDBName["reject_reason"]; f == nil || !f.NotNull || !f.HasDefaultValue || f.DefaultValue != "" || f.Size < 255 {
		t.Fatalf("action_proposals.reject_reason must be VARCHAR(>=255) NOT NULL DEFAULT '', got %+v", f)
	}
	rpSchema := schemasByTable["response_policies"]
	if rpSchema == nil {
		t.Fatal("missing table schema response_policies")
	}
	for _, col := range []string{"name", "enabled", "network_domain_id", "trigger_stage", "min_risk_score", "action", "duration_sec", "rate_per_sec", "burst", "node_id", "pcap_max_bytes", "last_triggered_at"} {
		if rpSchema.FieldsByDBName[col] == nil {
			t.Fatalf("missing column response_policies.%s", col)
		}
	}
}

func TestWave1ModelsAutoMigrateIdempotentAndActiveSlotRoundTrip(t *testing.T) {
	dsn := "file:" + strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()) + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	cfg := config.Config{
		Version:       "0.33.0",
		AdminUsername: "admin",
		AdminPassword: "Wave1TestPassword!2026",
	}
	if err := store.MigrateAndSeed(db, cfg); err != nil {
		t.Fatalf("first MigrateAndSeed failed: %v", err)
	}
	if err := store.MigrateAndSeed(db, cfg); err != nil {
		t.Fatalf("second MigrateAndSeed (idempotence check) failed: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	v6 := "2001:0db8:85a3:0042:0000:8a2e:0370:7334"
	active := true

	dossier := store.AttackerDossier{
		Base:             store.NewBase(),
		Status:           "tracking",
		MaxStage:         "recon",
		MaxRiskScore:     35,
		ActorClass:       "scanner",
		EpisodeCount:     1,
		TotalEvents:      12,
		ObservedIPs:      datatypes.JSON(`["` + v6 + `"]`),
		IdentityAnchors:  datatypes.JSON(`[]`),
		ClientFPs:        datatypes.JSON(`["ja3:0123456789abcdef0123456789abcdef"]`),
		PatientZeroNodes: datatypes.JSON(`[]`),
		FirstSeenAt:      now,
		LastSeenAt:       now,
		Revision:         1,
	}
	if err := db.Create(&dossier).Error; err != nil {
		t.Fatalf("create AttackerDossier: %v", err)
	}

	ep1 := store.AttackEpisode{
		Base:             store.NewBase(),
		NetworkDomainID:  store.DefaultNetworkDomainID,
		DossierID:        dossier.ID,
		SourceIP:         v6,
		ActiveSlot:       &active,
		Stage:            "recon",
		Status:           "active",
		RiskScore:        35,
		ActorClass:       "scanner",
		RawEventCount:    12,
		AlertCount:       1,
		DistinctServices: 2,
		DistinctTargets:  1,
		IngressModes:     datatypes.JSON(`["direct"]`),
		ClientFPs:        datatypes.JSON(`[]`),
		CanaryIDs:        datatypes.JSON(`[]`),
		ArtifactSHA256s:  datatypes.JSON(`[]`),
		MITRETechniques:  datatypes.JSON(`["T1046"]`),
		FirstSeenAt:      now,
		LastSeenAt:       now,
		Revision:         1,
	}
	if err := db.Create(&ep1).Error; err != nil {
		t.Fatalf("create active AttackEpisode: %v", err)
	}
	dupEp := ep1
	dupEp.Base = store.NewBase()
	if err := db.Create(&dupEp).Error; err == nil {
		t.Fatal("expected unique active slot violation for duplicate AttackEpisode")
	}
	if err := db.Model(&store.AttackEpisode{}).Where("id = ?", ep1.ID).Updates(map[string]any{"status": "closed", "active_slot": nil}).Error; err != nil {
		t.Fatalf("release AttackEpisode active slot: %v", err)
	}
	if err := db.Create(&dupEp).Error; err != nil {
		t.Fatalf("expected closed slot release to allow new AttackEpisode: %v", err)
	}

	nodeID := store.NewBase().ID
	rl1 := store.ResponseLease{
		Base:            store.NewBase(),
		NodeID:          nodeID,
		NetworkDomainID: store.DefaultNetworkDomainID,
		EpisodeID:       dupEp.ID,
		AttackerIP:      v6,
		Action:          "rate_limit",
		ActiveSlot:      &active,
		Status:          "active",
		RatePerSec:      10,
		Burst:           20,
		ExpiresAt:       now.Add(30 * time.Minute),
		Revision:        1,
	}
	if err := db.Create(&rl1).Error; err != nil {
		t.Fatalf("create active ResponseLease: %v", err)
	}
	dupRL := rl1
	dupRL.Base = store.NewBase()
	if err := db.Create(&dupRL).Error; err == nil {
		t.Fatal("expected unique active slot violation for duplicate ResponseLease")
	}
	if err := db.Model(&store.ResponseLease{}).Where("id = ?", rl1.ID).Updates(map[string]any{"status": "expired", "active_slot": nil}).Error; err != nil {
		t.Fatalf("release ResponseLease active slot: %v", err)
	}
	if err := db.Create(&dupRL).Error; err != nil {
		t.Fatalf("expected expired slot release to allow new ResponseLease: %v", err)
	}

	bundleSum := sha256.Sum256([]byte("bundle"))
	wb := store.WebBundle{
		Base:          store.NewBase(),
		SHA256:        hex.EncodeToString(bundleSum[:]),
		Name:          "corp-sso",
		SourceURL:     "https://sso.example.invalid",
		FaviconMMH3:   -123456,
		CaptureFields: datatypes.JSON(`["username","password"]`),
		ErrorProfile:  datatypes.JSON(`{"status":401}`),
		FileCount:     4,
		TotalBytes:    8192,
		Revision:      1,
	}
	if err := db.Create(&wb).Error; err != nil {
		t.Fatalf("create WebBundle: %v", err)
	}

	propSum := sha256.Sum256([]byte("proposal"))
	prop := store.ActionProposal{
		Base:            store.NewBase(),
		ProposerUserID:  store.NewBase().ID,
		ActionKind:      "response.lease",
		NetworkDomainID: store.DefaultNetworkDomainID,
		CanonicalParams: datatypes.JSON(`{"attacker_ip":"` + v6 + `"}`),
		ProposalSHA256:  hex.EncodeToString(propSum[:]),
		ProtectedCheck:  "passed",
		BlastRadius:     datatypes.JSON(`{"nodes":1}`),
		RollbackPreview: "revoke lease",
		Status:          store.ProposalStatusPendingConfirm,
		RejectReason:    "operator cancelled during dry-run",
		ExpiresAt:       now.Add(10 * time.Minute),
	}
	if err := db.Create(&prop).Error; err != nil {
		t.Fatalf("create ActionProposal: %v", err)
	}

	policy := store.ResponsePolicy{
		Base:            store.NewBase(),
		Name:            "auto-pcap-canary",
		Enabled:         true,
		NetworkDomainID: store.DefaultNetworkDomainID,
		TriggerStage:    "lateral_pivot",
		MinRiskScore:    85,
		Action:          "capture_pcap",
		DurationSec:     store.MinResponsePolicyDurationSec * 10,
		PCAPMaxBytes:    16 << 20,
		LastTriggeredAt: &now,
	}
	if err := db.Create(&policy).Error; err != nil {
		t.Fatalf("create ResponsePolicy: %v", err)
	}

	// Verify monotonic AttackEpisode upsert never regresses stage, risk, counters, or evidence sets.
	orig := store.AttackEpisode{
		Base:             store.NewBase(),
		NetworkDomainID:  store.DefaultNetworkDomainID,
		DossierID:        dossier.ID,
		SourceIP:         "198.51.100.200",
		Stage:            "lateral_pivot",
		Status:           "active",
		RiskScore:        92,
		ActorClass:       "interactive_human",
		RawEventCount:    25,
		AlertCount:       4,
		DistinctServices: 3,
		DistinctTargets:  2,
		IngressModes:     datatypes.JSON(`["waf_traction"]`),
		ClientFPs:        datatypes.JSON(`["ja3:aaa"]`),
		CanaryIDs:        datatypes.JSON(`["bc-1"]`),
		ArtifactSHA256s:  datatypes.JSON(`[]`),
		MITRETechniques:  datatypes.JSON(`["T1078"]`),
		FirstSeenAt:      now,
		LastSeenAt:       now.Add(5 * time.Minute),
		Revision:         5,
	}
	if err := store.UpsertAttackEpisodeMonotonic(db, &orig); err != nil {
		t.Fatalf("initial UpsertAttackEpisodeMonotonic: %v", err)
	}
	regressed := store.AttackEpisode{
		Base:             store.NewBase(),
		NetworkDomainID:  store.DefaultNetworkDomainID,
		DossierID:        store.NewBase().ID,
		SourceIP:         "198.51.100.200",
		Stage:            "recon",
		Status:           "active",
		RiskScore:        15,
		ActorClass:       "mass_scanner",
		RawEventCount:    1,
		AlertCount:       0,
		DistinctServices: 1,
		DistinctTargets:  1,
		IngressModes:     datatypes.JSON(`["edge_forward"]`),
		ClientFPs:        datatypes.JSON(`["hassh:bbb"]`),
		CanaryIDs:        datatypes.JSON(`[]`),
		ArtifactSHA256s:  datatypes.JSON(`["` + hex.EncodeToString(bundleSum[:]) + `"]`),
		MITRETechniques:  datatypes.JSON(`["T1046"]`),
		FirstSeenAt:      now.Add(10 * time.Minute),
		LastSeenAt:       now.Add(10 * time.Minute),
		Revision:         1,
	}
	if err := store.UpsertAttackEpisodeMonotonic(db, &regressed); err != nil {
		t.Fatalf("regressed UpsertAttackEpisodeMonotonic: %v", err)
	}
	var got store.AttackEpisode
	if err := db.First(&got, "id = ?", orig.ID).Error; err != nil {
		t.Fatalf("reload AttackEpisode: %v", err)
	}
	if regressed.ID != orig.ID || got.DossierID != dossier.ID || got.Stage != "lateral_pivot" || got.RiskScore != 92 || got.ActorClass != "interactive_human" || got.RawEventCount != 25 || got.AlertCount != 4 || got.DistinctServices != 3 || got.DistinctTargets != 2 || got.Revision != 6 {
		t.Fatalf("UpsertAttackEpisodeMonotonic regressed fields: got=%+v", got)
	}
	if !strings.Contains(string(got.IngressModes), "waf_traction") || !strings.Contains(string(got.IngressModes), "edge_forward") || !strings.Contains(string(got.CanaryIDs), "bc-1") || !strings.Contains(string(got.ArtifactSHA256s), hex.EncodeToString(bundleSum[:])) {
		t.Fatalf("UpsertAttackEpisodeMonotonic dropped unioned evidence: ingress=%s canary=%s art=%s", got.IngressModes, got.CanaryIDs, got.ArtifactSHA256s)
	}
	if !got.FirstSeenAt.Equal(now) || !got.LastSeenAt.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("UpsertAttackEpisodeMonotonic timestamps wrong: first=%s last=%s", got.FirstSeenAt, got.LastSeenAt)
	}
	closing := got
	closing.Status = "closed"
	if err := store.UpsertAttackEpisodeMonotonic(db, &closing); err != nil {
		t.Fatalf("close UpsertAttackEpisodeMonotonic: %v", err)
	}
	var closedRow store.AttackEpisode
	if err := db.First(&closedRow, "id = ?", orig.ID).Error; err != nil {
		t.Fatal(err)
	}
	if closedRow.Status != "closed" || closedRow.ActiveSlot != nil {
		t.Fatalf("expected closed row to release ActiveSlot, got status=%q slot=%v", closedRow.Status, closedRow.ActiveSlot)
	}
	reopen := closedRow
	reopen.Status = "active"
	if err := store.UpsertAttackEpisodeMonotonic(db, &reopen); err != nil {
		t.Fatalf("reopen closed row: %v", err)
	}
	if err := db.First(&closedRow, "id = ?", orig.ID).Error; err != nil {
		t.Fatal(err)
	}
	if closedRow.Status != "closed" || closedRow.ActiveSlot != nil {
		t.Fatalf("closed episode must not revert to active: status=%q slot=%v", closedRow.Status, closedRow.ActiveSlot)
	}

	tokSum := sha256.Sum256([]byte("delegation"))
	dt := store.DelegationToken{
		Base:            store.NewBase(),
		UserID:          prop.ProposerUserID,
		MaxRole:         "operator",
		NetworkDomainID: store.DefaultNetworkDomainID,
		Scopes:          datatypes.JSON(`["investigation:read","response:propose"]`),
		TokenHash:       hex.EncodeToString(tokSum[:]),
		TokenPrefix:     "hn_del_abc12",
		ExpiresAt:       now.Add(30 * time.Minute),
	}
	if err := db.Create(&dt).Error; err != nil {
		t.Fatalf("create DelegationToken: %v", err)
	}

	inst := store.ServerInstance{ID: store.NewBase().ID, Addr: "192.0.2.10:8080", LastHeartbeatAt: now}
	lease := store.ServerLease{LeaseKey: "bgp-leader", HolderID: inst.ID, ExpiresAt: now.Add(15 * time.Second), UpdatedAt: now}
	outbox := store.ServerCommandOutbox{TargetServerID: inst.ID, NodeID: nodeID, CmdType: "cmd.response.apply", MinRevision: 3, CreatedAt: now}
	bcast := store.ConsoleBroadcastLog{Topic: "episode.updated", Payload: datatypes.JSON(`{"id":"` + dupEp.ID + `"}`), CreatedAt: now}
	for _, rec := range []any{&inst, &lease, &outbox, &bcast} {
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create HA record %T: %v", rec, err)
		}
	}
}

func TestUpgradePreV0320CanaryBreadcrumbsBackfillAndIPv6RoundTrip(t *testing.T) {
	dsn := "file:" + strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()) + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	// Simulate a pre-v0.32.0 (v0.31.2) canary_breadcrumbs table WITHOUT mysql_native_hash or nt_hash.
	type legacyCanaryBreadcrumbV0312 struct {
		store.Base
		Name       string `gorm:"size:128;not null"`
		DomainID   string `gorm:"column:domain_id;type:char(36);not null;index"`
		TokenKind  string `gorm:"size:32;not null;index"`
		Username   string `gorm:"size:256;index"`
		SecretHash string `gorm:"column:secret_hash;size:64;not null;index"`
		DecoyID    string `gorm:"type:char(36);index"`
		Status     string `gorm:"size:32;not null;default:active;index"`
		Revision   int64  `gorm:"not null;default:1"`
	}
	if err := db.Table("canary_breadcrumbs").AutoMigrate(&legacyCanaryBreadcrumbV0312{}); err != nil {
		t.Fatal(err)
	}
	if db.Migrator().HasColumn("canary_breadcrumbs", "mysql_native_hash") || db.Migrator().HasColumn("canary_breadcrumbs", "nt_hash") {
		t.Fatal("pre-v0.32.0 fixture must not start with challenge hash columns")
	}
	if err := db.AutoMigrate(&store.Node{}, &store.Decoy{}); err != nil {
		t.Fatal(err)
	}

	node := store.Node{
		Base:       store.NewBase(),
		Name:       "v6-legacy-node",
		IP:         "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
		Status:     "online",
		PublicIPs:  datatypes.JSON(`[]`),
		PrivateIPs: datatypes.JSON(`[]`),
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	legacySecret := "Prd9$LegacyMySQL8Secret!24"
	sum := sha256.Sum256([]byte(legacySecret))
	secretSHA := hex.EncodeToString(sum[:])

	decoy := store.Decoy{
		Base:         store.NewBase(),
		NodeID:       node.ID,
		Name:         "legacy-db.ini",
		Type:         "db_profile",
		Config:       datatypes.JSON(`{"path":"/tmp/legacy-db.ini","canary_username":"db_legacy","canary_secret":"` + legacySecret + `"}`),
		Status:       "enabled",
		ActualStatus: "monitoring",
	}
	if err := db.Create(&decoy).Error; err != nil {
		t.Fatal(err)
	}

	linkedID := store.NewBase().ID
	unlinkedID := store.NewBase().ID
	unlinkedSum := sha256.Sum256([]byte("StandaloneSecretWithoutDecoy"))
	for _, row := range []legacyCanaryBreadcrumbV0312{
		{
			Base:       store.Base{ID: linkedID},
			Name:       "Linked Legacy Breadcrumb",
			DomainID:   store.DefaultNetworkDomainID,
			TokenKind:  "db_password",
			Username:   "db_legacy",
			SecretHash: secretSHA,
			DecoyID:    decoy.ID,
			Status:     "active",
			Revision:   1,
		},
		{
			Base:       store.Base{ID: unlinkedID},
			Name:       "Unlinked Legacy Breadcrumb",
			DomainID:   store.DefaultNetworkDomainID,
			TokenKind:  "password",
			Username:   "svc_unlinked",
			SecretHash: hex.EncodeToString(unlinkedSum[:]),
			Status:     "active",
			Revision:   1,
		},
	} {
		if err := db.Table("canary_breadcrumbs").Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Run full v0.32.0 MigrateAndSeed over the pre-v0.32.0 schema.
	cfg := config.Config{
		Version:       "0.32.0",
		AdminUsername: "admin",
		AdminPassword: "UpgradeTestPassword!2026",
	}
	if err := store.MigrateAndSeed(db, cfg); err != nil {
		t.Fatalf("MigrateAndSeed failed on v0.31.2 -> v0.32.0 upgrade: %v", err)
	}

	var linkedAfter, unlinkedAfter store.CanaryBreadcrumb
	if err := db.First(&linkedAfter, "id = ?", linkedID).Error; err != nil {
		t.Fatal(err)
	}
	if linkedAfter.MySQLNativeHash != store.MySQLNativePasswordHashHex(legacySecret) {
		t.Fatalf("linked MySQLNativeHash = %q, want %q", linkedAfter.MySQLNativeHash, store.MySQLNativePasswordHashHex(legacySecret))
	}
	if linkedAfter.NTHash != store.NTLMHashHex(legacySecret) {
		t.Fatalf("linked NTHash = %q, want %q", linkedAfter.NTHash, store.NTLMHashHex(legacySecret))
	}

	if err := db.First(&unlinkedAfter, "id = ?", unlinkedID).Error; err != nil {
		t.Fatal(err)
	}
	if unlinkedAfter.MySQLNativeHash != "" || unlinkedAfter.NTHash != "" {
		t.Fatalf("unlinked legacy breadcrumb must have empty challenge hashes, got mysql=%q nt=%q",
			unlinkedAfter.MySQLNativeHash, unlinkedAfter.NTHash)
	}

	// Full 39-char IPv6 Dark-IP lease and MP-BGP peer round-trip cleanly without truncation.
	fullV6Dark := "2001:0db8:85a3:0042:0000:8a2e:0370:7334"
	fullV6NH := "2001:0db8:85a3:0000:0000:8a2e:0370:0001"
	active := true
	lease := store.DarkIPLease{
		Base:         store.NewBase(),
		DomainID:     store.DefaultNetworkDomainID,
		DarkIP:       fullV6Dark,
		ActiveSlot:   &active,
		TargetNodeID: node.ID,
		NextHopIP:    fullV6NH,
		Mode:         "l3_sinkhole_route",
		Status:       "active",
		Revision:     1,
	}
	if err := db.Create(&lease).Error; err != nil {
		t.Fatalf("create IPv6 DarkIPLease: %v", err)
	}
	peer := store.BGPPeer{
		Base:            store.NewBase(),
		Name:            "v6-spine-peer",
		DomainID:        store.DefaultNetworkDomainID,
		Enabled:         true,
		PeerIP:          "2001:0db8:85a3:0000:0000:8a2e:0370:00fe",
		PeerPort:        179,
		PeerASN:         65001,
		LocalASN:        65002,
		RouterID:        "192.0.2.1",
		NextHopMode:     "explicit",
		ExplicitNextHop: fullV6NH,
		Communities:     datatypes.JSON(`["65001:666"]`),
		Revision:        1,
	}
	if err := db.Create(&peer).Error; err != nil {
		t.Fatalf("create IPv6 BGPPeer: %v", err)
	}
	var loadedLease store.DarkIPLease
	var loadedPeer store.BGPPeer
	_ = db.First(&loadedLease, "id = ?", lease.ID).Error
	_ = db.First(&loadedPeer, "id = ?", peer.ID).Error
	if !reflect.DeepEqual(
		[]string{loadedLease.DarkIP, loadedLease.NextHopIP, loadedPeer.PeerIP, loadedPeer.ExplicitNextHop},
		[]string{fullV6Dark, fullV6NH, peer.PeerIP, fullV6NH},
	) {
		t.Fatalf("IPv6 round-trip truncated fields: lease=%+v peer=%+v", loadedLease, loadedPeer)
	}
}

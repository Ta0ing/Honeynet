//go:build linux && migration_integration

package store_test

import (
	"os"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func requireMigration(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func migrationSource(t *testing.T) (*gorm.DB, config.Config) {
	t.Helper()
	password := os.Getenv("REHEARSAL_MYSQL_PASSWORD")
	if password == "" {
		t.Skip("run scripts/test-migration-rehearsal.sh")
	}
	schema := "fixture"
	if os.Getenv("REHEARSAL_RESTORED") == "1" {
		schema = "restored"
	}
	cfg := config.Config{
		DatabaseDSN:   "fixture:" + password + "@tcp(127.0.0.1:3306)/" + schema + "?parseTime=true&timeout=5s",
		AdminUsername: "legacy-admin", AdminPassword: password, BuiltinAgentToken: "fixture-only",
	}
	db, err := store.Open(cfg)
	requireMigration(t, err)
	pool, err := db.DB()
	requireMigration(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	return db.Session(&gorm.Session{Logger: logger.Discard}), cfg
}

// The runner compiles this file with the pinned old store and config packages.
// Invoking the same old startup on the restore also checks rollback compatibility.
func TestLegacyMigrationFixture(t *testing.T) {
	db, cfg := migrationSource(t)
	cfg.Version = "legacy"
	requireMigration(t, store.MigrateAndSeed(db, cfg))
	if db.Migrator().HasColumn("nodes", "pot_revision") || db.Migrator().HasIndex("events", "idx_event_time") {
		t.Fatal("expected the pre-upgrade schema")
	}
	if os.Getenv("REHEARSAL_RESTORED") == "1" {
		var count int64
		requireMigration(t, db.Model(&store.AttackEvent{}).Count(&count).Error)
		if count != 3 {
			t.Fatalf("old store read %d restored events, want 3", count)
		}
		return
	}
	node := store.Node{Base: store.NewBase(), Name: "legacy", PublicIP: "192.0.2.3", CertificateSerial: "abc",
		QueuedEvents: 5, DetectionRuleRevision: 37, DetectionRuleCount: 11}
	requireMigration(t, db.Create(&node).Error)
	for i, raw := range []string{`{"title":"legacy"}`, `{"title":"off","ai_defense":false}`, `{"title":"on","ai_defense":true}`} {
		requireMigration(t, db.Create(&store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http",
			Name: "custom", Port: 8080 + i, Config: datatypes.JSON(raw), DesiredStatus: "running"}).Error)
	}
	requireMigration(t, db.Model(&store.PlatformOEMSetting{}).Where("id = ?", store.PlatformOEMSettingID).
		Updates(map[string]any{"revision": 17, "system_name": "旧平台"}).Error)
	requireMigration(t, db.Create(&store.AISetting{Base: store.NewBase(), Provider: "local", Revision: 23}).Error)
	requireMigration(t, db.Create(&store.UpgradeTask{Base: store.NewBase(), NodeID: node.ID, RolloutID: store.NewBase().ID,
		BuildID: store.NewBase().ID, Status: "succeeded", TargetVersion: "1.0.0", ConfirmedVersion: "1.0.0"}).Error)

	// A shared millisecond forces the migration to use both parts of the cursor.
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	for _, id := range []string{"event-c", "event-a", "event-b"} {
		requireMigration(t, db.Create(&store.AttackEvent{EventID: id, NodeID: node.ID, EventType: "web.request",
			Timestamp: now.Add(-time.Second), CreatedAt: now, SrcIP: "192.0.2.10", DstPort: 8080, Service: "http",
			Payload: datatypes.JSON(`{"path":"/fixture"}`), Tags: datatypes.JSON(`["legacy"]`), RawPacket: id,
			Detections: datatypes.JSON(`[{"stage":"agent"}]`), AgentRuleRevision: 37, ServerRuleRevision: 38}).Error)
	}
	requireMigration(t, db.Create(&store.Alert{Base: store.NewBase(), EventID: "event-a", Fingerprint: "old-alert",
		Title: "历史告警", Level: "high", Status: "acked", AckedAt: &now}).Error)
}

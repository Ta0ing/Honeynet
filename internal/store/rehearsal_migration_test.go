//go:build linux && migration_integration

package store_test

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/analytics/clickhouse"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// Lose the response after the second real commit, before advancing MySQL.
type lostMigrationAck struct {
	store.LegacyEventWriter
	writes int
}

var errLostAck = errors.New("simulated lost acknowledgement")

func (w *lostMigrationAck) InsertAttackEvents(ctx context.Context, events []store.AttackEvent) error {
	if err := w.LegacyEventWriter.InsertAttackEvents(ctx, events); err != nil {
		return err
	}
	w.writes++
	if w.writes == 2 {
		return errLostAck
	}
	return nil
}

func migrationRows[T any](t *testing.T, db *gorm.DB, order string) []T {
	t.Helper()
	var rows []T
	requireMigration(t, db.Unscoped().Order(order).Find(&rows).Error)
	return rows
}

func TestMigrationRehearsal(t *testing.T) {
	db, cfg := migrationSource(t)
	cfg.Version = "candidate"
	if db.Migrator().HasColumn("nodes", "pot_revision") || db.Migrator().HasIndex("events", "idx_event_time") {
		t.Fatal("source has already been upgraded")
	}
	pots := migrationRows[store.PotInstance](t, db, "id")
	events := migrationRows[store.AttackEvent](t, db, "event_id")
	users := migrationRows[store.User](t, db, "id")
	alerts := migrationRows[store.Alert](t, db, "id")
	settings := migrationRows[store.AISetting](t, db, "id")
	if len(events) != 3 || len(pots) != 8 || len(users) != 1 || len(alerts) != 1 || len(settings) != 1 {
		t.Fatal("incomplete source fixture")
	}
	checkLegacy := func() {
		t.Helper()
		if !reflect.DeepEqual(pots, migrationRows[store.PotInstance](t, db, "id")) ||
			!reflect.DeepEqual(events, migrationRows[store.AttackEvent](t, db, "event_id")) ||
			!reflect.DeepEqual(users, migrationRows[store.User](t, db, "id")) ||
			!reflect.DeepEqual(alerts, migrationRows[store.Alert](t, db, "id")) ||
			!reflect.DeepEqual(settings, migrationRows[store.AISetting](t, db, "id")) {
			t.Fatal("migration changed legacy instances, events, users, alerts or AI settings")
		}
		var platform store.PlatformOEMSetting
		requireMigration(t, db.First(&platform).Error)
		if platform.SystemName != "旧平台" || platform.Revision != 17 {
			t.Fatal("platform settings overwritten")
		}
		var task store.UpgradeTask
		requireMigration(t, db.First(&task).Error)
		if task.Status != "succeeded" || task.ConfirmedVersion != "1.0.0" || task.ConfirmedPotRevision != 0 || task.ConfirmedRuleDigest != "" {
			t.Fatal("historical upgrade evidence changed")
		}
		var count int64
		requireMigration(t, db.Raw(`SELECT COUNT(*) FROM pot_services WHERE code = 'http'
			AND JSON_EXTRACT(config_schema, '$.properties.ai_defense.default') = CAST('false' AS JSON)`).Scan(&count).Error)
		if count != 1 {
			t.Fatal("Web AI defense must default to false")
		}
		var index string
		requireMigration(t, db.Raw(`SELECT COALESCE(GROUP_CONCAT(column_name ORDER BY seq_in_index),'')
			FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'events'
			AND index_name = 'idx_event_time' AND is_visible = 'YES'`).Scan(&index).Error)
		if index != "ts,event_id" {
			t.Fatalf("unexpected visible event index %q", index)
		}
	}
	start := time.Now()
	requireMigration(t, store.MigrateAndSeed(db, cfg))
	t.Logf("first MigrateAndSeed took %s", time.Since(start))
	checkLegacy()
	var node store.Node
	requireMigration(t, db.First(&node, "name = ?", "legacy").Error)
	if node.PotRevision != 1 || node.PotAppliedRevision != 0 || node.PotSyncStatus != "pending" ||
		node.PotSyncedAt != nil || node.DetectionRuleDigest != "" || len(node.HealthObservation) != 0 ||
		node.DetectionRuleRevision != 37 || node.QueuedEvents != 5 || node.CertificateSerial != "abc" ||
		string(node.PublicIPs) != `["192.0.2.3"]` {
		t.Fatal("legacy node lost state or gained fabricated confirmation")
	}
	requireMigration(t, db.Model(&node).Updates(map[string]any{
		"pot_revision": 42, "pot_applied_revision": 41, "pot_sync_status": "pending", "detection_rule_digest": "previous",
	}).Error)
	requireMigration(t, store.MigrateAndSeed(db, cfg))
	checkLegacy()
	var again store.Node
	requireMigration(t, db.First(&again, "id = ?", node.ID).Error)
	if again.PotRevision != 42 || again.PotAppliedRevision != 41 || again.DetectionRuleDigest != "previous" {
		t.Fatal("repeated migration reset existing revisions")
	}
	t.Log("legacy records, Web AI defaults, index and repeated startup verified")

	repo, err := clickhouse.Open(clickhouse.Config{DSN: "clickhouse://honeynet_app:" +
		os.Getenv("REHEARSAL_APP_PASSWORD") + "@127.0.0.1:9000/honeynet_analytics"})
	requireMigration(t, err)
	t.Cleanup(func() { _ = repo.Close() })
	ctx := t.Context()
	requireMigration(t, repo.ValidateSchema(ctx))
	opts := store.LegacyEventMigrationOptions{BatchSize: 1}
	_, err = store.MigrateLegacyEvents(ctx, db, &lostMigrationAck{LegacyEventWriter: repo}, opts)
	if !errors.Is(err, errLostAck) {
		t.Fatalf("expected simulated failure, got %v", err)
	}
	var failed store.EventMigrationCheckpoint
	requireMigration(t, db.First(&failed).Error)
	if failed.Status != "failed" || failed.LastEventID != "event-a" || failed.MigratedEvents != 1 || failed.LastError == "" {
		t.Fatal("failed batch advanced the durable cursor")
	}
	for i := 0; i < 2; i++ {
		cp, err := store.MigrateLegacyEvents(ctx, db, repo, opts)
		requireMigration(t, err)
		if cp.Status != "completed" || cp.LastEventID != "event-c" || cp.MigratedEvents != 3 || cp.LastError != "" {
			t.Fatal("resume or repeated migration failed")
		}
	}
	checkLegacy()
	tail := events[2]
	tail.EventID = "event-d"
	tail.CreatedAt = tail.CreatedAt.Add(time.Second)
	requireMigration(t, db.Create(&tail).Error)
	cp, err := store.MigrateLegacyEvents(ctx, db, repo, store.LegacyEventMigrationOptions{})
	requireMigration(t, err)
	if cp.Status != "completed" || cp.LastEventID != tail.EventID || cp.MigratedEvents != 4 {
		t.Fatal("rollback tail was not migrated")
	}
	for _, original := range append(events, tail) {
		got, err := repo.GetAttackEvent(ctx, original.EventID)
		requireMigration(t, err)
		if !reflect.DeepEqual(original, got) {
			t.Fatalf("round trip changed event %s", original.EventID)
		}
	}
	t.Log("lost acknowledgement, resume, no-op, rollback tail and four complete events verified")
}

package store

import (
	"encoding/json"
	"testing"

	"github.com/honeynet/honeynet/internal/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestPotRevisionMigrationAndBuiltinSeed(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE nodes (id char(36) PRIMARY KEY, name varchar(128) NOT NULL)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO nodes (id,name) VALUES (?,?)", BuiltinNodeID, "legacy").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&Node{}, &PotInstance{}); err != nil {
		t.Fatal(err)
	}
	check := func(revision, count int64) {
		t.Helper()
		var node Node
		var pots int64
		if err := db.First(&node, "id = ?", BuiltinNodeID).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Model(&PotInstance{}).Count(&pots).Error; err != nil {
			t.Fatal(err)
		}
		if node.PotRevision != revision || node.PotSyncStatus != "pending" || node.PotAppliedRevision != 0 || pots != count {
			t.Fatalf("target %d applied %d status %s count %d", node.PotRevision, node.PotAppliedRevision, node.PotSyncStatus, pots)
		}
	}
	check(1, 0)
	cfg := config.Config{BuiltinAgentToken: "test"}
	if err := db.Exec(`CREATE TRIGGER reject_revision BEFORE UPDATE OF pot_revision ON nodes
		BEGIN SELECT RAISE(ABORT, 'revision failed'); END`).Error; err != nil {
		t.Fatal(err)
	}
	if err := seedBuiltinPots(db, cfg); err == nil {
		t.Fatal("expected seed transaction failure")
	}
	check(1, 0)
	if err := db.Exec("DROP TRIGGER reject_revision").Error; err != nil {
		t.Fatal(err)
	}
	if err := seedBuiltinPots(db, cfg); err != nil {
		t.Fatal(err)
	}
	check(2, 5)
	if err := db.AutoMigrate(&Node{}, &PotInstance{}); err != nil {
		t.Fatal(err)
	}
	if err := seedBuiltinPots(db, cfg); err != nil {
		t.Fatal(err)
	}
	check(2, 5)
}

func TestLocalBuiltinSeedDoesNotRebindOnRestart(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&Node{}, &PotInstance{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&Node{Base: Base{ID: BuiltinNodeID}, Name: "management"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{BuiltinAgentToken: "test", BuiltinSeedLocalOnly: true}
	if err := seedBuiltinPots(db, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.BuiltinSeedLocalOnly = false
	if err := seedBuiltinPots(db, cfg); err != nil {
		t.Fatal(err)
	}
	var items []PotInstance
	if err := db.Find(&items).Error; err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"http": 18080, "ssh": 18022, "telnet": 18023, "mysql": 21306, "redis": 24379}
	for _, item := range items {
		var c struct {
			Bind  string
			Title string
			AI    bool `json:"ai_defense"`
		}
		if err := json.Unmarshal(item.Config, &c); err != nil {
			t.Fatal(err)
		}
		if c.Bind != "127.0.0.1" || c.AI || (item.ServiceCode == "http" && c.Title == "") || want[item.ServiceCode] != item.Port {
			t.Errorf("unsafe first boot %s port=%d config=%s", item.ServiceCode, item.Port, item.Config)
		}
		delete(want, item.ServiceCode)
	}
	if len(want) != 0 {
		t.Fatalf("missing instances %v", want)
	}
}

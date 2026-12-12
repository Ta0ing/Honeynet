package store

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestInitialPasswordOnlyRequiredForEmptyStore(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{AdminUsername: "operator"}
	if err := MigrateAndSeed(db, cfg); err == nil || !strings.Contains(err.Error(), "auth.admin_password") {
		t.Fatalf("empty initial password: %v", err)
	}
	cfg.AdminPassword = rand.Text()
	if err := MigrateAndSeed(db, cfg); err != nil {
		t.Fatal(err)
	}
	var initial, current User
	if err := db.First(&initial).Error; err != nil {
		t.Fatal(err)
	}
	cfg.AdminPassword = ""
	if err := MigrateAndSeed(db, cfg); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&current).Error; err != nil || current.ID != initial.ID || current.PasswordHash != initial.PasswordHash || current.TokenVersion != initial.TokenVersion {
		t.Fatal("migration changed the existing login")
	}
}

package store_test

import (
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openSteeringStoreTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(
		&store.NetworkDomain{},
		&store.NodeDomainBinding{},
		&store.Node{},
		&store.CoverageScope{},
		&store.TractionConnector{},
		&store.TractionPolicy{},
		&store.TractionLease{},
		&store.NetworkDevice{},
		&store.DarkIPLease{},
		&store.BGPPeer{},
		&store.CanaryBreadcrumb{},
		&store.SteeringDelivery{},
	); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestDefaultDomainSeedAndActiveLeaseSlotReuse(t *testing.T) {
	db := openSteeringStoreTestDB(t)
	for i := 0; i < 2; i++ {
		if err := store.EnsureDefaultNetworkDomain(db); err != nil {
			t.Fatalf("EnsureDefaultNetworkDomain pass %d: %v", i, err)
		}
	}
	if got := store.EffectiveDomainID(""); got != store.DefaultNetworkDomainID {
		t.Fatalf("EffectiveDomainID(\"\") = %q", got)
	}
	var domain store.NetworkDomain
	if err := db.First(&domain, "id = ?", store.DefaultNetworkDomainID).Error; err != nil {
		t.Fatalf("default domain missing: %v", err)
	}

	active := true
	now := time.Now().UTC().Truncate(time.Millisecond)
	first := store.TractionLease{
		Base:           store.NewBase(),
		DomainID:       store.DefaultNetworkDomainID,
		AttackerIP:     "198.51.100.24",
		ActiveSlot:     &active,
		TargetUpstream: "192.0.2.10:18080",
		SourceWAF:      "manual",
		Reason:         "initial",
		Status:         "active",
		TTLSeconds:     600,
		ExpiresAt:      now.Add(10 * time.Minute),
		Revision:       1,
	}
	if err := db.Create(&first).Error; err != nil {
		t.Fatalf("create first traction lease: %v", err)
	}

	// A second concurrent active lease for the same (domain_id, attacker_ip) must conflict.
	duplicate := first
	duplicate.Base = store.NewBase()
	if err := db.Create(&duplicate).Error; err == nil {
		t.Fatal("expected unique constraint failure on duplicate active traction lease")
	}

	// Revoking (ActiveSlot -> NULL) must free the active slot while preserving history.
	if err := db.Model(&first).Updates(map[string]any{"status": "revoked", "active_slot": nil}).Error; err != nil {
		t.Fatalf("revoke first lease: %v", err)
	}
	second := duplicate
	second.Base = store.NewBase()
	if err := db.Create(&second).Error; err != nil {
		t.Fatalf("create replacement traction lease after revoke: %v", err)
	}

	// Verify DarkIPLease ActiveSlot uniqueness and AdvanceDarkIPRevision.
	node := store.Node{Base: store.NewBase(), Name: "sinkhole-node", Status: "online", PublicIPs: datatypes.JSON("[]"), PrivateIPs: datatypes.JSON("[]")}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.AdvanceDarkIPRevision(db, node.ID); err != nil {
		t.Fatalf("AdvanceDarkIPRevision: %v", err)
	}
	var reloaded store.Node
	if err := db.First(&reloaded, "id = ?", node.ID).Error; err != nil || reloaded.DarkIPRevision != 2 {
		t.Fatalf("expected DarkIPRevision=2, got %+v (err=%v)", reloaded, err)
	}

	dark1 := store.DarkIPLease{
		Base:         store.NewBase(),
		DomainID:     store.DefaultNetworkDomainID,
		DarkIP:       "192.0.2.200",
		ActiveSlot:   &active,
		TargetNodeID: node.ID,
		NextHopIP:    "192.0.2.10",
		Mode:         "l3_sinkhole_route",
		Status:       "candidate",
		Revision:     1,
	}
	if err := db.Create(&dark1).Error; err != nil {
		t.Fatalf("create dark1: %v", err)
	}
	darkDup := dark1
	darkDup.Base = store.NewBase()
	if err := db.Create(&darkDup).Error; err == nil {
		t.Fatal("expected unique constraint failure on duplicate active dark-IP lease")
	}
	if err := db.Model(&dark1).Updates(map[string]any{"status": "conflict_yielded", "active_slot": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&darkDup).Error; err != nil {
		t.Fatalf("re-claim dark IP after yield: %v", err)
	}
}

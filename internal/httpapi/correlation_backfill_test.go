package httpapi

import (
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func newBackfillTestDB(t *testing.T, withCorrelationTables bool) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	models := []any{
		&store.NetworkDomain{},
		&store.Node{},
		&store.TractionConnector{},
		&store.CoverageScope{},
		&store.BGPPeer{},
		&store.DarkIPLease{},
		&store.AttackEvent{},
		&store.Alert{},
		&store.Incident{},
		&store.IncidentAlert{},
	}
	if withCorrelationTables {
		models = append(models, &store.AttackEpisode{}, &store.AttackerDossier{})
	}
	if err := db.AutoMigrate(models...); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	return db
}

func mustJSON(t *testing.T, v any) datatypes.JSON {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return datatypes.JSON(b)
}

func seedBackfillScenario(t *testing.T, db *gorm.DB, now time.Time) (cfg config.Config, canaryID string) {
	t.Helper()
	canaryID = "canary-backfill-001"
	rareSHA := "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

	cfg = config.Config{
		PublicURL:      "http://203.0.113.250:8080",
		AgentPublicURL: "https://203.0.113.251:8443",
	}
	slugKey := store.DefaultNetworkDomainSlug
	if err := db.Create(&store.NetworkDomain{
		Base:             store.Base{ID: store.DefaultNetworkDomainID},
		Slug:             store.DefaultNetworkDomainSlug,
		SlugKey:          &slugKey,
		Name:             "default",
		Kind:             "flat",
		CIDRs:            mustJSON(t, []string{}),
		ProtectedAddrs:   mustJSON(t, []string{"198.51.100.99/32"}),
		KnownActiveAddrs: mustJSON(t, []string{}),
		RelayMeta:        datatypes.JSON("{}"),
		Revision:         1,
	}).Error; err != nil {
		t.Fatalf("create domain: %v", err)
	}
	if err := db.Create(&store.Node{
		Base:   store.Base{ID: "node-infra-1"},
		Name:   "sensor-1",
		IP:     "192.0.2.50",
		Status: "online",
	}).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}

	histBase := now.Add(-48 * time.Hour)
	events := []store.AttackEvent{
		// Attacker 1 (203.0.113.10): multi-stage progression including identical timestamps + alert.
		{
			EventID: "ev-01", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "port.scan",
			Timestamp: histBase, SrcIP: "203.0.113.10", DstPort: 80,
		},
		{
			EventID: "ev-02", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "web.request",
			Timestamp: histBase, SrcIP: "203.0.113.10", DstPort: 80,
			Payload: mustJSON(t, map[string]any{"client_assessment": map[string]any{"actor_class": "interactive_human"}}),
		},
		{
			EventID: "ev-03", NodeID: "node-infra-1", PotID: "pot-ssh-1", Service: "ssh", EventType: "ssh.auth",
			Timestamp: histBase.Add(2 * time.Minute), SrcIP: "203.0.113.10", DstPort: 22,
			Payload: mustJSON(t, map[string]any{"ssh_key_fp": "SHA256:backfillkey001"}),
		},
		{
			EventID: "ev-04", NodeID: "node-infra-1", PotID: "pot-ssh-1", Service: "ssh", EventType: "canary.hit",
			Timestamp: histBase.Add(5 * time.Minute), SrcIP: "203.0.113.10", DstPort: 22,
			Tags:    mustJSON(t, []string{"canary-pivot"}),
			Payload: mustJSON(t, map[string]any{"canary_attribution": map[string]any{"breadcrumb_id": canaryID, "source_node_id": "node-infra-1"}}),
		},
		{
			EventID: "ev-05", NodeID: "node-infra-1", PotID: "pot-ssh-1", Service: "ssh", EventType: "payload.upload",
			Timestamp: histBase.Add(8 * time.Minute), SrcIP: "203.0.113.10", DstPort: 22,
			Payload: mustJSON(t, map[string]any{"artifacts": []map[string]any{{"sha256": rareSHA}}}),
		},
		// Attacker 2 (203.0.113.20): rotates IP using the same canary breadcrumb -> hard pivot into SAME confirmed dossier!
		{
			EventID: "ev-06", NodeID: "node-infra-1", PotID: "pot-ssh-1", Service: "ssh", EventType: "canary.hit",
			Timestamp: histBase.Add(15 * time.Minute), SrcIP: "203.0.113.20", DstPort: 22,
			Tags:    mustJSON(t, []string{"canary-pivot"}),
			Payload: mustJSON(t, map[string]any{"canary_attribution": map[string]any{"breadcrumb_id": canaryID, "source_node_id": "node-infra-1"}}),
		},
		// Protected infrastructure IPs — must ALL be skipped!
		{
			EventID: "ev-prot-1", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "web.request",
			Timestamp: histBase.Add(16 * time.Minute), SrcIP: "198.51.100.99", DstPort: 80,
		},
		{
			EventID: "ev-prot-2", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "web.request",
			Timestamp: histBase.Add(17 * time.Minute), SrcIP: "::ffff:198.51.100.99", DstPort: 80,
		},
		{
			EventID: "ev-prot-3", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "web.request",
			Timestamp: histBase.Add(18 * time.Minute), SrcIP: "192.0.2.50", DstPort: 80,
		},
		{
			EventID: "ev-prot-4", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "web.request",
			Timestamp: histBase.Add(19 * time.Minute), SrcIP: "203.0.113.250", DstPort: 80,
		},
		// Attacker 3 (198.51.100.7): recent active event (within 30m of now).
		{
			EventID: "ev-07", NodeID: "node-infra-1", PotID: "pot-web-1", Service: "http", EventType: "web.request",
			Timestamp: now.Add(-5 * time.Minute), SrcIP: "198.51.100.7", DstPort: 80,
		},
	}
	for _, ev := range events {
		if err := db.Create(&ev).Error; err != nil {
			t.Fatalf("create event %s: %v", ev.EventID, err)
		}
	}
	// Real alert linked to ev-03 so AlertCount reflects persisted alerts.
	if err := db.Create(&store.Alert{
		Base: store.Base{ID: "alert-03"}, EventID: "ev-03", Fingerprint: "fp-alert-03",
		Title: "SSH Brute", Level: "high", Status: "new", SourceIP: "203.0.113.10", Service: "ssh",
	}).Error; err != nil {
		t.Fatalf("create alert: %v", err)
	}
	return cfg, canaryID
}

func TestBackfillCorrelationMultiStageProtectedDryRunAndIdempotency(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)

	// (c) Dry-run on DB without correlation tables: zero DDL, zero DML.
	dryDB := newBackfillTestDB(t, false)
	cfg, _ := seedBackfillScenario(t, dryDB, now)

	drySummary, err := BackfillCorrelation(context.Background(), dryDB, cfg, BackfillOptions{
		BatchSize: 2,
		DryRun:    true,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("dry-run BackfillCorrelation failed: %v", err)
	}
	if !drySummary.DryRun {
		t.Fatalf("expected DryRun=true, got %+v", drySummary)
	}
	if drySummary.EventsScanned != 11 || drySummary.EventsSkippedProtected != 4 {
		t.Fatalf("unexpected event counts: %+v", drySummary)
	}
	if drySummary.EpisodesTotal != 3 || drySummary.EpisodesActive != 1 || drySummary.EpisodesClosed != 2 {
		t.Fatalf("unexpected episode counts: %+v", drySummary)
	}
	if drySummary.DossiersTotal != 2 || drySummary.DossiersConfirmed != 1 {
		t.Fatalf("unexpected dossier counts: %+v", drySummary)
	}
	wantRatio := math.Round((7.0/3.0)*100) / 100
	if drySummary.CompressionRatio != wantRatio {
		t.Fatalf("compression_ratio = %v, want %v", drySummary.CompressionRatio, wantRatio)
	}
	if dryDB.Migrator().HasTable(&store.AttackEpisode{}) || dryDB.Migrator().HasTable(&store.AttackerDossier{}) {
		t.Fatal("dry-run must not create correlation tables")
	}

	// (a)+(b) Real run with small batch size verifies convergence & protected IP exclusion.
	db := newBackfillTestDB(t, true)
	cfg, canaryID := seedBackfillScenario(t, db, now)

	// Dry-run against migrated empty tables writes zero rows.
	dryMigrated, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		BatchSize: 2,
		DryRun:    true,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("dry-run migrated failed: %v", err)
	}
	var epCnt, dosCnt int64
	db.Model(&store.AttackEpisode{}).Count(&epCnt)
	db.Model(&store.AttackerDossier{}).Count(&dosCnt)
	if epCnt != 0 || dosCnt != 0 || dryMigrated.EpisodesTotal != 3 {
		t.Fatalf("dry-run mutated DB or returned wrong summary: ep=%d dos=%d sum=%+v", epCnt, dosCnt, dryMigrated)
	}

	// Run 1 (default merge mode on empty tables).
	run1, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		BatchSize: 2,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("run1 failed: %v", err)
	}
	if run1.DryRun || run1.EventsScanned != 11 || run1.EventsSkippedProtected != 4 ||
		run1.EpisodesTotal != 3 || run1.EpisodesActive != 1 || run1.EpisodesClosed != 2 ||
		run1.DossiersTotal != 2 || run1.DossiersConfirmed != 1 {
		t.Fatalf("unexpected run1 summary: %+v", run1)
	}

	var eps []store.AttackEpisode
	if err := db.Order("source_ip ASC").Find(&eps).Error; err != nil {
		t.Fatal(err)
	}
	if len(eps) != 3 {
		t.Fatalf("got %d episodes, want 3", len(eps))
	}
	epByIP := make(map[string]store.AttackEpisode, len(eps))
	for _, ep := range eps {
		epByIP[ep.SourceIP] = ep
		switch ep.SourceIP {
		case "198.51.100.99", "::ffff:198.51.100.99", "192.0.2.50", "203.0.113.250":
			t.Fatalf("protected IP leaked into attack_episodes: %+v", ep)
		}
	}
	ep1 := epByIP["203.0.113.10"]
	ep2 := epByIP["203.0.113.20"]
	ep3 := epByIP["198.51.100.7"]
	if ep1.RawEventCount != 5 || ep1.AlertCount != 1 || ep1.Stage != correlation.StagePayloadStaging || ep1.Status != correlation.StatusClosed || ep1.ActiveSlot != nil || ep1.ActorClass != correlation.ActorInteractiveHuman {
		t.Fatalf("unexpected ep1: %+v", ep1)
	}
	if ep2.RawEventCount != 1 || ep2.Stage != correlation.StageLateralPivot || ep2.Status != correlation.StatusClosed || ep2.ActiveSlot != nil {
		t.Fatalf("unexpected ep2: %+v", ep2)
	}
	if ep3.RawEventCount != 1 || ep3.Status != correlation.StatusActive || ep3.ActiveSlot == nil || !*ep3.ActiveSlot {
		t.Fatalf("unexpected ep3: %+v", ep3)
	}
	if ep1.DossierID == "" || ep1.DossierID != ep2.DossierID {
		t.Fatalf("expected ep1 and ep2 to share confirmed dossier via canary %s, got %s vs %s", canaryID, ep1.DossierID, ep2.DossierID)
	}

	var confirmedDossier store.AttackerDossier
	if err := db.First(&confirmedDossier, "id = ?", ep1.DossierID).Error; err != nil {
		t.Fatalf("load confirmed dossier: %v", err)
	}
	if confirmedDossier.Status != correlation.DossierConfirmed || confirmedDossier.TotalEvents != 6 || confirmedDossier.EpisodeCount != 2 || confirmedDossier.MaxStage != correlation.StagePayloadStaging {
		t.Fatalf("unexpected confirmed dossier: %+v", confirmedDossier)
	}
	var observedIPs []string
	if err := json.Unmarshal(confirmedDossier.ObservedIPs, &observedIPs); err != nil {
		t.Fatal(err)
	}
	if len(observedIPs) != 2 || observedIPs[0] != "203.0.113.10" || observedIPs[1] != "203.0.113.20" {
		t.Fatalf("unexpected observed_ips: %v", observedIPs)
	}

	// (d) Promote ep1 to an Incident, then re-run twice (default AND --rebuild).
	inc := store.Incident{
		Base: store.Base{ID: "inc-promoted-1"}, AnchorID: ep1.ID, SourceIP: ep1.SourceIP,
		Service: "ssh", AlertCount: 1, EventCount: int(ep1.RawEventCount),
		FirstAt: ep1.FirstSeenAt, LastAt: ep1.LastSeenAt,
	}
	if err := db.Create(&inc).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&store.AttackEpisode{}).Where("id = ?", ep1.ID).Updates(map[string]any{
		"status":            correlation.StatusPromotedIncident,
		"active_slot":       nil,
		"promoted_incident": inc.ID,
	}).Error; err != nil {
		t.Fatal(err)
	}

	// Run 2 (default merge mode): must be 100% idempotent with zero double-counting.
	run2, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		BatchSize: 2,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("run2 failed: %v", err)
	}
	if run2.EpisodesTotal != 3 || run2.EpisodesActive != 1 || run2.EpisodesClosed != 1 ||
		run2.DossiersTotal != 2 || run2.DossiersConfirmed != 1 {
		t.Fatalf("unexpected run2 summary: %+v", run2)
	}
	assertIdempotentState := func(label string) {
		t.Helper()
		var gotEp1, gotEp2, gotEp3 store.AttackEpisode
		if err := db.First(&gotEp1, "id = ?", ep1.ID).Error; err != nil {
			t.Fatalf("%s: ep1 missing: %v", label, err)
		}
		if err := db.First(&gotEp2, "id = ?", ep2.ID).Error; err != nil {
			t.Fatalf("%s: ep2 missing: %v", label, err)
		}
		if err := db.First(&gotEp3, "id = ?", ep3.ID).Error; err != nil {
			t.Fatalf("%s: ep3 missing: %v", label, err)
		}
		if gotEp1.RawEventCount != 5 || gotEp1.AlertCount != 1 || gotEp1.Stage != correlation.StagePayloadStaging ||
			gotEp1.Status != correlation.StatusPromotedIncident || gotEp1.ActiveSlot != nil || gotEp1.PromotedIncident != inc.ID {
			t.Fatalf("%s: ep1 corrupted or double-counted: %+v", label, gotEp1)
		}
		if gotEp2.RawEventCount != 1 || gotEp2.DossierID != gotEp1.DossierID {
			t.Fatalf("%s: ep2 corrupted: %+v", label, gotEp2)
		}
		if gotEp3.RawEventCount != 1 || gotEp3.Status != correlation.StatusActive || gotEp3.ActiveSlot == nil {
			t.Fatalf("%s: ep3 corrupted: %+v", label, gotEp3)
		}
		var gotD store.AttackerDossier
		if err := db.First(&gotD, "id = ?", gotEp1.DossierID).Error; err != nil {
			t.Fatalf("%s: dossier missing: %v", label, err)
		}
		if gotD.TotalEvents != 6 || gotD.EpisodeCount != 2 || gotD.Status != correlation.DossierConfirmed || gotD.ActorClass != correlation.ActorInteractiveHuman {
			t.Fatalf("%s: dossier corrupted or double-counted: %+v", label, gotD)
		}
		var gotInc store.Incident
		if err := db.First(&gotInc, "id = ?", inc.ID).Error; err != nil {
			t.Fatalf("%s: incident lost: %v", label, err)
		}
	}
	assertIdempotentState("run2")

	// Run 3 (explicit --rebuild): preserves promoted incident link AND orphan promoted episode.
	orphanDossier := store.AttackerDossier{
		Base: store.Base{ID: "dos-orphan-promoted"}, Status: correlation.DossierConfirmed,
		MaxStage: correlation.StageLateralPivot, MaxRiskScore: 95, ActorClass: correlation.ActorInteractiveHuman,
		EpisodeCount: 1, TotalEvents: 3, ObservedIPs: mustJSON(t, []string{"198.51.100.44"}),
		FirstSeenAt: now.Add(-30 * 24 * time.Hour), LastSeenAt: now.Add(-30 * 24 * time.Hour),
	}
	orphanEp := store.AttackEpisode{
		Base: store.Base{ID: "ep-orphan-promoted"}, NetworkDomainID: store.DefaultNetworkDomainID,
		DossierID: orphanDossier.ID, SourceIP: "198.51.100.44", Stage: correlation.StageLateralPivot,
		Status: correlation.StatusPromotedIncident, RiskScore: 95, ActorClass: correlation.ActorInteractiveHuman,
		RawEventCount: 3, AlertCount: 1, FirstSeenAt: now.Add(-30 * 24 * time.Hour), LastSeenAt: now.Add(-30 * 24 * time.Hour),
		PromotedIncident: "inc-orphan-1",
	}
	if err := db.Create(&orphanDossier).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&orphanEp).Error; err != nil {
		t.Fatal(err)
	}

	run3, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		BatchSize: 2,
		Rebuild:   true,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("run3 rebuild failed: %v", err)
	}
	if run3.EpisodesTotal != 4 || run3.EpisodesActive != 1 || run3.EpisodesClosed != 1 ||
		run3.DossiersTotal != 3 || run3.DossiersConfirmed != 2 {
		t.Fatalf("unexpected run3 rebuild summary: %+v", run3)
	}
	assertIdempotentState("run3-rebuild")
	var keptOrphan store.AttackEpisode
	if err := db.First(&keptOrphan, "id = ?", orphanEp.ID).Error; err != nil || keptOrphan.PromotedIncident != "inc-orphan-1" {
		t.Fatalf("rebuild dropped orphan promoted episode: ep=%+v err=%v", keptOrphan, err)
	}

	// Re-run rebuild a second time -> bit-for-bit identical summary.
	run4, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		BatchSize: 2,
		Rebuild:   true,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("run4 rebuild failed: %v", err)
	}
	if run4 != run3 {
		t.Fatalf("rebuild not idempotent: run3=%+v run4=%+v", run3, run4)
	}
}

func TestBackfillCorrelationMergesPreexistingLiveRandomUUIDsAndPreservesPromoted(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	db := newBackfillTestDB(t, true)
	cfg, canaryID := seedBackfillScenario(t, db, now)

	histBase := now.Add(-48 * time.Hour)
	liveDos1 := store.AttackerDossier{
		Base: store.Base{ID: "rand-dos-1"}, Status: correlation.DossierTracking,
		MaxStage: correlation.StageRecon, MaxRiskScore: 15, ActorClass: correlation.ActorInteractiveHuman,
		EpisodeCount: 1, TotalEvents: 2, ObservedIPs: mustJSON(t, []string{"203.0.113.10"}),
		FirstSeenAt: histBase, LastSeenAt: histBase.Add(2 * time.Minute), Revision: 1,
	}
	liveDos2 := store.AttackerDossier{
		Base: store.Base{ID: "rand-dos-2"}, Status: correlation.DossierTracking,
		MaxStage: correlation.StageLateralPivot, MaxRiskScore: 92, ActorClass: correlation.ActorUnknown,
		EpisodeCount: 1, TotalEvents: 1, ObservedIPs: mustJSON(t, []string{"203.0.113.20"}),
		FirstSeenAt: histBase.Add(15 * time.Minute), LastSeenAt: histBase.Add(15 * time.Minute), Revision: 1,
	}
	liveEp1 := store.AttackEpisode{
		Base: store.Base{ID: "rand-ep-1"}, NetworkDomainID: store.DefaultNetworkDomainID,
		DossierID: liveDos1.ID, SourceIP: "203.0.113.10", Stage: correlation.StageRecon,
		Status: correlation.StatusPromotedIncident, RiskScore: 15, ActorClass: correlation.ActorInteractiveHuman,
		RawEventCount: 2, FirstSeenAt: histBase, LastSeenAt: histBase.Add(2 * time.Minute),
		PromotedIncident: "inc-live-1", Revision: 2,
	}
	liveEp2 := store.AttackEpisode{
		Base: store.Base{ID: "rand-ep-2"}, NetworkDomainID: store.DefaultNetworkDomainID,
		DossierID: liveDos2.ID, SourceIP: "203.0.113.20", Stage: correlation.StageLateralPivot,
		Status: correlation.StatusClosed, RiskScore: 92, ActorClass: correlation.ActorUnknown,
		RawEventCount: 1, FirstSeenAt: histBase.Add(15 * time.Minute), LastSeenAt: histBase.Add(15 * time.Minute),
		Revision: 1,
	}
	for _, rec := range []any{&liveDos1, &liveDos2, &liveEp1, &liveEp2} {
		if err := db.Create(rec).Error; err != nil {
			t.Fatal(err)
		}
	}

	sum, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		BatchSize: 500,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("merge on live random UUIDs failed: %v", err)
	}
	if sum.EpisodesTotal != 3 || sum.DossiersTotal != 2 || sum.DossiersConfirmed != 1 {
		t.Fatalf("unexpected merged summary (orphan dossier or duplicate episode?): %+v", sum)
	}

	var gotEp1, gotEp2 store.AttackEpisode
	if err := db.First(&gotEp1, "id = ?", liveEp1.ID).Error; err != nil {
		t.Fatalf("liveEp1 missing: %v", err)
	}
	if err := db.First(&gotEp2, "id = ?", liveEp2.ID).Error; err != nil {
		t.Fatalf("liveEp2 missing: %v", err)
	}
	if gotEp1.PromotedIncident != "inc-live-1" || gotEp1.Status != correlation.StatusPromotedIncident || gotEp1.ActiveSlot != nil {
		t.Fatalf("liveEp1 lost promoted incident link: %+v", gotEp1)
	}
	if gotEp1.RawEventCount != 5 || gotEp1.Stage != correlation.StagePayloadStaging {
		t.Fatalf("liveEp1 did not advance monotonically: %+v", gotEp1)
	}
	if gotEp1.DossierID != liveDos1.ID || gotEp2.DossierID != liveDos1.ID {
		t.Fatalf("expected canary %s pivot to consolidate both episodes under %s, got %s and %s", canaryID, liveDos1.ID, gotEp1.DossierID, gotEp2.DossierID)
	}
	var archived store.AttackerDossier
	if err := db.First(&archived, "id = ?", liveDos2.ID).Error; err != nil || archived.Status != correlation.DossierArchived {
		t.Fatalf("expected superseded dossier %s to be archived, got %+v err=%v", liveDos2.ID, archived, err)
	}
	var gotDos1 store.AttackerDossier
	if err := db.First(&gotDos1, "id = ?", liveDos1.ID).Error; err != nil {
		t.Fatal(err)
	}
	if gotDos1.ActorClass != correlation.ActorInteractiveHuman || gotDos1.Status != correlation.DossierConfirmed || gotDos1.TotalEvents != 6 {
		t.Fatalf("unexpected consolidated liveDos1: %+v", gotDos1)
	}
}

func TestBackfillCorrelationSinceAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	db := newBackfillTestDB(t, true)
	cfg, _ := seedBackfillScenario(t, db, now)

	since := now.Add(-1 * time.Hour)
	sum, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{
		Since:     &since,
		BatchSize: 100,
		DryRun:    true,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("since dry-run failed: %v", err)
	}
	if sum.EventsScanned != 1 || sum.EpisodesTotal != 1 || sum.EpisodesActive != 1 {
		t.Fatalf("unexpected since summary: %+v", sum)
	}

	if _, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{BatchSize: MaxBackfillBatchSize + 1}); err == nil {
		t.Fatal("expected error for batch size > max")
	}
	if _, err := BackfillCorrelation(context.Background(), db, cfg, BackfillOptions{Since: &since, Rebuild: true}); err == nil {
		t.Fatal("expected error for --rebuild combined with --since")
	}

	// Missing events table returns explicit error.
	emptyDB, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BackfillCorrelation(context.Background(), emptyDB, cfg, BackfillOptions{DryRun: true}); err == nil {
		t.Fatal("expected error when events table is missing")
	}
}

func TestBackfillCorrelationMixedSQLiteOffsetsAndOrdering(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	db := newBackfillTestDB(t, true)
	// Insert two events whose RFC3339 text would sort backwards lexicographically:
	// 08:00:00+08:00 == 00:00:00Z (earlier), 02:00:00Z (later).
	early := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC).In(time.FixedZone("CST", 8*3600))
	later := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	ev1 := store.AttackEvent{EventID: "ev-tz-1", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: early, SrcIP: "203.0.113.77"}
	ev2 := store.AttackEvent{EventID: "ev-tz-2", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: later, SrcIP: "203.0.113.77"}
	if err := db.Create(&ev2).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&ev1).Error; err != nil {
		t.Fatal(err)
	}

	sum, err := BackfillCorrelation(context.Background(), db, config.Config{}, BackfillOptions{
		BatchSize: 1,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("mixed offset backfill failed: %v", err)
	}
	// 2h gap exceeds standard 30m idle window -> 2 distinct closed episodes!
	if sum.EventsScanned != 2 || sum.EpisodesTotal != 2 || sum.EpisodesClosed != 2 {
		t.Fatalf("expected 2 closed episodes with keyset batch=1, got %+v", sum)
	}
}

func TestBackfillCorrelationSameIPClosedAndActiveNoHijack(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	db := newBackfillTestDB(t, true)
	// Seed one IP with both a -48h closed episode (2 events) and a -5m active episode (1 event).
	events := []store.AttackEvent{
		{EventID: "ev-same-1", NodeID: "n1", Service: "http", EventType: "port.scan", Timestamp: now.Add(-48 * time.Hour), SrcIP: "203.0.113.88"},
		{EventID: "ev-same-2", NodeID: "n1", Service: "ssh", EventType: "ssh.auth", Timestamp: now.Add(-48*time.Hour + 2*time.Minute), SrcIP: "203.0.113.88"},
		{EventID: "ev-same-3", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: now.Add(-5 * time.Minute), SrcIP: "203.0.113.88"},
	}
	for _, ev := range events {
		if err := db.Create(&ev).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Run 1 (empty DB fast path).
	run1, err := BackfillCorrelation(context.Background(), db, config.Config{}, BackfillOptions{BatchSize: 2, Now: now})
	if err != nil {
		t.Fatalf("run1 failed: %v", err)
	}
	if run1.EpisodesTotal != 2 || run1.EpisodesClosed != 1 || run1.EpisodesActive != 1 {
		t.Fatalf("unexpected run1 summary: %+v", run1)
	}

	// Run 2 (merge path): closed -48h episode must NOT hijack active -5m episode!
	run2, err := BackfillCorrelation(context.Background(), db, config.Config{}, BackfillOptions{BatchSize: 2, Now: now})
	if err != nil {
		t.Fatalf("run2 failed: %v", err)
	}
	if run2 != run1 {
		t.Fatalf("run2 diverged from run1: run1=%+v run2=%+v", run1, run2)
	}

	var eps []store.AttackEpisode
	if err := db.Order("first_seen_at ASC").Find(&eps).Error; err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 {
		t.Fatalf("got %d episodes, want 2", len(eps))
	}
	if eps[0].Status != correlation.StatusClosed || eps[0].ActiveSlot != nil || eps[0].RawEventCount != 2 {
		t.Fatalf("unexpected closed episode: %+v", eps[0])
	}
	if eps[1].Status != correlation.StatusActive || eps[1].ActiveSlot == nil || !*eps[1].ActiveSlot || eps[1].RawEventCount != 1 {
		t.Fatalf("unexpected active episode (hijacked?): %+v", eps[1])
	}
	if !eps[1].FirstSeenAt.Equal(now.Add(-5 * time.Minute)) {
		t.Fatalf("active episode FirstSeenAt stretched to %v, want %v", eps[1].FirstSeenAt, now.Add(-5*time.Minute))
	}

	// Also verify upgrade scenario: pre-existing live random-UUID active episode + -48h historical events.
	liveDB := newBackfillTestDB(t, true)
	for _, ev := range events {
		if err := liveDB.Create(&ev).Error; err != nil {
			t.Fatal(err)
		}
	}
	active := true
	liveDos := store.AttackerDossier{
		Base: store.Base{ID: "live-dos-88"}, Status: correlation.DossierTracking,
		MaxStage: correlation.StageProbing, MaxRiskScore: 30, ActorClass: correlation.ActorUnknown,
		EpisodeCount: 1, TotalEvents: 1, ObservedIPs: mustJSON(t, []string{"203.0.113.88"}),
		FirstSeenAt: now.Add(-5 * time.Minute), LastSeenAt: now.Add(-5 * time.Minute), Revision: 1,
	}
	liveEp := store.AttackEpisode{
		Base: store.Base{ID: "live-ep-88"}, NetworkDomainID: store.DefaultNetworkDomainID,
		DossierID: liveDos.ID, SourceIP: "203.0.113.88", ActiveSlot: &active,
		Stage: correlation.StageProbing, Status: correlation.StatusActive, RiskScore: 30,
		ActorClass: correlation.ActorUnknown, RawEventCount: 1,
		FirstSeenAt: now.Add(-5 * time.Minute), LastSeenAt: now.Add(-5 * time.Minute), Revision: 1,
	}
	if err := liveDB.Create(&liveDos).Error; err != nil {
		t.Fatal(err)
	}
	if err := liveDB.Create(&liveEp).Error; err != nil {
		t.Fatal(err)
	}

	liveSum, err := BackfillCorrelation(context.Background(), liveDB, config.Config{}, BackfillOptions{BatchSize: 2, Now: now})
	if err != nil {
		t.Fatalf("live-upgrade backfill failed: %v", err)
	}
	if liveSum.EpisodesTotal != 2 || liveSum.EpisodesClosed != 1 || liveSum.EpisodesActive != 1 {
		t.Fatalf("unexpected live-upgrade summary: %+v", liveSum)
	}
	var gotLive store.AttackEpisode
	if err := liveDB.First(&gotLive, "id = ?", liveEp.ID).Error; err != nil {
		t.Fatalf("live active episode missing: %v", err)
	}
	if gotLive.Status != correlation.StatusActive || gotLive.ActiveSlot == nil || !*gotLive.ActiveSlot || gotLive.RawEventCount != 1 || !gotLive.FirstSeenAt.Equal(now.Add(-5*time.Minute)) {
		t.Fatalf("live active episode hijacked or stretched: %+v", gotLive)
	}
	var gotHist store.AttackEpisode
	if err := liveDB.Where("id <> ?", liveEp.ID).First(&gotHist).Error; err != nil {
		t.Fatalf("historical closed episode missing: %v", err)
	}
	if gotHist.Status != correlation.StatusClosed || gotHist.ActiveSlot != nil || gotHist.RawEventCount != 2 {
		t.Fatalf("unexpected historical closed episode: %+v", gotHist)
	}
}

func TestBackfillCorrelationLRUEvictionExpiredRollover(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	db := newBackfillTestDB(t, true)
	// MaxCacheEntries=1 forces eviction between every distinct source IP.
	events := []store.AttackEvent{
		// IP A episode 1 at -48h (gets evicted by IP B, then expires before IP A returns at -5m).
		{EventID: "ev-lru-1", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: now.Add(-48 * time.Hour), SrcIP: "203.0.113.10"},
		// IP B at -47h50m evicts IP A episode 1 into evictedByKey.
		{EventID: "ev-lru-2", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: now.Add(-47*time.Hour - 50*time.Minute), SrcIP: "203.0.113.20"},
		// IP A episode 2 at -5m triggers LoadSnapshot on expired episode 1 -> must close episode 1 and create episode 2.
		{EventID: "ev-lru-3", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: now.Add(-5 * time.Minute), SrcIP: "203.0.113.10"},
		// IP C at -2m evicts IP A episode 2 into evictedByKey (would overwrite episode 1 if episode 1 wasn't already closed!).
		{EventID: "ev-lru-4", NodeID: "n1", Service: "http", EventType: "web.request", Timestamp: now.Add(-2 * time.Minute), SrcIP: "203.0.113.30"},
	}
	for _, ev := range events {
		if err := db.Create(&ev).Error; err != nil {
			t.Fatal(err)
		}
	}

	sum, err := BackfillCorrelation(context.Background(), db, config.Config{}, BackfillOptions{
		BatchSize:       2,
		Now:             now,
		MaxCacheEntries: 1,
	})
	if err != nil {
		t.Fatalf("LRU eviction rollover failed (duplicate ActiveSlot?): %v", err)
	}
	// IP A: 1 closed (-48h) + 1 active (-5m); IP B: 1 closed (-47h50m); IP C: 1 active (-2m).
	if sum.EventsScanned != 4 || sum.EpisodesTotal != 4 || sum.EpisodesClosed != 2 || sum.EpisodesActive != 2 {
		t.Fatalf("unexpected LRU eviction summary: %+v", sum)
	}

	// Verify at most one active_slot row exists per (domain, source_ip) and rerun is idempotent.
	var ipAEps []store.AttackEpisode
	if err := db.Where("source_ip = ?", "203.0.113.10").Order("first_seen_at ASC").Find(&ipAEps).Error; err != nil {
		t.Fatal(err)
	}
	if len(ipAEps) != 2 || ipAEps[0].Status != correlation.StatusClosed || ipAEps[0].ActiveSlot != nil ||
		ipAEps[1].Status != correlation.StatusActive || ipAEps[1].ActiveSlot == nil || !*ipAEps[1].ActiveSlot {
		t.Fatalf("unexpected IP A episodes after LRU rollover: %+v", ipAEps)
	}

	sum2, err := BackfillCorrelation(context.Background(), db, config.Config{}, BackfillOptions{
		BatchSize:       2,
		Now:             now,
		MaxCacheEntries: 1,
	})
	if err != nil {
		t.Fatalf("LRU eviction rerun failed: %v", err)
	}
	if sum2 != sum {
		t.Fatalf("LRU eviction rerun not idempotent: run1=%+v run2=%+v", sum, sum2)
	}
}

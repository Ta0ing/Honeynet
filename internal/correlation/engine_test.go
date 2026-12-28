package correlation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func newDeterministicIDFunc(prefix string) func() string {
	seq := 0
	return func() string {
		seq++
		return fmt.Sprintf("%s-%06d", prefix, seq)
	}
}

func TestConvergenceRatioAndCanaryRecall(t *testing.T) {
	const (
		scanProbes     = 10000
		authSprays     = 2000
		curlJA3        = "ja3:773906b0efdefa24a7f2b8eb6985bf37"
		attackerIP1    = "198.51.100.10"
		attackerIP2    = "203.0.113.77"
		rareMalwareSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		benignHosts    = 8
	)

	eng := NewEngine(Config{
		IDFunc: newDeterministicIDFunc("epd"),
	})

	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	uniqueEpisodes := make(map[string]struct{})
	confirmedDossiers := make(map[string]struct{})
	totalEvents := 0

	record := func(res ProcessResult) {
		t.Helper()
		if res.Skipped {
			t.Fatalf("unexpected skip: %s", res.SkipReason)
		}
		uniqueEpisodes[res.Episode.State.ID] = struct{}{}
		if res.Dossier.State.Status == DossierConfirmed {
			confirmedDossiers[res.Dossier.State.ID] = struct{}{}
		}
	}

	// 1. 10,000 scan probes from attackerIP1 (darkip_migration).
	for i := 0; i < scanProbes; i++ {
		totalEvents++
		record(eng.ProcessEvent(Event{
			EventID:         fmt.Sprintf("scan-%d", i),
			NetworkDomainID: "dmz",
			NodeID:          "node-a",
			SourceIP:        attackerIP1,
			TargetID:        fmt.Sprintf("port-%d", i%1024),
			Service:         "darkip",
			EventType:       "darkip_catchall_probe",
			Timestamp:       base.Add(time.Duration(i) * 50 * time.Millisecond),
			IngressMode:     "darkip_migration",
			ClientFPs:       []string{curlJA3},
		}))
	}

	// 2. 2,000 failed auth sprays from attackerIP1 across SSH & HTTP.
	for i := 0; i < authSprays; i++ {
		totalEvents++
		svc := "ssh"
		if i%2 == 1 {
			svc = "http"
		}
		record(eng.ProcessEvent(Event{
			EventID:         fmt.Sprintf("auth-%d", i),
			NetworkDomainID: "dmz",
			NodeID:          "node-a",
			SourceIP:        attackerIP1,
			TargetID:        "pot-" + svc,
			Service:         svc,
			EventType:       "auth_attempt",
			Timestamp:       base.Add(10*time.Minute + time.Duration(i)*100*time.Millisecond),
			IngressMode:     "waf_traction",
			AlertCount:      1,
			ClientFPs:       []string{curlJA3},
			CanaryIDs:       nil,
		}))
	}

	// 3. Seed canary credential attribution on attackerIP1, then pivot cross-node on attackerIP2.
	totalEvents++
	resSeed := eng.ProcessEvent(Event{
		EventID:         "canary-seed",
		NetworkDomainID: "dmz",
		NodeID:          "node-a",
		SourceIP:        attackerIP1,
		SourceNodeID:    "patient-zero-host-1",
		TargetID:        "pot-mysql",
		Service:         "mysql",
		EventType:       "canary_attribution",
		Timestamp:       base.Add(15 * time.Minute),
		CanaryIDs:       []string{"bc-gold-01"},
		CanaryPivot:     true,
		ClientFPs:       []string{curlJA3},
	})
	record(resSeed)

	totalEvents++
	resPivot := eng.ProcessEvent(Event{
		EventID:         "canary-pivot-cross-node",
		NetworkDomainID: "corp",
		NodeID:          "node-b",
		SourceIP:        attackerIP2,
		SourceNodeID:    "patient-zero-host-1",
		TargetID:        "pot-ssh-b",
		Service:         "ssh",
		EventType:       "canary_attribution",
		Timestamp:       base.Add(16 * time.Minute),
		CanaryIDs:       []string{"bc-gold-01"},
		CanaryPivot:     true,
		ClientFPs:       []string{curlJA3},
	})
	record(resPivot)

	// 4. 1 malware upload on attackerIP2.
	totalEvents++
	resMalware := eng.ProcessEvent(Event{
		EventID:         "malware-upload-1",
		NetworkDomainID: "corp",
		NodeID:          "node-b",
		SourceIP:        attackerIP2,
		TargetID:        "pot-ssh-b",
		Service:         "ssh",
		EventType:       "artifact_upload",
		Timestamp:       base.Add(17 * time.Minute),
		ArtifactSHA256s: []string{rareMalwareSHA},
		ActorClass:      ActorInteractiveHuman,
		ClientFPs:       []string{curlJA3},
	})
	record(resMalware)

	// 5. Unrelated benign/scanner hosts sharing IDENTICAL generic curl JA3.
	benignDossiers := make(map[string]struct{})
	for i := 0; i < benignHosts; i++ {
		totalEvents++
		res := eng.ProcessEvent(Event{
			EventID:         fmt.Sprintf("benign-%d", i),
			NetworkDomainID: "dmz",
			NodeID:          "node-a",
			SourceIP:        fmt.Sprintf("192.0.2.%d", 10+i),
			TargetID:        "pot-http",
			Service:         "http",
			EventType:       "web.request",
			Timestamp:       base.Add(18*time.Minute + time.Duration(i)*time.Second),
			ClientFPs:       []string{curlJA3},
			StackHint:       "linux",
		})
		record(res)
		benignDossiers[res.Dossier.State.ID] = struct{}{}
		if res.Dossier.State.ID == resPivot.Dossier.State.ID {
			t.Fatalf("generic JA3 false merge! benign host %d merged into attacker dossier %s", i, resPivot.Dossier.State.ID)
		}
		if res.Dossier.State.Status == DossierConfirmed {
			t.Fatalf("benign host %d was falsely promoted to confirmed", i)
		}
		if len(res.Dossier.RelatedDossiers) == 0 {
			t.Fatalf("expected related_dossiers soft hint for shared JA3 on benign host %d", i)
		}
	}

	// Verify convergence ratio >= 100:1.
	ratio := float64(totalEvents) / float64(len(uniqueEpisodes))
	if ratio < 100.0 {
		t.Fatalf("convergence ratio %.2f < 100:1 (events=%d, episodes=%d)", ratio, totalEvents, len(uniqueEpisodes))
	}

	// Verify cross-IP Canary pivot merged into one dossier and reached confirmed with RiskScore >= 92.
	if resSeed.Dossier.State.ID != resPivot.Dossier.State.ID {
		t.Fatalf("expected cross-IP canary pivot to merge dossiers: seed=%s pivot=%s", resSeed.Dossier.State.ID, resPivot.Dossier.State.ID)
	}
	if resPivot.Episode.State.RiskScore < 92 {
		t.Fatalf("canary pivot RiskScore = %d, want >= 92", resPivot.Episode.State.RiskScore)
	}
	if resMalware.Episode.State.Stage != StagePayloadStaging || resMalware.Episode.State.RiskScore != 100 {
		t.Fatalf("expected payload_staging with score 100, got stage=%s score=%d", resMalware.Episode.State.Stage, resMalware.Episode.State.RiskScore)
	}
	if resMalware.Dossier.State.Status != DossierConfirmed {
		t.Fatalf("expected attacker dossier confirmed, got %s", resMalware.Dossier.State.Status)
	}
	if len(confirmedDossiers) != 1 {
		t.Fatalf("expected exactly 1 confirmed dossier (100%% recall, 0%% FP), got %d", len(confirmedDossiers))
	}
	if len(benignDossiers) != benignHosts {
		t.Fatalf("expected %d distinct benign dossiers (0%% generic-JA3 false-merge rate), got %d", benignHosts, len(benignDossiers))
	}
	t.Logf("Replay summary: events=%d episodes=%d ratio=%.1f:1 confirmed=%d benign_dossiers=%d attacker_risk=%d",
		totalEvents, len(uniqueEpisodes), ratio, len(confirmedDossiers), len(benignDossiers), resMalware.Episode.State.RiskScore)
}

func TestStageMonotonicityIdleWindowsAndMaxLifetime(t *testing.T) {
	eng := NewEngine(Config{IDFunc: newDeterministicIDFunc("ep")})
	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	// Start in credential_access.
	r1 := eng.ProcessEvent(Event{SourceIP: "198.51.100.1", EventType: "auth_attempt", Timestamp: t0})
	if r1.Episode.State.Stage != StageCredentialAccess {
		t.Fatalf("stage = %s, want credential_access", r1.Episode.State.Stage)
	}
	if r1.Episode.StoreModel.ActiveSlot == nil || !*r1.Episode.StoreModel.ActiveSlot {
		t.Fatalf("active episode must have ActiveSlot=true")
	}

	// Lower-stage event must NOT regress stage monotonically.
	r2 := eng.ProcessEvent(Event{SourceIP: "198.51.100.1", EventType: "sense.scan", Timestamp: t0.Add(10 * time.Minute)})
	if r2.Episode.State.Stage != StageCredentialAccess || r2.Episode.State.ID != r1.Episode.State.ID {
		t.Fatalf("stage regressed or rolled over unexpectedly: %+v", r2.Episode.State)
	}

	// Idle > 30m in credential_access closes previous episode and clears ActiveSlot to nil.
	r3 := eng.ProcessEvent(Event{SourceIP: "198.51.100.1", EventType: "canary_hit", CanaryPivot: true, CanaryIDs: []string{"bc-1"}, Timestamp: t0.Add(41 * time.Minute)})
	if r3.ClosedEpisode == nil || !r3.ClosedEpisode.Closed {
		t.Fatalf("expected prior episode to close after >30m idle")
	}
	if r3.ClosedEpisode.StoreModel.ActiveSlot != nil {
		t.Fatalf("closed episode must set ActiveSlot=nil")
	}
	if r3.Episode.State.ID == r1.Episode.State.ID {
		t.Fatalf("expected new episode ID after idle closure")
	}
	if r3.Episode.State.Stage != StageLateralPivot {
		t.Fatalf("stage = %s, want lateral_pivot", r3.Episode.State.Stage)
	}

	// Elevated stage (lateral_pivot) stays open across 90m (< 2h idle window).
	r4 := eng.ProcessEvent(Event{SourceIP: "198.51.100.1", EventType: "sense.scan", Timestamp: t0.Add(41*time.Minute + 90*time.Minute)})
	if r4.ClosedEpisode != nil || r4.Episode.State.ID != r3.Episode.State.ID {
		t.Fatalf("lateral_pivot episode must survive 90m idle (<2h window)")
	}

	// Elevated stage closes after > 2h idle.
	r5 := eng.ProcessEvent(Event{SourceIP: "198.51.100.1", EventType: "payload_upload", ArtifactSHA256s: []string{"bbbb"}, Timestamp: t0.Add(41*time.Minute + 90*time.Minute + 121*time.Minute)})
	if r5.ClosedEpisode == nil || r5.ClosedEpisode.State.Status != StatusClosed {
		t.Fatalf("expected lateral_pivot episode to close after >2h idle")
	}

	// MaxLifetime 24h rollover even with frequent keepalive events every 20m.
	start := r5.Episode.State.FirstSeenAt
	curID := r5.Episode.State.ID
	var rolled bool
	for step := 1; step <= 80; step++ {
		ts := start.Add(time.Duration(step) * 20 * time.Minute)
		res := eng.ProcessEvent(Event{SourceIP: "198.51.100.1", EventType: "payload_upload", Timestamp: ts})
		if res.ClosedEpisode != nil {
			if res.Episode.State.ID == curID {
				t.Fatalf("expected new episode after 24h max lifetime")
			}
			rolled = true
			break
		}
	}
	if !rolled {
		t.Fatalf("expected episode rollover at 24h MaxLifetime")
	}
}

func TestHardPivotsSoftSignalsAndRareArtifactThreshold(t *testing.T) {
	eng := NewEngine(Config{IDFunc: newDeterministicIDFunc("id")})
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	// tract_sid merges across IPs (CGNAT drift).
	a := eng.ProcessEvent(Event{SourceIP: "198.51.100.2", TractSIDHash: "sid-abc", Timestamp: t0})
	b := eng.ProcessEvent(Event{SourceIP: "198.51.100.3", TractSIDHash: "sid-abc", Timestamp: t0.Add(time.Minute)})
	if a.Dossier.State.ID != b.Dossier.State.ID {
		t.Fatalf("expected tract_sid hard pivot to merge dossiers")
	}

	// ssh_key_fp merges cross-IP and promotes confirmed.
	s1 := eng.ProcessEvent(Event{SourceIP: "198.51.100.10", SSHKeyFP: "sha256:ssh-unique-1", Timestamp: t0})
	s2 := eng.ProcessEvent(Event{SourceIP: "198.51.100.11", SSHKeyFP: "sha256:ssh-unique-1", Timestamp: t0.Add(time.Minute)})
	if s1.Dossier.State.ID != s2.Dossier.State.ID || s2.Dossier.State.Status != DossierConfirmed {
		t.Fatalf("expected ssh_key_fp cross-IP merge & confirm, got status=%s", s2.Dossier.State.Status)
	}

	// Decoy /proc actor confirms single-IP dossier.
	decoy := eng.ProcessEvent(Event{SourceIP: "198.51.100.20", EventType: "decoy.access", DecoyProcActor: true, SourceNodeID: "node-prod-1", Timestamp: t0})
	if decoy.Dossier.State.Status != DossierConfirmed || decoy.Dossier.State.ConfirmedReason != "decoy_proc_actor" {
		t.Fatalf("expected decoy_proc_actor confirmation, got %+v", decoy.Dossier.State)
	}

	// Common scanner allowlist hash (empty SHA-256) never merges across IPs.
	emptySHA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	c1 := eng.ProcessEvent(Event{SourceIP: "198.51.100.30", ArtifactSHA256s: []string{emptySHA}, Timestamp: t0})
	c2 := eng.ProcessEvent(Event{SourceIP: "198.51.100.31", ArtifactSHA256s: []string{emptySHA}, Timestamp: t0})
	if c1.Dossier.State.ID == c2.Dossier.State.ID {
		t.Fatalf("common scanner allowlist hash must not merge dossiers")
	}

	// Rare artifact merges sources 1..4 (<5), then stops merging once distinct sources hit 5.
	rareSHA := "1111111111111111111111111111111111111111111111111111111111111111"
	var rareID string
	for i := 1; i <= 4; i++ {
		r := eng.ProcessEvent(Event{SourceIP: fmt.Sprintf("203.0.113.%d", i), ArtifactSHA256s: []string{rareSHA}, Timestamp: t0})
		if i == 1 {
			rareID = r.Dossier.State.ID
		} else if r.Dossier.State.ID != rareID {
			t.Fatalf("source %d with rare artifact (<5) should merge into %s, got %s", i, rareID, r.Dossier.State.ID)
		}
		if i == 2 && r.Dossier.State.Status != DossierConfirmed {
			t.Fatalf("expected rare_artifact cross-IP promotion to confirmed on source 2")
		}
	}
	r5 := eng.ProcessEvent(Event{SourceIP: "203.0.113.5", ArtifactSHA256s: []string{rareSHA}, Timestamp: t0})
	if r5.Dossier.State.ID == rareID {
		t.Fatalf("5th distinct source must exceed rare threshold (<5) and NOT merge into %s", rareID)
	}

	// Soft signals (HASSH, stack_hint, ASN, /24, /48) NEVER merge across IPs.
	p1 := eng.ProcessEvent(Event{SourceIP: "192.0.2.1", ClientFPs: []string{"hassh:abc"}, StackHint: "linux", ASN: "AS64500", Timestamp: t0})
	p2 := eng.ProcessEvent(Event{SourceIP: "192.0.2.2", ClientFPs: []string{"hassh:abc"}, StackHint: "linux", ASN: "AS64500", Timestamp: t0})
	if p1.Dossier.State.ID == p2.Dossier.State.ID {
		t.Fatalf("soft signals must never strong-merge dossiers")
	}
	if len(p2.Dossier.RelatedDossiers) == 0 || !slices.Contains(p2.Dossier.RelatedDossiers[0].Reasons, "prefix:192.0.2.0/24") {
		t.Fatalf("expected related_dossiers hint with /24 prefix, got %+v", p2.Dossier.RelatedDossiers)
	}
	v1 := eng.ProcessEvent(Event{SourceIP: "2001:db8:abcd::1", ClientFPs: []string{"hassh:v6"}, Timestamp: t0})
	v2 := eng.ProcessEvent(Event{SourceIP: "2001:db8:abcd:1::2", ClientFPs: []string{"hassh:v6"}, Timestamp: t0})
	if v1.Dossier.State.ID == v2.Dossier.State.ID {
		t.Fatalf("IPv6 soft signals must never merge dossiers")
	}
	if len(v2.Dossier.RelatedDossiers) == 0 || !slices.Contains(v2.Dossier.RelatedDossiers[0].Reasons, "prefix:2001:db8:abcd::/48") {
		t.Fatalf("expected IPv6 /48 soft hint, got %+v", v2.Dossier.RelatedDossiers)
	}
}

func TestAntiSuperClusterProtectedIPAndLRUEvictionRestore(t *testing.T) {
	var evicted []EpisodeSnapshot
	snapshots := make(map[string]EpisodeSnapshot)

	eng := NewEngine(Config{
		MaxCacheEntries: 2,
		MaxObservedIPs:  64,
		IDFunc:          newDeterministicIDFunc("x"),
		IsProtected: func(ip string) bool {
			return ip == "192.0.2.254"
		},
		OnEvict: func(s EpisodeSnapshot) {
			evicted = append(evicted, s)
			snapshots[s.State.NetworkDomainID+"|"+s.State.SourceIP] = s
		},
		LoadSnapshot: func(domainID, sourceIP string, _ time.Time) (*EpisodeSnapshot, bool) {
			s, ok := snapshots[domainID+"|"+sourceIP]
			if !ok {
				return nil, false
			}
			return &s, true
		},
	})

	t0 := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

	// Protected IP is skipped completely.
	prot := eng.ProcessEvent(Event{SourceIP: "192.0.2.254", EventType: "auth_attempt", Timestamp: t0})
	if !prot.Skipped || prot.SkipReason != "protected_ip" {
		t.Fatalf("expected protected_ip skip, got %+v", prot)
	}

	// LRU eviction and seamless restore for late event <= 5m.
	e1 := eng.ProcessEvent(Event{NetworkDomainID: "d", SourceIP: "198.51.100.1", Service: "ssh", EventType: "auth_attempt", Timestamp: t0})
	_ = eng.ProcessEvent(Event{NetworkDomainID: "d", SourceIP: "198.51.100.2", Service: "http", EventType: "web.request", Timestamp: t0.Add(time.Second)})
	_ = eng.ProcessEvent(Event{NetworkDomainID: "d", SourceIP: "198.51.100.3", Service: "http", EventType: "web.request", Timestamp: t0.Add(2 * time.Second)})
	if len(evicted) != 1 || evicted[0].State.SourceIP != "198.51.100.1" {
		t.Fatalf("expected LRU eviction of 198.51.100.1, got %+v", evicted)
	}

	// Late event (within 5m) restores original episode seamlessly.
	restored := eng.ProcessEvent(Event{NetworkDomainID: "d", SourceIP: "198.51.100.1", Service: "mysql", EventType: "web.request", Timestamp: t0.Add(-2 * time.Minute)})
	if restored.Episode.State.ID != e1.Episode.State.ID || restored.Episode.State.RawEventCount != 2 {
		t.Fatalf("expected seamless restore of episode %s with count 2, got %+v", e1.Episode.State.ID, restored.Episode.State)
	}

	// Anti-super-cluster: 65 distinct IPs sharing a single canary anchor split at 64.
	var firstDossierID, splitDossierID string
	for i := 1; i <= 65; i++ {
		res := eng.ProcessEvent(Event{
			SourceIP:  fmt.Sprintf("198.51.100.%d", i),
			CanaryIDs: []string{"bc-botnet"},
			Timestamp: t0.Add(time.Duration(i) * time.Second),
		})
		if i == 1 {
			firstDossierID = res.Dossier.State.ID
		}
		if i == 64 && len(res.Dossier.State.ObservedIPs) != 64 {
			t.Fatalf("at 64th IP expected 64 observed IPs, got %d", len(res.Dossier.State.ObservedIPs))
		}
		if i == 65 {
			splitDossierID = res.Dossier.State.ID
			if !res.Dossier.SplitMassBotnet || !res.Dossier.State.MassBotnetSuspected {
				t.Fatalf("expected mass_botnet_suspected split at 65th IP, got %+v", res.Dossier)
			}
			if !strings.Contains(res.Dossier.StoreModel.ConfirmedReason, FlagMassBotnetSuspected) {
				t.Fatalf("expected ConfirmedReason to include %s, got %q", FlagMassBotnetSuspected, res.Dossier.StoreModel.ConfirmedReason)
			}
		}
	}
	if firstDossierID == splitDossierID {
		t.Fatalf("expected split dossier ID to differ from full 64-IP dossier")
	}
}

func TestRiskScoreFormulaAndProtocolAdapter(t *testing.T) {
	if got := ComputeRiskScore(StageRecon, nil, false, ActorUnknown); got != 15 {
		t.Fatalf("recon score = %d, want 15", got)
	}
	if got := ComputeRiskScore(StageProbing, []string{"edge_forward"}, false, ActorUnknown); got != 40 {
		t.Fatalf("probing + edge_forward score = %d, want 40", got)
	}
	if got := ComputeRiskScore(StageCredentialAccess, []string{"waf_traction"}, false, ActorInteractiveHuman); got != 70 {
		t.Fatalf("cred + waf + human score = %d, want 70", got)
	}
	if got := ComputeRiskScore(StageRecon, nil, true, ActorUnknown); got != 92 {
		t.Fatalf("canary floor = %d, want 92", got)
	}
	if got := ComputeRiskScore(StagePayloadStaging, []string{"darkip_migration"}, true, ActorInteractiveHuman); got != 100 {
		t.Fatalf("capped score = %d, want 100", got)
	}

	ev := protocol.NewEvent("canary_attribution",
		protocol.Endpoint{IP: "198.51.100.42", Port: 51234},
		protocol.Endpoint{IP: "192.0.2.5", Port: 22},
		map[string]any{
			"ja3":            "abc123",
			"hassh":          "def456",
			"stack_hint":     "Linux",
			"tract_sid_hash": "sid999",
			"client_assessment": map[string]any{
				"actor_class": "interactive_human",
			},
		},
		protocol.TagCanaryPivot, protocol.TagWAFTraction,
	)
	protocol.AttachCanaryAttribution(&ev, protocol.CanaryAttribution{
		BreadcrumbID: "bc-proto-1",
		SourceNodeID: "node-origin-9",
	})
	protocol.AttachAuthAttempt(&ev, protocol.AuthAttempt{
		SSHKeyFingerprint: "SHA256:keyfp",
	})
	adapted := EventFromProtocol("dom-1", "node-rx", ev)
	if !adapted.CanaryPivot || adapted.SourceNodeID != "node-origin-9" || adapted.ActorClass != ActorInteractiveHuman || adapted.IngressMode != protocol.IngressWAFTraction || adapted.SSHKeyFP != "SHA256:keyfp" {
		t.Fatalf("unexpected adapted event: %+v", adapted)
	}
	if !slices.Contains(adapted.ClientFPs, "ja3:abc123") || !slices.Contains(adapted.ClientFPs, "hassh:def456") {
		t.Fatalf("missing adapted client fingerprints: %v", adapted.ClientFPs)
	}
}

func TestEventFromProtocolRealWireShapes(t *testing.T) {
	// 1. Real client_fp map object + JSON-decoded []any client_fps.
	evFP := protocol.NewEvent("http.request",
		protocol.Endpoint{IP: "198.51.100.55", Port: 44444},
		protocol.Endpoint{IP: "192.0.2.10", Port: 443},
		map[string]any{
			"client_fp": map[string]any{
				"kind": "JA3",
				"hash": "ABCDEF1234567890",
				"raw":  "771,...",
			},
			"client_fps": []any{
				map[string]any{"kind": "HASSH", "hash": "112233AABBCC"},
				"ja3:deadbeef",
			},
		},
	)
	gotFP := EventFromProtocol("dmz", "node-1", evFP)
	for _, want := range []string{"ja3:abcdef1234567890", "hassh:112233aabbcc", "ja3:deadbeef"} {
		if !slices.Contains(gotFP.ClientFPs, want) {
			t.Fatalf("missing %q in ClientFPs=%v", want, gotFP.ClientFPs)
		}
	}

	// 2. Real Linux /proc decoy actor fields (actor_pid / actor_comm) and maintenance_actor suppression.
	evDecoy := protocol.NewEvent("decoy.file", protocol.Endpoint{}, protocol.Endpoint{}, map[string]any{
		"actor_pid":  json.Number("4242"),
		"actor_comm": "cat",
	})
	if !EventFromProtocol("corp", "node-2", evDecoy).DecoyProcActor {
		t.Fatalf("expected actor_pid/actor_comm to set DecoyProcActor=true")
	}
	evDecoyFloat := protocol.NewEvent("decoy.file", protocol.Endpoint{}, protocol.Endpoint{}, map[string]any{
		"actor_pid": float64(1337),
	})
	if !EventFromProtocol("corp", "node-2", evDecoyFloat).DecoyProcActor {
		t.Fatalf("expected float64 actor_pid > 0 to set DecoyProcActor=true")
	}
	evMaint := protocol.NewEvent("decoy.file", protocol.Endpoint{}, protocol.Endpoint{}, map[string]any{
		"actor_pid":         123,
		"actor_comm":        "logrotate",
		"maintenance_actor": true,
	})
	if EventFromProtocol("corp", "node-2", evMaint).DecoyProcActor {
		t.Fatalf("expected maintenance_actor=true to suppress DecoyProcActor")
	}

	// 3. Sticky hn_tract_sid extraction strictly gated on waf_traction ingress.
	rawSID := "sticky-session-xyz"
	wantSum := sha256.Sum256([]byte(rawSID))
	wantHash := hex.EncodeToString(wantSum[:])

	evDirect := protocol.NewEvent("web.request",
		protocol.Endpoint{IP: "198.51.100.60", Port: 50000},
		protocol.Endpoint{IP: "192.0.2.10", Port: 80},
		map[string]any{
			"headers": map[string]any{"Cookie": "foo=bar; hn_tract_sid=" + rawSID},
		},
	)
	if got := EventFromProtocol("dmz", "node-1", evDirect).TractSIDHash; got != "" {
		t.Fatalf("untrusted direct request must not extract hn_tract_sid, got %q", got)
	}

	evWAFHeader := protocol.NewEvent("web.request",
		protocol.Endpoint{IP: "198.51.100.60", Port: 50001},
		protocol.Endpoint{IP: "192.0.2.10", Port: 80},
		map[string]any{
			"headers": map[string]any{"cookie": "other=1; hn_tract_sid=\"" + rawSID + "\"; z=2"},
		},
		protocol.TagWAFTraction,
	)
	if got := EventFromProtocol("dmz", "node-1", evWAFHeader).TractSIDHash; got != wantHash {
		t.Fatalf("waf_traction Cookie hn_tract_sid hash = %q, want %q", got, wantHash)
	}

	evWAFDirectField := protocol.NewEvent("web.request",
		protocol.Endpoint{IP: "198.51.100.61", Port: 50002},
		protocol.Endpoint{IP: "192.0.2.10", Port: 80},
		map[string]any{"tract_sid": rawSID},
		protocol.TagWAFTraction,
	)
	if got := EventFromProtocol("dmz", "node-1", evWAFDirectField).TractSIDHash; got != wantHash {
		t.Fatalf("waf_traction tract_sid hash = %q, want %q", got, wantHash)
	}
}

func TestRestoreAndMergeEpisodeSnapshotMonotonicAndOnEvictActiveSlot(t *testing.T) {
	base := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	var evicted []EpisodeSnapshot
	eng1 := NewEngine(Config{
		MaxCacheEntries: 1,
		IDFunc:          newDeterministicIDFunc("orig"),
		OnEvict: func(s EpisodeSnapshot) {
			evicted = append(evicted, s)
		},
	})

	// Advance episode A to lateral_pivot with canary pivot.
	resA := eng1.ProcessEvent(Event{
		EventID:         "ev-a1",
		NetworkDomainID: "corp",
		NodeID:          "node-1",
		SourceIP:        "198.51.100.10",
		TargetID:        "pot-mysql",
		Service:         "mysql",
		EventType:       "canary_attribution",
		Timestamp:       base,
		CanaryIDs:       []string{"bc-restart-1"},
		CanaryPivot:     true,
		ActorClass:      ActorInteractiveHuman,
		IngressMode:     "waf_traction",
	})
	if resA.Episode.State.Stage != StageLateralPivot {
		t.Fatalf("expected lateral_pivot, got %s", resA.Episode.State.Stage)
	}

	// Processing episode B evicts active episode A while keeping ActiveSlot=true.
	eng1.ProcessEvent(Event{
		EventID:         "ev-b1",
		NetworkDomainID: "corp",
		NodeID:          "node-2",
		SourceIP:        "198.51.100.20",
		Service:         "ssh",
		EventType:       "ssh.connect",
		Timestamp:       base.Add(time.Minute),
	})
	if len(evicted) != 1 {
		t.Fatalf("expected 1 evicted snapshot, got %d", len(evicted))
	}
	evSnap := evicted[0]
	if evSnap.State.Status != StatusActive || evSnap.State.ActiveSlot() == nil || !*evSnap.State.ActiveSlot() {
		t.Fatalf("evicted active episode must retain ActiveSlot=true: %+v", evSnap.State)
	}
	if storeSlot := evSnap.State.ToStoreModel().ActiveSlot; storeSlot == nil || !*storeSlot {
		t.Fatalf("evicted store model must retain ActiveSlot=true")
	}

	// Hydrate a fresh engine from persisted store rows (where Services/Targets slices are absent).
	eng2 := NewEngine(Config{IDFunc: newDeterministicIDFunc("new")})
	storedDossier := resA.Dossier.StoreModel
	storedEp := evSnap.State.ToStoreModel()
	storedEp.DistinctServices = 4
	storedEp.DistinctTargets = 3
	eng2.RestoreDossier(DossierStateFromStore(storedDossier))
	eng2.RestoreEpisode(EpisodeSnapshotFromStore(storedEp))

	// Restoring an older recon snapshot must not regress stage, counters, or dossier state.
	eng2.RestoreEpisode(EpisodeSnapshot{
		State: EpisodeState{
			ID:               "stale-ep",
			NetworkDomainID:  "corp",
			DossierID:        "stale-dos",
			SourceIP:         "198.51.100.10",
			Stage:            StageRecon,
			Status:           StatusActive,
			RiskScore:        15,
			RawEventCount:    1,
			DistinctServices: 1,
			DistinctTargets:  1,
			FirstSeenAt:      base.Add(2 * time.Minute),
			LastSeenAt:       base.Add(2 * time.Minute),
		},
	})

	// Low-severity recon event after restart must keep lateral_pivot, RiskScore >= 92, and DistinctServices >= 4.
	after := eng2.ProcessEvent(Event{
		EventID:         "ev-a2",
		NetworkDomainID: "corp",
		NodeID:          "node-1",
		SourceIP:        "198.51.100.10",
		Service:         "http",
		EventType:       "port.scan",
		Timestamp:       base.Add(5 * time.Minute),
	})
	if after.Episode.State.ID != storedEp.ID || after.Episode.State.DossierID != storedDossier.ID {
		t.Fatalf("hydration lost IDs: ep=%s/%s dossier=%s/%s", after.Episode.State.ID, storedEp.ID, after.Episode.State.DossierID, storedDossier.ID)
	}
	if after.Episode.State.Stage != StageLateralPivot || after.Episode.State.RiskScore < 92 {
		t.Fatalf("post-restart stage/risk regressed: stage=%s risk=%d", after.Episode.State.Stage, after.Episode.State.RiskScore)
	}
	if after.Episode.State.DistinctServices != 4 || after.Episode.State.DistinctTargets != 3 || after.Episode.State.RawEventCount != 2 {
		t.Fatalf("post-restart counters regressed: svc=%d tgt=%d raw=%d", after.Episode.State.DistinctServices, after.Episode.State.DistinctTargets, after.Episode.State.RawEventCount)
	}

	// Cross-IP canary pivot after restart must still link to the restored dossier.
	pivot := eng2.ProcessEvent(Event{
		EventID:         "ev-c1",
		NetworkDomainID: "dmz",
		NodeID:          "node-3",
		SourceIP:        "203.0.113.99",
		Service:         "ssh",
		EventType:       "canary_attribution",
		Timestamp:       base.Add(6 * time.Minute),
		CanaryIDs:       []string{"bc-restart-1"},
		CanaryPivot:     true,
	})
	if pivot.Dossier.State.ID != storedDossier.ID || pivot.Dossier.State.Status != DossierConfirmed {
		t.Fatalf("cross-IP canary pivot did not attach to restored confirmed dossier: got %s (%s), want %s", pivot.Dossier.State.ID, pivot.Dossier.State.Status, storedDossier.ID)
	}

	// Direct MergeEpisodeSnapshot test verifies monotonic merge across all fields.
	merged := MergeEpisodeSnapshot(
		EpisodeSnapshot{
			State: EpisodeState{
				ID: "ep-1", NetworkDomainID: "corp", SourceIP: "198.51.100.1",
				Stage: StageLateralPivot, Status: StatusActive, RiskScore: 92,
				ActorClass: ActorInteractiveHuman, RawEventCount: 10, AlertCount: 2,
				DistinctServices: 3, DistinctTargets: 2, CanaryPivot: true,
				IngressModes: []string{"waf_traction"}, CanaryIDs: []string{"bc-1"},
				FirstSeenAt: base, LastSeenAt: base.Add(time.Minute), Revision: 4,
			},
			Services: []string{"ssh", "mysql"},
			Targets:  []string{"t1"},
		},
		EpisodeSnapshot{
			State: EpisodeState{
				ID: "ep-2", NetworkDomainID: "corp", SourceIP: "198.51.100.1",
				Stage: StageProbing, Status: StatusActive, RiskScore: 40,
				ActorClass: ActorMassScanner, RawEventCount: 4, AlertCount: 5,
				DistinctServices: 1, DistinctTargets: 1,
				IngressModes: []string{"edge_forward"}, MITRETechniques: []string{"T1595"},
				FirstSeenAt: base.Add(-time.Minute), LastSeenAt: base.Add(3 * time.Minute), Revision: 2,
			},
			Services: []string{"http"},
			Targets:  []string{"t2", "t3"},
		},
	)
	if merged.State.ID != "ep-1" || merged.State.Stage != StageLateralPivot || merged.State.RiskScore != 100 ||
		merged.State.ActorClass != ActorInteractiveHuman || merged.State.RawEventCount != 10 || merged.State.AlertCount != 5 ||
		merged.State.DistinctServices != 3 || merged.State.DistinctTargets != 3 || merged.State.Revision != 4 ||
		!merged.State.FirstSeenAt.Equal(base.Add(-time.Minute)) || !merged.State.LastSeenAt.Equal(base.Add(3*time.Minute)) ||
		!slices.Equal(merged.State.IngressModes, []string{"edge_forward", "waf_traction"}) {
		t.Fatalf("unexpected MergeEpisodeSnapshot result: %+v", merged)
	}
}

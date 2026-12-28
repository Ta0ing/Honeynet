package correlation

import (
	"slices"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/detection"
)

func TestEventFromProtocolDetectionsMITREAndPayloadHashSoftHint(t *testing.T) {
	ev1 := protocol.NewEvent("web.request",
		protocol.Endpoint{IP: "198.51.100.10", Port: 50001},
		protocol.Endpoint{IP: "192.0.2.10", Port: 80},
		map[string]any{
			"body": `curl -fsSL "http://198.51.100.99:8080/x/111"`,
			"detections": []any{
				map[string]any{
					"severity":         "critical",
					"category":         "http_cmdi",
					"mitre_techniques": []any{"t1059.004", "T1105"},
				},
			},
			"mitre_techniques": []any{"T1190"},
		},
	)
	adapted1 := EventFromProtocol("dmz", "node-1", ev1)
	if !slices.Contains(adapted1.DetectionSeverities, "critical") || !slices.Contains(adapted1.DetectionCategories, "http_cmdi") {
		t.Fatalf("missing detection severity/category: sev=%v cat=%v", adapted1.DetectionSeverities, adapted1.DetectionCategories)
	}
	for _, tech := range []string{"T1059.004", "T1105", "T1190"} {
		if !slices.Contains(adapted1.MITRETechniques, tech) {
			t.Fatalf("missing MITRE technique %s in %v", tech, adapted1.MITRETechniques)
		}
	}
	if len(adapted1.PayloadHash) != 64 {
		t.Fatalf("expected 64-char structural payload hash, got %q", adapted1.PayloadHash)
	}

	// Second event carries structured protocol.Event.Detections ([]detection.Hit) with polymorphic payload.
	ev2 := protocol.NewEvent("web.request",
		protocol.Endpoint{IP: "203.0.113.20", Port: 50002},
		protocol.Endpoint{IP: "192.0.2.10", Port: 80},
		map[string]any{
			"body": `curl -fsSL "http://203.0.113.55:9090/y/222"`,
		},
	)
	ev2.Detections = []detection.Hit{
		{RuleID: "hn-builtin-cmdi-dlexec", Severity: "high", Category: "http_cmdi", MITRETechniques: []string{"T1059"}},
	}
	adapted2 := EventFromProtocol("dmz", "node-1", ev2)
	if adapted2.PayloadHash != adapted1.PayloadHash {
		t.Fatalf("expected polymorphic payloads to share hash: %s != %s", adapted1.PayloadHash, adapted2.PayloadHash)
	}
	if !slices.Contains(adapted2.DetectionSeverities, "high") || !slices.Contains(adapted2.MITRETechniques, "T1059") {
		t.Fatalf("missing ev.Detections fields: %+v", adapted2)
	}

	eng := NewEngine(Config{IDFunc: newDeterministicIDFunc("p")})
	r1 := eng.ProcessEvent(adapted1)
	r2 := eng.ProcessEvent(adapted2)
	if r1.Dossier.State.ID == r2.Dossier.State.ID {
		t.Fatalf("payload_hash is a soft signal and must NOT strong-merge distinct IPs")
	}
	if len(r2.Dossier.RelatedDossiers) == 0 || !slices.Contains(r2.Dossier.RelatedDossiers[0].Reasons, "payload_hash:"+adapted1.PayloadHash) {
		t.Fatalf("expected payload_hash soft hint, got %+v", r2.Dossier.RelatedDossiers)
	}
}

func TestRiskScoreWithSignalsAndStageAdvancement(t *testing.T) {
	if got := ComputeRiskScoreWithSignals(StageProbing, nil, false, ActorUnknown, []string{"critical"}, nil); got != 50 {
		t.Fatalf("probing + critical = %d, want 50", got)
	}
	if got := ComputeRiskScoreWithSignals(StageProbing, nil, false, ActorUnknown, []string{"high", "high"}, nil); got != 40 {
		t.Fatalf("probing + idempotent high = %d, want 40", got)
	}
	if got := ComputeRiskScoreWithSignals(StageProbing, nil, false, ActorUnknown, []string{"critical", "high"}, nil); got != 60 {
		t.Fatalf("probing + critical + high = %d, want 60", got)
	}
	if got := ComputeRiskScoreWithSignals(StageProbing, nil, false, ActorUnknown, nil, []string{SeqWebshellToRCE}); got != 85 {
		t.Fatalf("probing + sequence hit floor = %d, want 85", got)
	}
	if got := ComputeRiskScoreWithSignals(StageLateralPivot, nil, false, ActorUnknown, nil, []string{SeqIntrusionToExfil}); got != 100 {
		t.Fatalf("lateral_pivot + sequence hit = %d, want 100", got)
	}

	eng := NewEngine(Config{IDFunc: newDeterministicIDFunc("st")})
	t0 := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)

	// Rule hit indicating credential access advances beyond probing.
	rc := eng.ProcessEvent(Event{
		SourceIP:            "198.51.100.31",
		EventType:           "web.request",
		MITRETechniques:     []string{"T1003.008"},
		DetectionSeverities: []string{"high"},
		Timestamp:           t0,
	})
	if rc.Episode.State.Stage != StageCredentialAccess || rc.Episode.State.RiskScore != 60 {
		t.Fatalf("expected credential_access(60), got %s(%d)", rc.Episode.State.Stage, rc.Episode.State.RiskScore)
	}

	// Rule hit indicating persistence/RCE advances to payload_staging (not stuck at probing).
	rp := eng.ProcessEvent(Event{
		SourceIP:            "198.51.100.32",
		EventType:           "web.request",
		MITRETechniques:     []string{"T1543.002"},
		DetectionCategories: []string{"persistence"},
		DetectionSeverities: []string{"high"},
		Timestamp:           t0,
	})
	if rp.Episode.State.Stage != StagePayloadStaging || rp.Episode.State.RiskScore != 100 {
		t.Fatalf("expected payload_staging(100), got %s(%d)", rp.Episode.State.Stage, rp.Episode.State.RiskScore)
	}

	// Container escape advances to lateral_pivot.
	rl := eng.ProcessEvent(Event{
		SourceIP:        "198.51.100.33",
		EventType:       "web.request",
		MITRETechniques: []string{"T1611"},
		Timestamp:       t0,
	})
	if rl.Episode.State.Stage != StageLateralPivot {
		t.Fatalf("expected lateral_pivot for T1611, got %s", rl.Episode.State.Stage)
	}
}

func TestOrderedKillChainSequenceRulesAndDossierMITREUnion(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	// 1. Single dual-tagged event must NOT self-trigger seq:webshell_to_rce.
	engSelf := NewEngine(Config{IDFunc: newDeterministicIDFunc("sf")})
	rSelf := engSelf.ProcessEvent(Event{
		SourceIP:        "198.51.100.40",
		EventType:       "webshell.exec",
		MITRETechniques: []string{"T1505.003", "T1059.004"},
		Timestamp:       t0,
	})
	if len(rSelf.Episode.State.SequenceHits) != 0 || len(rSelf.Dossier.State.SequenceHits) != 0 {
		t.Fatalf("single event must not self-trigger sequence rule: ep=%v dos=%v", rSelf.Episode.State.SequenceHits, rSelf.Dossier.State.SequenceHits)
	}

	// 2. Out-of-order (RCE before WebShell) must NOT trigger seq:webshell_to_rce.
	engOrder := NewEngine(Config{IDFunc: newDeterministicIDFunc("oo")})
	_ = engOrder.ProcessEvent(Event{SourceIP: "198.51.100.41", EventType: "cmd.exec", MITRETechniques: []string{"T1059.004"}, Timestamp: t0})
	rOrder := engOrder.ProcessEvent(Event{SourceIP: "198.51.100.41", EventType: "webshell.upload", MITRETechniques: []string{"T1505.003"}, Timestamp: t0.Add(time.Hour)})
	if slices.Contains(rOrder.Dossier.State.SequenceHits, SeqWebshellToRCE) {
		t.Fatalf("out-of-order events must not trigger %s", SeqWebshellToRCE)
	}

	// 3. seq:webshell_to_rce (24h window) & seq:webshell_to_c2 (48h window) fire across episode idle rollovers!
	engWS := NewEngine(Config{IDFunc: newDeterministicIDFunc("ws")})
	_ = engWS.ProcessEvent(Event{
		SourceIP:        "198.51.100.50",
		EventType:       "web.request",
		MITRETechniques: []string{"T1505.003"},
		CanaryIDs:       []string{"bc-seq-ws"},
		Timestamp:       t0,
	})
	// +12h (after 2h idle rollover -> new episode, same dossier via canary anchor!)
	rRCE := engWS.ProcessEvent(Event{
		SourceIP:        "198.51.100.50",
		EventType:       "web.request",
		MITRETechniques: []string{"T1059.004"},
		CanaryIDs:       []string{"bc-seq-ws"},
		Timestamp:       t0.Add(12 * time.Hour),
	})
	if rRCE.ClosedEpisode == nil {
		t.Fatalf("expected prior episode to roll over after 12h idle")
	}
	if !slices.Contains(rRCE.Episode.State.SequenceHits, SeqWebshellToRCE) || !slices.Contains(rRCE.Dossier.State.SequenceHits, SeqWebshellToRCE) {
		t.Fatalf("expected %s across rollover, got ep=%v dos=%v", SeqWebshellToRCE, rRCE.Episode.State.SequenceHits, rRCE.Dossier.State.SequenceHits)
	}
	if rRCE.Episode.State.RiskScore < 85 {
		t.Fatalf("expected risk >= 85 on sequence hit, got %d", rRCE.Episode.State.RiskScore)
	}
	// +36h triggers seq:webshell_to_c2 within 48h window.
	rC2 := engWS.ProcessEvent(Event{
		SourceIP:        "198.51.100.50",
		EventType:       "dns.query",
		MITRETechniques: []string{"T1071.004"},
		CanaryIDs:       []string{"bc-seq-ws"},
		Timestamp:       t0.Add(36 * time.Hour),
	})
	if !slices.Contains(rC2.Dossier.State.SequenceHits, SeqWebshellToC2) {
		t.Fatalf("expected %s at +36h, got %v", SeqWebshellToC2, rC2.Dossier.State.SequenceHits)
	}
	// DossierState.MITRETechniques unions all linked episode techniques.
	for _, want := range []string{"T1505.003", "T1059.004", "T1071.004"} {
		if !slices.Contains(rC2.Dossier.State.MITRETechniques, want) {
			t.Fatalf("expected dossier MITRETechniques union to contain %s, got %v", want, rC2.Dossier.State.MITRETechniques)
		}
	}

	// 4. Expired windows (>24h RCE, >48h C2) must NOT trigger.
	engExp := NewEngine(Config{IDFunc: newDeterministicIDFunc("ex")})
	_ = engExp.ProcessEvent(Event{SourceIP: "198.51.100.60", EventType: "webshell.upload", CanaryIDs: []string{"bc-exp"}, Timestamp: t0})
	rLateRCE := engExp.ProcessEvent(Event{SourceIP: "198.51.100.60", EventType: "cmd.exec", MITRETechniques: []string{"T1059"}, CanaryIDs: []string{"bc-exp"}, Timestamp: t0.Add(24*time.Hour + time.Minute)})
	if slices.Contains(rLateRCE.Dossier.State.SequenceHits, SeqWebshellToRCE) {
		t.Fatalf("expected %s NOT to fire after 24h01m", SeqWebshellToRCE)
	}
	rLateC2 := engExp.ProcessEvent(Event{SourceIP: "198.51.100.60", EventType: "c2.beacon", MITRETechniques: []string{"T1071.001"}, CanaryIDs: []string{"bc-exp"}, Timestamp: t0.Add(48*time.Hour + time.Minute)})
	if slices.Contains(rLateC2.Dossier.State.SequenceHits, SeqWebshellToC2) {
		t.Fatalf("expected %s NOT to fire after 48h01m", SeqWebshellToC2)
	}

	// 5. seq:intrusion_to_exfil (6h window): fires at +5h, not at +6h1m.
	engExfil := NewEngine(Config{IDFunc: newDeterministicIDFunc("xf")})
	_ = engExfil.ProcessEvent(Event{SourceIP: "198.51.100.70", EventType: "auth.success", CanaryIDs: []string{"bc-xf"}, Timestamp: t0})
	rExfil := engExfil.ProcessEvent(Event{SourceIP: "198.51.100.70", EventType: "data_transfer", MITRETechniques: []string{"T1041"}, CanaryIDs: []string{"bc-xf"}, Timestamp: t0.Add(5 * time.Hour)})
	if !slices.Contains(rExfil.Dossier.State.SequenceHits, SeqIntrusionToExfil) {
		t.Fatalf("expected %s at +5h, got %v", SeqIntrusionToExfil, rExfil.Dossier.State.SequenceHits)
	}

	engExfilLate := NewEngine(Config{IDFunc: newDeterministicIDFunc("xl")})
	_ = engExfilLate.ProcessEvent(Event{SourceIP: "198.51.100.71", EventType: "auth.success", CanaryIDs: []string{"bc-xl"}, Timestamp: t0})
	rExfilLate := engExfilLate.ProcessEvent(Event{SourceIP: "198.51.100.71", EventType: "data_transfer", MITRETechniques: []string{"T1041"}, CanaryIDs: []string{"bc-xl"}, Timestamp: t0.Add(6*time.Hour + time.Minute)})
	if slices.Contains(rExfilLate.Dossier.State.SequenceHits, SeqIntrusionToExfil) {
		t.Fatalf("expected %s NOT to fire after 6h01m", SeqIntrusionToExfil)
	}
}

func TestSameIPSequenceContinuityWithoutCanaryAcrossRolloverAndSweep(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	// 1. WebShell -> RCE (24h) and WebShell -> C2 (48h) with ZERO CanaryIDs/hard anchors,
	// surviving >2h idle rollover and explicit SweepExpired().
	eng := NewEngine(Config{IDFunc: newDeterministicIDFunc("nc")})
	r1 := eng.ProcessEvent(Event{
		NetworkDomainID: "dmz",
		SourceIP:        "198.51.100.80",
		EventType:       "webshell.upload",
		MITRETechniques: []string{"T1505.003"},
		Timestamp:       t0,
	})
	closed := eng.SweepExpired(t0.Add(3 * time.Hour))
	if len(closed) != 1 || eng.CacheLen() != 0 {
		t.Fatalf("expected SweepExpired to evict 1 episode, closed=%d cache=%d", len(closed), eng.CacheLen())
	}
	r2 := eng.ProcessEvent(Event{
		NetworkDomainID: "dmz",
		SourceIP:        "198.51.100.80",
		EventType:       "web.request",
		MITRETechniques: []string{"T1059.004"},
		Timestamp:       t0.Add(12 * time.Hour),
	})
	if r2.Dossier.State.ID != r1.Dossier.State.ID {
		t.Fatalf("same-IP continuity lost across SweepExpired: got dossier %s, want %s", r2.Dossier.State.ID, r1.Dossier.State.ID)
	}
	if !slices.Contains(r2.Episode.State.SequenceHits, SeqWebshellToRCE) || !slices.Contains(r2.Dossier.State.SequenceHits, SeqWebshellToRCE) {
		t.Fatalf("expected %s without CanaryIDs, got ep=%v dos=%v", SeqWebshellToRCE, r2.Episode.State.SequenceHits, r2.Dossier.State.SequenceHits)
	}

	// Roll over naturally via >2h idle and trigger seq:webshell_to_c2 at +36h.
	r3 := eng.ProcessEvent(Event{
		NetworkDomainID: "dmz",
		SourceIP:        "198.51.100.80",
		EventType:       "dns.query",
		MITRETechniques: []string{"T1071.004"},
		Timestamp:       t0.Add(36 * time.Hour),
	})
	if r3.ClosedEpisode == nil || r3.Dossier.State.ID != r1.Dossier.State.ID {
		t.Fatalf("expected natural idle rollover keeping same-IP dossier")
	}
	if !slices.Contains(r3.Dossier.State.SequenceHits, SeqWebshellToC2) {
		t.Fatalf("expected %s without CanaryIDs at +36h, got %v", SeqWebshellToC2, r3.Dossier.State.SequenceHits)
	}

	// 2. Intrusion -> Exfil (6h) without CanaryIDs across >2h idle rollover.
	rAuth := eng.ProcessEvent(Event{
		NetworkDomainID: "corp",
		SourceIP:        "198.51.100.81",
		EventType:       "auth.success",
		Timestamp:       t0,
	})
	rExfil := eng.ProcessEvent(Event{
		NetworkDomainID: "corp",
		SourceIP:        "198.51.100.81",
		EventType:       "data_transfer",
		MITRETechniques: []string{"T1041"},
		Timestamp:       t0.Add(5 * time.Hour),
	})
	if rExfil.ClosedEpisode == nil || rExfil.Dossier.State.ID != rAuth.Dossier.State.ID {
		t.Fatalf("expected idle rollover preserving same-IP dossier for intrusion->exfil")
	}
	if !slices.Contains(rExfil.Dossier.State.SequenceHits, SeqIntrusionToExfil) {
		t.Fatalf("expected %s without CanaryIDs at +5h, got %v", SeqIntrusionToExfil, rExfil.Dossier.State.SequenceHits)
	}

	// 3. Different IP without hard anchors must NEVER reuse dossier.
	rOther := eng.ProcessEvent(Event{
		NetworkDomainID: "dmz",
		SourceIP:        "198.51.100.82",
		EventType:       "dns.query",
		MITRETechniques: []string{"T1071.004"},
		Timestamp:       t0.Add(37 * time.Hour),
	})
	if rOther.Dossier.State.ID == r1.Dossier.State.ID || len(rOther.Dossier.State.SequenceHits) != 0 {
		t.Fatalf("distinct IP without hard anchors must not inherit dossier or sequence hits")
	}

	// 4. Same IP returning after >48h starts a fresh dossier cleanly.
	rExpired := eng.ProcessEvent(Event{
		NetworkDomainID: "dmz",
		SourceIP:        "198.51.100.80",
		EventType:       "dns.query",
		MITRETechniques: []string{"T1071.004"},
		Timestamp:       t0.Add(36*time.Hour + WindowWebshellToC2 + time.Minute),
	})
	if rExpired.Dossier.State.ID == r1.Dossier.State.ID || len(rExpired.Dossier.State.SequenceHits) != 0 {
		t.Fatalf("same IP returning after >48h must start fresh dossier without stale sequence hits")
	}
}

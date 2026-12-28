package correlation

import (
	"fmt"
	"testing"
	"time"
)

func TestEngineBoundsAllSixMapsUnderChurnAndPreservesCoherence(t *testing.T) {
	eng := NewEngine(Config{
		MaxCacheEntries:        8,
		MaxDossiers:            24,
		MaxTrackedKeys:         32,
		RareArtifactMaxSources: 3,
		IDFunc:                 newDeterministicIDFunc("b"),
	})

	t0 := time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)

	// Pin one confirmed dossier with an active episode to verify active/confirmed
	// entries remain coherent while transient churn is evicted.
	pinned := eng.ProcessEvent(Event{
		NetworkDomainID: "dmz",
		SourceIP:        "198.51.100.1",
		CanaryIDs:       []string{"bc-pinned"},
		EventType:       "webshell.upload",
		MITRETechniques: []string{"T1505.003"},
		Timestamp:       t0,
	})
	pinnedDossierID := pinned.Dossier.State.ID

	// Phase 1: 200 transient (non-confirmed) churn events across artifacts, SSH keys,
	// and soft-signal indexes must leave the confirmed dossier untouched.
	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("203.0.113.%d", (i%250)+1)
		ts := t0.Add(time.Duration(i+1) * time.Second)
		eng.ProcessEvent(Event{
			NetworkDomainID: "corp",
			SourceIP:        ip,
			EventType:       "web.request",
			SSHKeyFP:        fmt.Sprintf("SHA256:key-%d", i),
			ArtifactSHA256s: []string{fmt.Sprintf("art-%064d", i)},
			ClientFPs:       []string{fmt.Sprintf("ja3:fp-%d", i)},
			StackHint:       fmt.Sprintf("stack-%d", i),
			ASN:             fmt.Sprintf("AS%d", 64500+i),
			PayloadHash:     fmt.Sprintf("ph-%d", i),
			Timestamp:       ts,
		})
		// Drive distinct hashes past RareArtifactMaxSources to populate artifactCommon.
		commonSHA := fmt.Sprintf("com-%064d", i/3)
		eng.ProcessEvent(Event{
			NetworkDomainID: "corp",
			SourceIP:        fmt.Sprintf("192.0.2.%d", (i%3)+1),
			EventType:       "file.drop",
			ArtifactSHA256s: []string{commonSHA},
			Timestamp:       ts,
		})
	}
	if _, alive := eng.dossiers[pinnedDossierID]; !alive {
		t.Fatalf("expected confirmed dossier %s to survive transient tracking churn", pinnedDossierID)
	}

	// Phase 2: 200 distinct canary-anchored (confirmed) dossiers still stay strictly
	// bounded across dossiers and anchorToDossier with coherent references.
	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("198.51.100.%d", (i%240)+10)
		ts := t0.Add(time.Duration(250+i) * time.Second)
		eng.ProcessEvent(Event{
			NetworkDomainID: "corp",
			SourceIP:        ip,
			EventType:       "web.request",
			CanaryIDs:       []string{fmt.Sprintf("bc-%d", i)},
			Timestamp:       ts,
		})
	}

	if got := len(eng.dossiers); got > eng.maxDossiers {
		t.Fatalf("dossiers exceeded cap: got %d > %d", got, eng.maxDossiers)
	}
	if got := len(eng.anchorToDossier); got > eng.maxAnchors {
		t.Fatalf("anchorToDossier exceeded cap: got %d > %d", got, eng.maxAnchors)
	}
	if got := len(eng.artifactSources); got > eng.maxArtifacts {
		t.Fatalf("artifactSources exceeded cap: got %d > %d", got, eng.maxArtifacts)
	}
	if got := len(eng.artifactCommon); got > eng.maxArtifacts {
		t.Fatalf("artifactCommon exceeded cap: got %d > %d", got, eng.maxArtifacts)
	}
	if got := len(eng.sshKeySources); got > eng.maxSSHKeys {
		t.Fatalf("sshKeySources exceeded cap: got %d > %d", got, eng.maxSSHKeys)
	}
	if got := len(eng.softIndex); got > eng.maxSoftIndexKeys {
		t.Fatalf("softIndex exceeded cap: got %d > %d", got, eng.maxSoftIndexKeys)
	}
	if len(eng.artifactCommon) == 0 {
		t.Fatalf("expected artifactCommon to be populated during churn")
	}

	// Verify coherence: no dangling references in anchorToDossier, lastDossierByKey, or softIndex.
	for anchor, id := range eng.anchorToDossier {
		if _, alive := eng.dossiers[id]; !alive {
			t.Fatalf("dangling anchorToDossier entry %q -> %q", anchor, id)
		}
	}
	for k, id := range eng.lastDossierByKey {
		if _, alive := eng.dossiers[id]; !alive {
			t.Fatalf("dangling lastDossierByKey entry %+v -> %q", k, id)
		}
	}
	for sk, ids := range eng.softIndex {
		for _, id := range ids {
			if _, alive := eng.dossiers[id]; !alive {
				t.Fatalf("dangling softIndex entry %q -> %q", sk, id)
			}
		}
	}

	// SweepExpired beyond the 48h sequence window drops expired auxiliary state.
	eng.SweepExpired(t0.Add(WindowWebshellToC2 + time.Hour))
	if len(eng.dossiers) != 0 {
		t.Fatalf("expected all expired dossiers pruned after 48h sweep, got %d", len(eng.dossiers))
	}
	if len(eng.anchorToDossier) != 0 || len(eng.artifactSources) != 0 || len(eng.sshKeySources) != 0 || len(eng.softIndex) != 0 {
		t.Fatalf("expected auxiliary maps pruned after 48h sweep: anchors=%d artSrc=%d ssh=%d soft=%d",
			len(eng.anchorToDossier), len(eng.artifactSources), len(eng.sshKeySources), len(eng.softIndex))
	}
}

package agentupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSignerPersistsAndRejectsTampering(t *testing.T) {
	dir := t.TempDir()
	signer, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := Descriptor{Version: "1.2.3", OS: "linux", Arch: "amd64", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Size: 42}
	signature, err := signer.Sign(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signer.PublicKey(), signature, descriptor); err != nil {
		t.Fatal(err)
	}
	descriptor.Size++
	if err := Verify(signer.PublicKey(), signature, descriptor); err == nil {
		t.Fatal("tampered descriptor passed signature verification")
	}
	reloaded, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.KeyID() != signer.KeyID() {
		t.Fatal("update signing key changed after reload")
	}
}

func TestInstallConfirmAndRollback(t *testing.T) {
	tests := []struct {
		name string
		mode string
	}{
		{name: "healthy update", mode: "confirm"},
		{name: "failed startup rolls back", mode: "wrong-version"},
		{name: "health deadline rolls back", mode: "deadline"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			current := filepath.Join(dir, "honeynet-agent")
			oldBinary := []byte("old signed Agent binary")
			newBinary := []byte("new signed Agent binary")
			if err := os.WriteFile(current, oldBinary, 0755); err != nil {
				t.Fatal(err)
			}
			signer, err := LoadOrCreateSigner(filepath.Join(dir, "pki"))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(newBinary)
			descriptor := Descriptor{Version: "2.0.0", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(newBinary))}
			signature, err := signer.Sign(descriptor)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { _, _ = response.Write(newBinary) }))
			defer server.Close()
			manager := &Manager{StateDir: filepath.Join(dir, "state"), CurrentVersion: "1.0.0", PublicKey: signer.PublicKey(), DownloadBaseURL: server.URL, ExecutablePath: current}
			command := Command{TaskID: "task-1", RolloutID: "rollout-1", Version: descriptor.Version, OS: descriptor.OS, Arch: descriptor.Arch, URL: "/agent/v1/updates/test", SHA256: descriptor.SHA256, Signature: signature, Size: descriptor.Size}
			baseline := Health{PotRevision: 1, RunningPots: []string{"pot-1"}, RuleDigest: "rules", QueueReady: true}
			if err := manager.Install(context.Background(), server.Client(), command, baseline); !errors.Is(err, ErrRestartRequired) {
				t.Fatalf("install returned %v", err)
			}
			installed, err := os.ReadFile(current)
			if err != nil || string(installed) != string(newBinary) {
				t.Fatalf("new binary was not installed: %v %q", err, installed)
			}
			if test.mode == "confirm" {
				started := &Manager{StateDir: manager.StateDir, CurrentVersion: "2.0.0", PublicKey: signer.PublicKey(), ExecutablePath: current}
				if err := started.CheckStartup(); err != nil {
					t.Fatal(err)
				}
				if err := started.ObserveHealth(baseline, time.Now(), nil); err != nil {
					t.Fatal(err)
				}
				state := started.Status()
				if state == nil || state.Status != "awaiting_health" || state.Baseline == nil || state.Baseline.PotRevision != 1 {
					t.Fatalf("expected pending update with baseline, got %#v", state)
				}
				if _, err := os.Stat(state.BackupPath); err != nil {
					t.Fatalf("backup released during observation: %v", err)
				}
				if err := started.ObserveHealth(baseline, time.Now().Add(-ObservationWindow), nil); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(state.BackupPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("confirmed backup removal: %v", err)
				}
				if state := started.Status(); state == nil || state.Status != "healthy" || !state.BusinessReady {
					t.Fatalf("unexpected update state: %#v", state)
				}
				return
			}
			if test.mode == "deadline" {
				stalled := &Manager{StateDir: manager.StateDir, CurrentVersion: "2.0.0", PublicKey: signer.PublicKey(), ExecutablePath: current}
				state := stalled.Status()
				state.HealthDeadline = time.Now().Add(-time.Second)
				if err := stalled.saveState(*state); err != nil {
					t.Fatal(err)
				}
				if err := stalled.WaitForHealth(context.Background()); !errors.Is(err, ErrRollbackRequired) {
					t.Fatalf("health watchdog returned %v", err)
				}
			} else {
				failed := &Manager{StateDir: manager.StateDir, CurrentVersion: "1.0.0", PublicKey: signer.PublicKey(), ExecutablePath: current}
				if err := failed.CheckStartup(); !errors.Is(err, ErrRollbackRequired) {
					t.Fatalf("startup returned %v", err)
				}
			}
			restored, err := os.ReadFile(current)
			if err != nil || string(restored) != string(oldBinary) {
				t.Fatalf("old binary was not restored: %v %q", err, restored)
			}
		})
	}
}

func TestHealthBaselineRequiresFreshRulesQueueAndCompletePotSet(t *testing.T) {
	base := Health{PotRevision: 8, RunningPots: []string{"one", "two"}, RuleDigest: "rules", QueueReady: true}
	for _, tc := range []struct {
		name   string
		change func(*Health)
	}{
		{"missing snapshot", func(h *Health) { h.RunningPots = nil }},
		{"stale revision", func(h *Health) { h.PotRevision-- }},
		{"missing listener", func(h *Health) { h.RunningPots = []string{"one"} }},
		{"wrong listener", func(h *Health) { h.RunningPots = []string{"one", "other"} }},
		{"missing rules", func(h *Health) { h.RuleDigest = "" }},
		{"changed unverified rules", func(h *Health) { h.RuleDigest = "changed" }},
		{"queue failure", func(h *Health) { h.QueueReady = false }},
	} {
		check := base
		tc.change(&check)
		if err := check.Check(&base); err == nil {
			t.Errorf("%s passed readiness", tc.name)
		}
	}
	changed := Health{PotRevision: 9, RunningPots: []string{}, RuleDigest: "changed", RuleDigestVerified: true, QueueReady: true}
	if err := changed.Check(&base); err != nil {
		t.Fatalf("verified new targets were rejected: %v", err)
	}
	if err := changed.Check(nil); err != nil {
		t.Fatalf("legacy installer without baseline: %v", err)
	}
}

func TestLateObservationCannotCancelRollback(t *testing.T) {
	dir := t.TempDir()
	manager := &Manager{StateDir: dir, CurrentVersion: "2"}
	state := State{TaskID: "task", RolloutID: "rollout", TargetVersion: "2", PreviousVersion: "1",
		Status: "awaiting_health", HealthDeadline: time.Now().Add(-time.Second),
		BackupPath: filepath.Join(dir, "backup"), ExecutablePath: filepath.Join(dir, "agent"), LastError: "listener failed"}
	if err := os.WriteFile(state.BackupPath, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := manager.saveState(state); err != nil {
		t.Fatal(err)
	}
	healthy := Health{PotRevision: 1, RunningPots: []string{}, RuleDigest: "digest", QueueReady: true}
	done := make(chan error, 1)
	go func() { done <- manager.ObserveHealth(healthy, time.Now().Add(-ObservationWindow), nil) }()
	if err := manager.WaitForHealth(t.Context()); !errors.Is(err, ErrRollbackRequired) {
		t.Fatalf("deadline lost to confirmation: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := manager.Status(); got.Status != "rolling_back" || got.BusinessReady {
		t.Fatalf("late observation released update: %+v", got)
	}
}

func TestInterruptedRollbackCannotRestartForever(t *testing.T) {
	dir := t.TempDir()
	manager := &Manager{StateDir: dir, CurrentVersion: "2"}
	state := State{TaskID: "task", PreviousVersion: "1", TargetVersion: "2", Status: "rolling_back", RollbackAttempts: 1,
		BackupPath: filepath.Join(dir, "backup"), ExecutablePath: filepath.Join(dir, "agent")}
	if err := os.WriteFile(state.BackupPath, []byte("unexpected version"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := manager.saveState(state); err != nil {
		t.Fatal(err)
	}
	if err := manager.CheckStartup(); !errors.Is(err, ErrRollbackRequired) {
		t.Fatalf("did not resume interrupted rollback: %v", err)
	}
	if err := manager.CheckStartup(); err != nil {
		t.Fatal(err)
	}
	if got := manager.Status(); got.Status != "rollback_failed" || got.TaskID != "task" || got.RollbackAttempts != 2 {
		t.Fatalf("unbounded or unreported rollback: %+v", got)
	}
}

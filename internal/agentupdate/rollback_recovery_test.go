//go:build !windows

package agentupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The Unix restore path only copies and renames these inert fixture files.
func rollbackFixture(t *testing.T) (*Manager, State) {
	t.Helper()
	dir := t.TempDir()
	state := State{
		TaskID: "task", RolloutID: "wave", Attempt: 3, PreviousVersion: "1", TargetVersion: "2",
		ExecutablePath: filepath.Join(dir, "agent"), BackupPath: filepath.Join(dir, "previous"),
	}
	if err := os.WriteFile(state.ExecutablePath, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	return &Manager{StateDir: dir, CurrentVersion: state.TargetVersion}, state
}

func TestRollbackResumeRequiresDurableState(t *testing.T) {
	manager, state := rollbackFixture(t)
	state.Status, state.RollbackAttempts, state.LastError = "rolling_back", 1, "queue unavailable"
	if err := os.WriteFile(state.BackupPath, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.saveState(state); err != nil {
		t.Fatal(err)
	}

	// Simulate interruption before replacement, then a failed attempt to
	// persist the next rollback counter. A retry must still be available.
	blocker := manager.statePath() + ".tmp"
	if err := os.Mkdir(blocker, 0700); err != nil {
		t.Fatal(err)
	}
	if err := manager.CheckStartup(); err == nil || errors.Is(err, ErrRollbackRequired) {
		t.Fatalf("expected a state write failure, got %v", err)
	}
	if got := manager.Status(); got == nil || got.Status != "rolling_back" || got.RollbackAttempts != 1 {
		t.Fatal("failed state write consumed the final rollback attempt")
	}
	if data, err := os.ReadFile(state.ExecutablePath); err != nil || string(data) != "candidate" {
		t.Fatalf("executable changed before the attempt was recorded: %v", err)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := manager.CheckStartup(); !errors.Is(err, ErrRollbackRequired) {
		t.Fatalf("expected a restart after restore, got %v", err)
	}
	if data, err := os.ReadFile(state.ExecutablePath); err != nil || string(data) != "previous" {
		t.Fatalf("previous executable not restored: %v", err)
	}
	if got := manager.Status(); got == nil || got.Status != "rolling_back" || got.RollbackAttempts != 2 {
		t.Fatal("rollback must await startup of the previous version")
	}

	restored := &Manager{StateDir: manager.StateDir, CurrentVersion: state.PreviousVersion}
	for range 2 {
		if err := restored.CheckStartup(); err != nil {
			t.Fatal(err)
		}
		got := restored.Status()
		if got == nil || got.Status != "rolled_back" || got.BusinessReady || got.RollbackAttempts != 2 ||
			got.TaskID != state.TaskID || got.Attempt != state.Attempt || got.LastError != state.LastError {
			t.Fatal("restored startup lost or changed the rollback outcome")
		}
	}
}

func TestRollbackMissingBackupStopsRetries(t *testing.T) {
	manager, state := rollbackFixture(t)
	state.Status, state.BootAttempts = "awaiting_health", 3
	state.HealthDeadline = time.Now().Add(time.Hour)
	if err := manager.saveState(state); err != nil {
		t.Fatal(err)
	}
	if err := manager.CheckStartup(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("boot limit should trigger restore and report missing backup, got %v", err)
	}
	// A backup reappearing later must not silently restart a failed task.
	if err := os.WriteFile(state.BackupPath, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	restarted := &Manager{StateDir: manager.StateDir, CurrentVersion: state.TargetVersion}
	if err := restarted.CheckStartup(); err != nil {
		t.Fatal(err)
	}
	got := restarted.Status()
	if got == nil || got.Status != "rollback_failed" || got.RollbackAttempts != 1 ||
		got.BootAttempts != 4 || got.LastError == "" || got.BusinessReady {
		t.Fatal("missing backup must leave a persistent, terminal failure")
	}
	if data, err := os.ReadFile(state.ExecutablePath); err != nil || string(data) != "candidate" {
		t.Fatalf("failed rollback changed the running version: %v", err)
	}
}

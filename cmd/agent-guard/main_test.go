package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/response"
)

func TestRollbackPreservesAgentState(t *testing.T) {
	const original = `{
		"task_id":"task-123", "rollout_id":"rollout-456",
		"installed_at":"2026-12-12T01:02:03Z", "status":"awaiting_health",
		"future":{"counter":9007199254740993,"values":[true,null,"ok"]}
	}`
	path := filepath.Join(t.TempDir(), "update-state.json")
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	// A corrupt or missing health record must still allow rollback using the
	// snapshot read before the Agent started.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"rolling_back", "rolled_back", "rollback_failed"} {
		state.Status = status
		state.LastError = "agent exited during " + status
		if err := saveState(path, state); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var got, want map[string]json.RawMessage
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(original), &want); err != nil {
			t.Fatal(err)
		}
		want["status"], _ = json.Marshal(state.Status)
		want["last_error"], _ = json.Marshal(state.LastError)
		actual, _ := json.Marshal(got)
		expected, _ := json.Marshal(want)
		if string(actual) != string(expected) {
			t.Fatalf("saved %s, want %s", actual, expected)
		}
	}
}

func TestPendingUpdateRollbackRequiresSameAttemptAtGuardStart(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(dir, "bin", "honeynet-agent")
	statePath := filepath.Join(dir, "custom-state", "update-state.json")
	if err := os.MkdirAll(filepath.Dir(agent), 0700); err != nil {
		t.Fatal(err)
	}
	state := updateState{PreviousVersion: "1.0.0", TargetVersion: "2.0.0", ExecutablePath: agent, BackupPath: agent + ".old", Status: "awaiting_health"}
	if err := saveState(statePath, state); err != nil {
		t.Fatal(err)
	}
	if !rollbackCandidate(state, agent) {
		t.Fatal("unhealthy updated target should roll back")
	}
	if !pendingUpdateStillUnhealthy(state, state, agent, nil) {
		t.Fatal("same pending attempt should roll back regardless of child exit status")
	}
	interrupted := state
	interrupted.Status = "rolling_back"
	if !pendingUpdateStillUnhealthy(state, interrupted, agent, nil) || rollbackCandidate(interrupted, agent) {
		t.Fatal("only the guard started for the pending update may complete an interrupted rollback")
	}
	for _, status := range []string{"rolled_back", "rollback_failed", "unknown"} {
		terminal := state
		terminal.Status = status
		if pendingUpdateStillUnhealthy(state, terminal, agent, nil) {
			t.Fatalf("unexpected rollback for %s", status)
		}
	}
	healthy := state
	healthy.Status = "healthy"
	if err := saveState(statePath, healthy); err != nil {
		t.Fatal(err)
	}
	if pendingUpdateStillUnhealthy(state, healthy, agent, nil) {
		t.Fatal("healthy target crash must not roll back")
	}
	if pendingUpdateStillUnhealthy(updateState{}, state, agent, nil) {
		t.Fatal("ordinary first install without update state must not roll back")
	}
	next := interrupted
	next.Attempt++
	if pendingUpdateStillUnhealthy(state, next, agent, nil) {
		t.Fatal("same version in a later attempt must not be rolled back")
	}
	next = interrupted
	next.TaskID = "replacement"
	if pendingUpdateStillUnhealthy(state, next, agent, nil) {
		t.Fatal("a different task must not be rolled back")
	}
	next = state
	next.TargetVersion = "3.0.0"
	if pendingUpdateStillUnhealthy(state, next, agent, nil) {
		t.Fatal("a different pending update must not be rolled back with stale metadata")
	}
	if !pendingUpdateStillUnhealthy(state, updateState{}, agent, errors.New("corrupt state")) {
		t.Fatal("missing health confirmation for the same startup must fail closed")
	}
}

func TestGuardInterruptedRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux guard uses a POSIX executable fixture")
	}
	if dir := os.Getenv("HONEYPOT_GUARD_TEST_DIR"); dir != "" {
		os.Args = []string{"guard", filepath.Join(dir, "agent"), "--state-dir", dir}
		main()
		return
	}
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent")
	const script = "#!/bin/sh\nmv interrupted.json update-state.json\nexit 1\n"
	if err := os.WriteFile(agent, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent+".old", []byte("previous"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "update-state.json")
	state := updateState{TaskID: "test", Attempt: 1, PreviousVersion: "1", TargetVersion: "2",
		ExecutablePath: agent, BackupPath: agent + ".old", Status: "awaiting_health"}
	if err := saveState(path, state); err != nil {
		t.Fatal(err)
	}
	state.Status, state.LastError = "rolling_back", "address in use"
	if err := saveState(filepath.Join(dir, "interrupted.json"), state); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestGuardInterruptedRollback$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HONEYPOT_GUARD_TEST_DIR="+dir)
	var exit *exec.ExitError
	if output, err := cmd.CombinedOutput(); !errors.As(err, &exit) || exit.ExitCode() != 75 {
		t.Fatalf("guard exit: %v %s", err, output)
	}
	if data, err := os.ReadFile(agent); err != nil || string(data) != "previous" {
		t.Fatalf("restored executable: %q, %v", data, err)
	}
	got, err := loadState(path)
	if err != nil || got.Status != "rolled_back" || !strings.Contains(got.LastError, state.LastError) {
		t.Fatalf("rollback evidence: %+v, %v", got, err)
	}
}

func TestRestoreUsesAtomicSiblingReplacement(t *testing.T) {
	dir := t.TempDir()
	backup, target := filepath.Join(dir, "backup"), filepath.Join(dir, "honeynet-agent")
	if err := os.WriteFile(backup, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("bad-new"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := restore(backup, target); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "old" {
		t.Fatalf("restored=%q err=%v", data, err)
	}
}

func TestGuardRetainsBusinessFailureReason(t *testing.T) {
	reason := rollbackReason("pot demo: address in use", errors.New("health deadline"))
	if !strings.Contains(reason, "health deadline") || !strings.Contains(reason, "pot demo: address in use") {
		t.Fatal(reason)
	}
}

func TestDarkIPGuardCleanupStateDirPreservesRevisionAndClearsEntries(t *testing.T) {
	cleanupDarkIPState("")

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "darkip-leases.json")
	seed := darkip.Manifest{
		Revision: 11,
		Entries: []darkip.ManifestEntry{
			{
				LeaseID: "lease-clean-1",
				CIDR:    "198.51.100.55/32",
				Mode:    protocol.DarkIPModeL3Sinkhole,
				TableID: darkip.RouteTableID,
				ProtoID: darkip.RouteProtoID,
			},
		},
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	cleanupDarkIPState(dir)

	afterRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var after darkip.Manifest
	if err := json.Unmarshal(afterRaw, &after); err != nil {
		t.Fatal(err)
	}
	if after.Revision != 11 || len(after.Entries) != 0 {
		t.Fatalf("expected revision 11 with cleared entries after guard cleanup, got %+v", after)
	}
}

func TestResponseGuardCleanupStateDirPreservesRevisionAndClearsEntries(t *testing.T) {
	cleanupResponseState("")

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, response.ManifestFilename)
	seed := response.Manifest{
		Revision:       14,
		ProtectedCIDRs: []string{"192.0.2.1/32"},
		Entries: []response.ManifestEntry{{
			LeaseID:       "resp-clean-1",
			AttackerIP:    "198.51.100.77",
			Action:        protocol.ResponseActionRateLimit,
			RatePerSec:    10,
			Burst:         20,
			ExpiresAtUnix: 1700001800,
		}},
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	cleanupResponseState(dir)

	afterRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var after response.Manifest
	if err := json.Unmarshal(afterRaw, &after); err != nil {
		t.Fatal(err)
	}
	if after.Revision != 14 || len(after.Entries) != 0 {
		t.Fatalf("expected revision 14 with cleared response entries after guard cleanup, got %+v", after)
	}
}

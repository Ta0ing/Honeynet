// agent-guard is the stable Linux A/B launcher for Honeynet Agent. It is not
// replaced by an Agent rollout, so an invalid, non-executable or immediately
// crashing signed target cannot trap systemd in a restart loop. The guard
// restores the updater's verified local backup and records an auditable state
// before returning control to systemd.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

type updateState struct {
	TaskID          string    `json:"task_id"`
	RolloutID       string    `json:"rollout_id"`
	Attempt         int       `json:"attempt"`
	InstalledAt     time.Time `json:"installed_at"`
	PreviousVersion string    `json:"previous_version"`
	TargetVersion   string    `json:"target_version"`
	ExecutablePath  string    `json:"executable_path"`
	BackupPath      string    `json:"backup_path"`
	Status          string    `json:"status"`
	BootAttempts    int       `json:"boot_attempts"`
	HealthDeadline  time.Time `json:"health_deadline"`
	LastError       string    `json:"last_error,omitempty"`

	// The guard can outlive several Agent versions. Keep the whole record,
	// including task IDs and fields this launcher does not understand.
	original map[string]json.RawMessage
}

func main() {
	if len(os.Args) < 2 {
		fatal(errors.New("usage: honeynet-agent-guard AGENT [args...]"))
	}
	agent, err := filepath.Abs(os.Args[1])
	if err != nil {
		fatal(err)
	}
	stateDir := agentStateDir(os.Args[2:])
	// Flush any orphaned Dark-IP sinkhole routes, L2 claims, or active-response
	// firewall tables left behind by a prior SIGKILL or power loss before
	// launching the Agent.
	cleanupDarkIPState(stateDir)
	cleanupResponseState(stateDir)
	statePath := filepath.Join(stateDir, "update-state.json")
	initial, initialErr := loadState(statePath)
	state := initial
	pendingAtStart := initialErr == nil && rollbackCandidate(initial, agent)
	command := exec.Command(agent, os.Args[2:]...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	command.Env = os.Environ()
	err = command.Start()
	if err == nil {
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		stopSig := make(chan struct{})
		go func() {
			for {
				select {
				case sig := <-sigCh:
					if command.Process != nil {
						_ = command.Process.Signal(sig)
					}
				case <-stopSig:
					return
				}
			}
		}()
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		if pendingAtStart && !initial.HealthDeadline.IsZero() {
			delay := time.Until(initial.HealthDeadline)
			if delay < 0 {
				delay = 0
			}
			timer := time.NewTimer(delay)
			select {
			case err = <-done:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
				fresh, loadErr := loadState(statePath)
				if pendingUpdateStillUnhealthy(initial, fresh, agent, loadErr) {
					if loadErr == nil {
						state = fresh
					}
					_ = command.Process.Kill()
					err = fmt.Errorf("updated Agent missed health deadline")
					<-done
				} else {
					err = <-done
				}
			}
		} else {
			err = <-done
		}
		signal.Stop(sigCh)
		close(stopSig)
	}
	// Guarantee no Dark-IP routes, claimed addresses, or response tables remain active after exit.
	cleanupDarkIPState(stateDir)
	cleanupResponseState(stateDir)
	fresh, freshErr := loadState(statePath)
	if freshErr == nil {
		state = fresh
	}
	// An old Agent writes awaiting_health only while this guard invocation is
	// already running. That invocation must be allowed to exit so systemd can
	// start the newly installed target. Rollback is therefore legal only when
	// this guard invocation itself started for the same pending target.
	if pendingAtStart && pendingUpdateStillUnhealthy(initial, fresh, agent, freshErr) {
		if freshErr != nil {
			state = initial
		}
		state.Status = "rolling_back"
		state.LastError = rollbackReason(state.LastError, err)
		_ = saveState(statePath, state)
		if rollbackErr := restore(state.BackupPath, agent); rollbackErr != nil {
			state.Status = "rollback_failed"
			state.LastError += "; restore previous Agent: " + rollbackErr.Error()
			_ = saveState(statePath, state)
			fatal(fmt.Errorf("automatic Agent rollback failed: %w", rollbackErr))
		}
		state.Status = "rolled_back"
		_ = saveState(statePath, state)
		// Exit non-zero. systemd Restart=always starts the restored previous
		// binary, which reports rolled_back to Server on hello.ack.
		os.Exit(75)
	}
	if err == nil {
		return
	}
	if exit := new(exec.ExitError); errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				os.Exit(128 + int(status.Signal()))
			}
			os.Exit(status.ExitStatus())
		}
	}
	fatal(err)
}

func agentStateDir(args []string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "--state-dir" {
			return args[index+1]
		}
	}
	if value := os.Getenv("HONEYPOT_AGENT_STATE_DIR"); value != "" {
		return value
	}
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/Honeynet/state"
	}
	return "/var/lib/honeynet-agent"
}

func rollbackReason(reason string, exitErr error) string {
	message := "updated Agent exited before business readiness"
	if exitErr != nil {
		message += ": " + exitErr.Error()
	}
	if reason != "" {
		message += ": " + reason
	}
	return message
}

func rollbackCandidate(state updateState, agent string) bool {
	if state.Status != "awaiting_health" {
		return false
	}
	if current, err := filepath.Abs(state.ExecutablePath); err != nil || current != agent {
		return false
	}
	if state.BackupPath == "" || state.PreviousVersion == "" || state.TargetVersion == "" {
		return false
	}
	return true
}

func pendingUpdateStillUnhealthy(initial, fresh updateState, agent string, freshErr error) bool {
	if !rollbackCandidate(initial, agent) {
		return false
	}
	// Losing or corrupting the health record cannot be treated as confirmation.
	if freshErr != nil {
		return true
	}
	// Both timers can fire together. The Agent records rolling_back before
	// replacing the executable. After Wait it is safe to replay that copy.
	return (fresh.Status == "awaiting_health" || fresh.Status == "rolling_back") &&
		fresh.TaskID == initial.TaskID && fresh.RolloutID == initial.RolloutID &&
		(fresh.Attempt == 0 || fresh.Attempt == initial.Attempt) && fresh.InstalledAt.Equal(initial.InstalledAt) &&
		fresh.ExecutablePath == initial.ExecutablePath &&
		fresh.BackupPath == initial.BackupPath &&
		fresh.PreviousVersion == initial.PreviousVersion &&
		fresh.TargetVersion == initial.TargetVersion
}

func loadState(path string) (updateState, error) {
	var state updateState
	data, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state.original)
	return state, err
}

func (s updateState) rollbackRecord() any {
	if s.original == nil {
		return s
	}
	record := make(map[string]any, len(s.original)+1)
	for key, value := range s.original {
		record[key] = value
	}
	record["status"] = s.Status
	if s.LastError != "" {
		record["last_error"] = s.LastError
	} else {
		delete(record, "last_error")
	}
	return record
}

func saveState(path string, state updateState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state.rollbackRecord(), "", "  ")
	if err != nil {
		return err
	}
	temporary := path + ".guard.tmp"
	if err := os.WriteFile(temporary, data, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func restore(source, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	temporary := target + ".guard.rollback"
	output, err := os.OpenFile(temporary, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	if _, err = output.ReadFrom(input); err == nil {
		err = output.Sync()
	}
	if closeErr := output.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Chmod(temporary, 0755); err != nil {
		return err
	}
	return os.Rename(temporary, target)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

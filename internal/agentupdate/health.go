package agentupdate

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

const ObservationWindow = 30 * time.Second

// Health is a compact baseline taken only after a complete rules and targets
// snapshot and a successful local queue probe. Empty slices are meaningful.
type Health struct {
	PotRevision int64    `json:"pot_revision"`
	RunningPots []string `json:"running_pots"`
	RuleDigest  string   `json:"rule_digest"`
	QueueReady  bool     `json:"queue_ready"`
	// New gateways identify authorized rule changes even when deletion
	// decreases the largest revision. Older gateways do not send a digest.
	RuleDigestVerified bool `json:"-"`
}

func (h Health) Check(baseline *Health) error {
	switch {
	case h.RunningPots == nil:
		return errors.New("waiting for complete pot snapshot")
	case h.RuleDigest == "":
		return errors.New("waiting for detection rules")
	case !h.QueueReady:
		return errors.New("local event queue is not ready")
	case baseline == nil:
		// Updates installed by older Agents have no saved baseline. They
		// still need fresh rule, pot, queue and stability observations.
		return nil
	case h.PotRevision < baseline.PotRevision:
		return fmt.Errorf("pot revision %d predates upgrade baseline %d", h.PotRevision, baseline.PotRevision)
	case h.PotRevision == baseline.PotRevision && !slices.Equal(h.RunningPots, baseline.RunningPots):
		return errors.New("running pots do not match the upgrade baseline")
	case h.RuleDigest != baseline.RuleDigest && !h.RuleDigestVerified:
		return errors.New("detection rules changed without an authoritative digest")
	}
	return nil
}

// Report omits the local executable paths, backup and baseline from the wire.
type Report struct {
	TaskID          string `json:"task_id"`
	RolloutID       string `json:"rollout_id"`
	Attempt         int    `json:"attempt,omitempty"`
	TargetVersion   string `json:"target_version"`
	PreviousVersion string `json:"previous_version"`
	Status          string `json:"status"`
	LastError       string `json:"last_error,omitempty"`
	BusinessReady   bool   `json:"business_ready"`
	PotRevision     int64  `json:"pot_revision,omitempty"`
	RuleDigest      string `json:"rule_digest,omitempty"`
}

func (s *State) Report() *Report {
	if s == nil {
		return nil
	}
	return &Report{
		TaskID: s.TaskID, RolloutID: s.RolloutID, Attempt: s.Attempt, TargetVersion: s.TargetVersion,
		PreviousVersion: s.PreviousVersion, Status: s.Status, LastError: s.LastError, BusinessReady: s.BusinessReady,
		PotRevision: s.PotRevision, RuleDigest: s.RuleDigest,
	}
}

// ObserveHealth is called on acknowledged heartbeats. The observation window
// belongs to one connection and restarts on reconnect or configuration changes.
// The state lock serializes final confirmation with the rollback watchdog.
func (m *Manager) ObserveHealth(health Health, since time.Time, checkErr error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.loadState()
	if err != nil {
		return err
	}
	now := time.Now()
	if state.Status != "awaiting_health" || state.TargetVersion != m.CurrentVersion || !now.Before(state.HealthDeadline) {
		return nil
	}
	if checkErr == nil {
		checkErr = health.Check(state.Baseline)
	}
	if checkErr != nil || since.IsZero() || now.Sub(since) < ObservationWindow {
		message := "waiting for stable business readiness"
		if checkErr != nil {
			message = checkErr.Error()
		}
		if state.LastError == message {
			return nil
		}
		state.LastError = message
		return m.saveState(state)
	}
	state.Status = "healthy"
	state.BusinessReady = true
	state.PotRevision, state.RuleDigest = health.PotRevision, health.RuleDigest
	state.LastError = ""
	if err := m.saveState(state); err != nil {
		return err
	}
	_ = os.Remove(state.BackupPath)
	return nil
}

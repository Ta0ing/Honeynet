package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/detection"
)

// Readiness belongs to a single authenticated control connection. No cached
// matcher, listener or successful observation survives a reconnect as proof.
type upgradeReadiness struct {
	mu        sync.Mutex
	connected bool
	health    agentupdate.Health
	rulesErr  error
	potsErr   error
	since     time.Time

	// A task targeting the already running version needs fresh evidence too.
	// Observe it in memory without touching the install or rollback record.
	verify *versionCheck
}

type versionCheck struct {
	agentupdate.Report
	deadline time.Time
}

// Only the task identity and original deadline carry over. The old socket's
// heartbeat goroutine retains its own copy and cannot claim the new session.
func (s *wsSession) resumeCheck(check *versionCheck) {
	if check == nil {
		return
	}
	r := &s.readiness
	r.mu.Lock()
	defer r.mu.Unlock()
	copy := *check
	r.verify, r.since = &copy, time.Time{}
}

func (r *upgradeReadiness) potsApplied(revision int64, targets []protocol.PotTarget, results []protocol.PotResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	running, err := requiredPots(targets, results)
	// Reapplying the same revision may have restarted a failed listener.
	r.since = time.Time{}
	r.health.RunningPots, r.health.PotRevision, r.potsErr = running, revision, err
}

func requiredPots(targets []protocol.PotTarget, results []protocol.PotResult) ([]string, error) {
	if targets == nil {
		return nil, errors.New("missing pot snapshot")
	}
	desired := make(map[string]string, len(targets))
	running := make([]string, 0, len(targets))
	for _, target := range targets {
		if target.ID == "" || desired[target.ID] != "" || (target.DesiredStatus != "running" && target.DesiredStatus != "stopped") {
			return nil, fmt.Errorf("invalid pot target %q", target.ID)
		}
		desired[target.ID] = target.DesiredStatus
		if target.DesiredStatus == "running" {
			running = append(running, target.ID)
		}
	}
	for _, result := range results {
		if !result.Success || result.Error != "" || result.Status == "" || result.Status != desired[result.PotID] {
			return nil, fmt.Errorf("pot %s: expected %s, got %s (%s)", result.PotID, desired[result.PotID], result.Status, result.Error)
		}
		delete(desired, result.PotID)
	}
	for id := range desired {
		return nil, fmt.Errorf("missing result for pot %s", id)
	}
	slices.Sort(running)
	return running, nil
}

func (c *Client) applyRules(session *wsSession, envelope wsEnvelope) error {
	var payload struct {
		Revision int64            `json:"revision"`
		Rules    []detection.Rule `json:"rules"`
		Digest   string           `json:"digest"`
	}
	err := json.Unmarshal(envelope.Payload, &payload)
	digest := detection.Digest(payload.Rules)
	if err == nil && (payload.Rules == nil || payload.Digest != "" && payload.Digest != digest) {
		err = errors.New("missing or inconsistent detection rule snapshot")
	}
	var matcher *detection.Matcher
	if err == nil {
		matcher, err = detection.Compile(payload.Rules)
	}
	if err == nil {
		c.rulesMu.Lock()
		c.matcher, c.ruleRevision = matcher, payload.Revision
		c.rulesMu.Unlock()
	}
	r := &session.readiness
	r.mu.Lock()
	if err != nil || digest != r.health.RuleDigest {
		r.since = time.Time{}
	}
	r.health.RuleDigest, r.health.RuleDigestVerified, r.rulesErr = digest, payload.Digest == digest, err
	r.mu.Unlock()
	result := map[string]any{"ref_id": envelope.ID, "operation": "rules", "success": err == nil, "revision": payload.Revision, "rule_count": len(payload.Rules)}
	if err != nil {
		result["error"] = err.Error()
	} else {
		result["digest"] = digest
	}
	return session.write("result", result)
}

// checkServices is called with r.mu held. An empty current runtime only counts
// as ready after an explicit complete snapshot with no running targets.
// edge_lite nodes deliberately disable local pots and are exempt from pot checks.
func (r *upgradeReadiness) checkServices(c *Client) error {
	switch {
	case !r.connected:
		return errors.New("waiting for control handshake")
	case r.rulesErr != nil:
		return fmt.Errorf("apply detection rules: %w", r.rulesErr)
	case r.health.RuleDigest == "":
		return errors.New("waiting for detection rules")
	case c.effectiveRole() == protocol.AgentRoleEdgeLite || c.runtime == nil:
		return nil
	case r.potsErr != nil:
		return r.potsErr
	case r.health.RunningPots == nil:
		return errors.New("waiting for complete pot snapshot")
	case !c.runtime.Ready():
		return errors.New("pot listeners are not ready")
	}
	return nil
}

func (r *upgradeReadiness) probe(c *Client, baseline *agentupdate.Health) error {
	if err := r.checkServices(c); err != nil {
		return err
	}
	if c.runtime != nil && c.effectiveRole() != protocol.AgentRoleEdgeLite {
		statuses := c.runtime.Statuses()
		running := make([]string, 0, len(statuses))
		for _, item := range statuses {
			if item["status"] != "running" {
				return fmt.Errorf("pot %s is %s", item["id"], item["status"])
			}
			running = append(running, item["id"])
		}
		slices.Sort(running)
		if !slices.Equal(running, r.health.RunningPots) {
			return errors.New("active listeners differ from running pot targets")
		}
	}
	err := c.queue.CheckReady()
	r.health.QueueReady = err == nil
	if err != nil {
		return fmt.Errorf("local event queue: %w", err)
	}
	return r.health.Check(baseline)
}

func (c *Client) beginUpgrade(ctx context.Context, session *wsSession, command agentupdate.Command) error {
	r := &session.readiness
	r.mu.Lock()
	err := r.probe(c, nil)
	baseline := r.health
	r.mu.Unlock()
	if err != nil {
		return fmt.Errorf("upgrade baseline: %w", err)
	}
	err = c.updater.Install(ctx, c.httpClient(), command, baseline)
	if !errors.Is(err, agentupdate.ErrAlreadyRunning) {
		return err
	}
	if pending := c.pendingCheck; pending != nil && pending.TaskID == command.TaskID && pending.RolloutID == command.RolloutID {
		if command.Attempt < pending.Attempt {
			return errors.New("stale upgrade verification attempt")
		}
		if command.Attempt == pending.Attempt {
			session.requestHeartbeat()
			return nil
		}
	}
	c.pendingCheck = &versionCheck{
		Report: agentupdate.Report{TaskID: command.TaskID, RolloutID: command.RolloutID, Attempt: command.Attempt,
			PreviousVersion: c.version, TargetVersion: c.version, Status: "awaiting_health"},
		deadline: time.Now().Add(2 * time.Minute),
	}
	session.resumeCheck(c.pendingCheck)
	session.requestHeartbeat()
	return nil
}

// Each observation requires a fresh heartbeat round trip. A silent half-open
// socket cannot release the backup even if local listeners still look healthy.
func (c *Client) observeUpgrade(session *wsSession) {
	r := &session.readiness
	r.mu.Lock()
	defer r.mu.Unlock()
	var baseline *agentupdate.Health
	if r.verify == nil {
		state := c.updater.Status()
		if state == nil || state.Status != "awaiting_health" {
			return
		}
		baseline = state.Baseline
	} else if r.verify.Status != "awaiting_health" {
		return
	}
	err := r.probe(c, baseline)
	now := time.Now()
	if err != nil {
		r.since = time.Time{}
	} else if r.since.IsZero() {
		r.since = now
		// Surface current service health while the separate stability
		// window still holds the rollout and backup.
		session.requestHeartbeat()
	}
	if r.verify != nil {
		if err != nil {
			r.verify.LastError = err.Error()
		} else {
			r.verify.LastError = "waiting for stable business readiness"
		}
		if !now.Before(r.verify.deadline) {
			r.verify.Status = "failed"
			r.verify.LastError = "business readiness deadline exceeded: " + r.verify.LastError
			session.requestHeartbeat()
		} else if !r.since.IsZero() && now.Sub(r.since) >= agentupdate.ObservationWindow {
			r.verify.Status, r.verify.LastError, r.verify.BusinessReady = "healthy", "", true
			r.verify.PotRevision, r.verify.RuleDigest = r.health.PotRevision, r.health.RuleDigest
			session.requestHeartbeat()
		}
		return
	}
	if err := c.updater.ObserveHealth(r.health, r.since, err); err != nil {
		log.Printf("record Agent update health: %v", err)
	} else if state := c.updater.Status(); state != nil && state.Status == "healthy" {
		session.requestHeartbeat()
	}
}

func (c *Client) checkReadiness(session *wsSession) (bool, *agentupdate.Report) {
	return c.readinessReport(session, true)
}

// A diagnostic read must not reset the stability window.
func (c *Client) readinessReport(session *wsSession, recordFailure bool) (bool, *agentupdate.Report) {
	r := &session.readiness
	r.mu.Lock()
	defer r.mu.Unlock()
	report := c.updater.Status().Report()
	if r.verify != nil {
		copy := r.verify.Report
		report = &copy
	}
	healthy := r.checkServices(c) == nil
	if recordFailure && !healthy {
		r.since = time.Time{}
	}
	if report != nil {
		switch report.Status {
		case "awaiting_health":
			healthy = healthy && !r.since.IsZero()
		case "rolling_back", "rollback_failed":
			healthy = false
		}
		report.BusinessReady = report.BusinessReady && healthy &&
			report.PotRevision == r.health.PotRevision && report.RuleDigest == r.health.RuleDigest
	}
	return healthy, report
}

func (c *Client) acceptHeartbeat(s *wsSession, payload json.RawMessage) bool {
	var ack struct {
		RefID string `json:"ref_id"`
	}
	if json.Unmarshal(payload, &ack) != nil || ack.RefID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ack.RefID != s.heartbeatID {
		return false
	}
	report, pending := s.heartbeatReport, c.pendingCheck
	if pending != nil && report != nil && report.TaskID == pending.TaskID &&
		report.RolloutID == pending.RolloutID && report.Attempt == pending.Attempt &&
		(report.BusinessReady || report.Status == "failed") {
		c.pendingCheck = nil
	}
	s.heartbeatID, s.heartbeatReport = "", nil
	return true
}

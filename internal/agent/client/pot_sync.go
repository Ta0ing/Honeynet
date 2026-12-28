package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func (c *Client) applyPotCommand(ctx context.Context, session *wsSession, envelope wsEnvelope) error {
	var cmd protocol.PotApply
	if err := json.Unmarshal(envelope.Payload, &cmd); err != nil || envelope.ID == "" {
		// An uncorrelatable command cannot confirm or replace the previous
		// snapshot. Reconnect for a complete one and restart observation.
		return errors.New("invalid pot command envelope")
	}
	if c.runtime == nil {
		receipt := protocol.PotReceipt{
			Operation: "pot", RefID: envelope.ID, NodeID: c.cfg.NodeID, Revision: cmd.Revision,
			Results: []protocol.PotResult{}, Error: "edge_lite forbids local pots",
		}
		return session.write("result", receipt)
	}
	// Older servers sent a timestamp rather than a node-scoped revision.
	legacy := cmd.NodeID == ""
	if legacy {
		cmd.Revision = 0
	}
	receipt := c.reconcilePots(ctx, session, envelope.ID, cmd)
	if !legacy {
		return session.write("result", receipt)
	}
	for _, result := range receipt.Results {
		if err := session.write("result", struct {
			RefID string `json:"ref_id"`
			protocol.PotResult
		}{envelope.ID, result}); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) reconcilePots(ctx context.Context, session *wsSession, ref string, cmd protocol.PotApply) protocol.PotReceipt {
	c.potMu.Lock()
	defer c.potMu.Unlock()
	receipt := protocol.PotReceipt{
		Operation: "pot", RefID: ref, NodeID: c.cfg.NodeID, Revision: cmd.Revision,
		Results: []protocol.PotResult{},
	}
	// Sorting for the revision digest and resolving the wire service must
	// not mutate the snapshot held by a caller that retries this command.
	cmd.Pots = slices.Clone(cmd.Pots)
	if err := c.acceptPots(cmd); err != nil {
		receipt.Error = err.Error()
		if cmd.NodeID == c.cfg.NodeID && cmd.Revision >= session.potRevision {
			session.readiness.potsApplied(cmd.Revision, nil, nil)
		}
		return receipt
	}
	for i, pot := range cmd.Pots {
		cmd.Pots[i] = pot.LocalTarget()
	}
	applyTargets := make([]protocol.PotTarget, 0, len(cmd.Pots))
	bundleErrors := make([]protocol.PotResult, 0)
	for _, pot := range cmd.Pots {
		if pot.DesiredStatus == "running" {
			if rawSHA, ok := pot.Config["web_bundle_sha256"].(string); ok && strings.TrimSpace(rawSHA) != "" {
				bundleDir, err := c.ensureWebBundle(ctx, rawSHA)
				if err != nil {
					bundleErrors = append(bundleErrors, protocol.PotResult{
						PotID: pot.ID, Status: "error", Success: false,
						Error: "web bundle sync: " + err.Error(),
					})
					continue
				}
				clonedCfg := make(map[string]any, len(pot.Config)+2)
				for k, v := range pot.Config {
					clonedCfg[k] = v
				}
				clonedCfg["web_bundle_dir"] = bundleDir
				clonedCfg["web_bundle_sha256"] = strings.ToLower(strings.TrimSpace(rawSHA))
				pot.Config = clonedCfg
			}
		}
		applyTargets = append(applyTargets, pot)
	}
	results := c.runtime.Apply(ctx, applyTargets)
	if len(bundleErrors) > 0 {
		c.runtime.MarkApplyFailed()
		seen := make(map[string]int, len(results))
		for i, res := range results {
			seen[res.PotID] = i
		}
		for _, bErr := range bundleErrors {
			if idx, exists := seen[bErr.PotID]; exists {
				results[idx].Status = "error"
				results[idx].Success = false
				if results[idx].Error == "" {
					results[idx].Error = bErr.Error
				} else {
					results[idx].Error += "; " + bErr.Error
				}
				continue
			}
			seen[bErr.PotID] = len(results)
			results = append(results, bErr)
		}
	}
	receipt.Results = results
	session.potRevision, session.potRefID = cmd.Revision, ref
	session.readiness.potsApplied(cmd.Revision, cmd.Pots, receipt.Results)
	for _, result := range receipt.Results {
		if !result.Success {
			receipt.Error = result.Error
			return receipt
		}
	}
	receipt.Success = true
	return receipt
}

func (c *Client) acceptPots(cmd protocol.PotApply) error {
	if cmd.NodeID != "" && (cmd.NodeID != c.cfg.NodeID || cmd.Revision <= 0) {
		return errors.New("invalid pot node or revision")
	}
	// A missing or null array is not a request to delete every listener.
	if cmd.Pots == nil {
		return errors.New("missing pot snapshot")
	}
	slices.SortFunc(cmd.Pots, func(a, b protocol.PotTarget) int { return strings.Compare(a.ID, b.ID) })
	for i, target := range cmd.Pots {
		if strings.TrimSpace(target.ID) == "" || i > 0 && cmd.Pots[i-1].ID == target.ID {
			return errors.New("missing or duplicate pot id")
		}
		if target.DesiredStatus != "running" && target.DesiredStatus != "stopped" ||
			target.Service == "" || target.Port < 1 || target.Port > 65535 {
			return errors.New("invalid pot target")
		}
	}
	data, err := json.Marshal(cmd.Pots)
	if err != nil {
		return err
	}
	return c.cfg.AcceptPotRevision(cmd.Revision, sha256.Sum256(data))
}

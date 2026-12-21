package client

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type darkIPApplyWire struct {
	protocol.DarkIPApply
	CatchAllPorts         bool   `json:"catch_all_ports,omitempty"`
	CatchAllBanner        string `json:"catch_all_banner,omitempty"`
	CatchAllFallbackPorts []int  `json:"catch_all_fallback_ports,omitempty"`
	CatchAllExcludedPorts []int  `json:"catch_all_excluded_ports,omitempty"`
}

func (c *Client) applyDarkIPCommand(ctx context.Context, session *wsSession, envelope wsEnvelope) error {
	var wire darkIPApplyWire
	if err := json.Unmarshal(envelope.Payload, &wire); err != nil || envelope.ID == "" {
		return errors.New("invalid dark-IP command envelope")
	}
	catchAll := darkip.CatchAllConfig{
		Enabled:       wire.CatchAllPorts,
		Banner:        wire.CatchAllBanner,
		FallbackPorts: wire.CatchAllFallbackPorts,
		ExcludedPorts: wire.CatchAllExcludedPorts,
	}
	receipt := c.darkip.ApplyWithCatchAll(ctx, wire.DarkIPApply, envelope.ID, catchAll)
	return session.write("result", receipt)
}

func (c *Client) handleAsyncDarkIPYield(receipt protocol.DarkIPReceipt) {
	c.sessionMu.RLock()
	session := c.activeSession
	c.sessionMu.RUnlock()
	if session == nil {
		return
	}
	_ = session.write("result", receipt)
	session.requestHeartbeat()
}

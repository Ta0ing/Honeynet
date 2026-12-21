package client

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func (c *Client) applyDarkIPCommand(ctx context.Context, session *wsSession, envelope wsEnvelope) error {
	var cmd protocol.DarkIPApply
	if err := json.Unmarshal(envelope.Payload, &cmd); err != nil || envelope.ID == "" {
		return errors.New("invalid dark-IP command envelope")
	}
	receipt := c.darkip.Apply(ctx, cmd, envelope.ID)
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

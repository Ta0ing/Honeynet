package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/response"
)

func controlPortFromAgentURL(agentURL string) uint16 {
	parsed, err := url.Parse(agentURL)
	if err != nil {
		return response.DefaultControlPort
	}
	if p := parsed.Port(); p != "" {
		if port, err := strconv.Atoi(p); err == nil && port > 0 && port <= 65535 {
			return uint16(port)
		}
	}
	return response.DefaultControlPort
}

func (c *Client) applyResponseCommand(ctx context.Context, session *wsSession, envelope wsEnvelope) error {
	var cmd protocol.ResponseApply
	if err := json.Unmarshal(envelope.Payload, &cmd); err != nil || envelope.ID == "" {
		return errors.New("invalid response command envelope")
	}
	if c.response == nil {
		return session.write(protocol.ResponseReceiptType, protocol.ResponseReceipt{
			NodeID:          c.cfg.NodeID,
			AppliedRevision: cmd.Revision,
			ActiveLeaseIDs:  []string{},
			Status:          protocol.ResponseStatusError,
			Error:           "response manager unavailable",
		})
	}
	receipt := c.response.Apply(ctx, cmd)
	return session.write(protocol.ResponseReceiptType, receipt)
}

func (c *Client) handleAsyncResponseReceipt(receipt protocol.ResponseReceipt) {
	c.sessionMu.RLock()
	session := c.activeSession
	c.sessionMu.RUnlock()
	if session == nil {
		return
	}
	_ = session.write(protocol.ResponseReceiptType, receipt)
	session.requestHeartbeat()
}

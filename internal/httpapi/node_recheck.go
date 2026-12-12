package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

var (
	errCheckUnsupported = errors.New("agent does not support observation")
	errCheckBusy        = errors.New("node recheck in progress or cooling down")
	errCheckFailed      = errors.New("node observation unavailable")
)

// One outstanding read per live session. A normal timer heartbeat, a stale
// command reply and a replacement session must never satisfy this request.
type nodeCheck struct {
	ctx  context.Context
	ref  string
	done chan *nodeView
}

// Caller holds the gateway registry lock. The channel has exactly one writer.
func (client *agentConnection) finishCheck(view *nodeView) {
	if pending := client.check; pending != nil {
		client.check = nil
		pending.done <- view
	}
}

func (g *AgentGateway) startCheck(id string, check *nodeCheck) (*agentConnection, error) {
	if g == nil {
		return nil, errNodeOffline
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	client := g.connections[id]
	switch {
	case check.ctx.Err() != nil:
		return nil, check.ctx.Err()
	case client == nil || client.generation != g.generations[id] || !client.bootstrapDone:
		return nil, errNodeOffline
	case !client.canObserve:
		return nil, errCheckUnsupported
	case client.check != nil || time.Since(client.lastCheck) < 10*time.Second:
		return nil, errCheckBusy
	}
	client.check, client.lastCheck = check, time.Now()
	return client, nil
}

func (g *AgentGateway) completeCheck(client *agentConnection, check *nodeCheck, view *nodeView) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if client.check == check {
		client.finishCheck(view)
	}
}

func (g *AgentGateway) observe(ctx context.Context, id string) (nodeView, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	check := &nodeCheck{ctx: ctx, ref: uuid.NewString(), done: make(chan *nodeView, 1)}
	client, err := g.startCheck(id, check)
	if err != nil {
		return nodeView{}, err
	}
	// Never hold a node or registry lock across a slow socket. Check the
	// deadline again after waiting for other writes on this exact session.
	go func() {
		if client.writeContext(ctx, check.ref, protocol.ObservationCommand, struct{}{}) != nil {
			g.completeCheck(client, check, nil)
		}
	}()
	select {
	case <-ctx.Done():
		g.completeCheck(client, check, nil)
		return nodeView{}, ctx.Err()
	case view := <-check.done:
		if ctx.Err() != nil {
			return nodeView{}, ctx.Err()
		}
		if view == nil || view.Health.ObservedAt == nil {
			return nodeView{}, errCheckFailed
		}
		return *view, nil
	}
}

// receive holds the per-node lock. Ignore unsolicited and late replies, and
// use only the health fields, never the normal reconciliation/upgrade path.
func (g *AgentGateway) handleObservation(client *agentConnection, message AgentEnvelope) {
	var payload observationPayload
	if json.Unmarshal(message.Payload, &payload) != nil {
		return
	}
	g.mu.RLock()
	check := client.check
	g.mu.RUnlock()
	if check == nil || payload.ObservationRef != check.ref || check.ctx.Err() != nil {
		return
	}
	db := g.db.WithContext(check.ctx)
	var node store.Node
	if db.First(&node, "id = ?", client.nodeID).Error != nil {
		g.completeCheck(client, check, nil)
		return
	}
	verified := payload.Pots != nil && client.matchesPotReceipt(node, payload.PotRevision, payload.PotRefID)
	if verified {
		drift, _ := client.pots.compare(payload.Pots)
		verified = !drift
	}
	view, _ := g.recordObservation(db, client, node, time.Now(), payload, verified, map[string]any{})
	if view != nil {
		g.console.Broadcast("node.status", view.statusMessage())
	}
	g.completeCheck(client, check, view)
}

func (a *API) recheckNode(c *gin.Context) {
	id := c.Param("id")
	ctx, cancel := context.WithTimeout(c.Request.Context(), 6*time.Second)
	defer cancel()
	view, err := a.agents.observe(ctx, id)
	switch err {
	case nil:
		setAuditChange(c, "node_observation", id, nil, gin.H{"state": view.Health.State, "reason": view.Health.Reason})
		ok(c, view.statusMessage())
	case errNodeOffline:
		fail(c, http.StatusConflict, "NODE_OFFLINE", "节点尚未连接，请稍后复核")
	case errCheckUnsupported:
		fail(c, http.StatusConflict, "RECHECK_UNSUPPORTED", "该版本暂不支持实时复核，请等待定时心跳")
	case errCheckBusy:
		c.Header("Retry-After", "10")
		fail(c, http.StatusTooManyRequests, "RECHECK_BUSY", "复核间隔为 10 秒，请稍后再试")
	case context.DeadlineExceeded, context.Canceled:
		fail(c, http.StatusGatewayTimeout, "RECHECK_TIMEOUT", "未收到本次复核的观测结果，请稍后再试")
	default:
		fail(c, http.StatusServiceUnavailable, "RECHECK_FAILED", "无法确认最新观测，请检查连接后重试")
	}
}

package httpapi

import (
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// All fields belong to one socket and are protected by the node lock.
type potDelivery struct {
	revision    int64
	refID       string
	desired     map[string]string
	received    bool
	unsupported map[string]bool // Only for complete receipts with no retryable failures.
	resend      bool
	backoff     time.Duration
	retryAt     time.Time
}

type potObservation struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

func (g *AgentGateway) SendPotApply(nodeID string) error {
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil || client.handshaking {
		if client == nil {
			g.enqueueRemoteCommand(nodeID, "pot.apply", 0)
		}
		return nil // The initial sync reads the latest committed target.
	}
	return g.sendPotApplyLocked(client)
}

// Serialize from the snapshot read through the write. A queued notification
// can coalesce with a newer edit on the same node.
func (g *AgentGateway) sendPotApplyLocked(client *agentConnection) error {
	nodeID := client.nodeID
	if client.isEdgeLite {
		// edge_lite nodes hard-disable all pot runtimes; clear initial pending sync state.
		var node store.Node
		if g.db != nil && g.db.Select("id", "pot_revision").First(&node, "id = ?", nodeID).Error == nil {
			_ = g.db.Model(&store.Node{}).Where("id = ?", nodeID).Updates(map[string]any{
				"pot_sync_status":      "synced",
				"pot_applied_revision": node.PotRevision,
				"pot_sync_error":       "",
			}).Error
		}
		g.mu.Lock()
		client.bootstrapDone = true
		g.mu.Unlock()
		return nil
	}
	delivery := &client.pots
	var command protocol.PotApply
	err := g.db.Transaction(func(tx *gorm.DB) error {
		var node store.Node
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "pot_revision").
			First(&node, "id = ?", nodeID).Error; err != nil {
			return err
		}
		if node.PotRevision == delivery.revision && !delivery.resend {
			return nil
		}
		var pots []store.PotInstance
		if err := tx.Preload("Template").Where("node_id = ?", nodeID).Order("created_at, id").Find(&pots).Error; err != nil {
			return err
		}
		command = protocol.PotApply{NodeID: nodeID, Revision: node.PotRevision, Pots: make([]protocol.PotTarget, 0, len(pots))}
		for _, pot := range pots {
			if pot.TemplateID != nil && pot.Template == nil {
				return errors.New("pot template missing from snapshot")
			}
			wireTarget := potProtocolTarget(pot).WireTarget()
			injectWireTractionConfigWithDecrypt(tx, pot, &wireTarget, g.decryptTractionConfig)
			command.Pots = append(command.Pots, wireTarget)
		}
		return nil
	})
	if err != nil || command.Pots == nil {
		return err
	}
	if command.Revision != delivery.revision {
		*delivery = potDelivery{revision: command.Revision, desired: make(map[string]string, len(command.Pots))}
		for _, pot := range command.Pots {
			delivery.desired[pot.ID] = pot.DesiredStatus
		}
	}
	delivery.received, delivery.resend = false, false
	delivery.backoff = min(4*time.Minute, max(15*time.Second, 2*delivery.backoff))
	delivery.refID = uuid.NewString()
	err = client.writeWithID(delivery.refID, "cmd.pot.apply", command)
	delivery.retryAt = time.Now().Add(delivery.backoff)
	if err != nil {
		delivery.refID = ""
		return err
	}
	g.mu.Lock()
	client.bootstrapDone = true
	g.mu.Unlock()
	return nil
}

func (client *agentConnection) matchesPotReceipt(node store.Node, revision int64, refID string) bool {
	d := &client.pots
	return client.supportsPotReceipt && d.received && len(d.unsupported) == 0 && refID != "" && refID == d.refID &&
		revision == d.revision && revision == node.PotRevision && node.PotSyncStatus == "synced" && node.PotAppliedRevision == revision
}

// A heartbeat can request reconciliation, never acknowledge a command. In
// particular an old heartbeat cannot undo a newer receipt or clear an error.
func (g *AgentGateway) checkPotHeartbeat(client *agentConnection, node store.Node, revision int64, refID string, pots []potObservation) (resend, verified bool) {
	if client.isEdgeLite {
		return false, true
	}
	d := &client.pots
	if node.ID == "" {
		return false, false
	}
	if node.PotRevision != d.revision {
		return true, false
	}
	blocked := d.received && len(d.unsupported) != 0
	if blocked && (revision != d.revision || refID != d.refID) {
		return false, false
	}
	current := client.matchesPotReceipt(node, revision, refID)
	legacy := !client.supportsPotReceipt && revision == 0 && refID == ""
	if current || blocked || legacy && d.refID != "" {
		drift, changed := d.compare(pots)
		if !drift {
			// A missing observation cannot prove even an empty runtime.
			return false, current && pots != nil
		}
		if current {
			g.savePotResults(client, changed, "pending", "")
		} else if blocked {
			// Keep the node error and require a fresh receipt after drift.
			d.unsupported = nil
			g.savePotResults(client, changed, "", "")
		}
	}
	if time.Now().Before(d.retryAt) {
		return false, false
	}
	d.resend = true
	return true, false
}

// Heartbeats enumerate live listeners only. Absence is expected for stopped
// targets, but for a desired listener it leaves the observed state unknown.
func (d *potDelivery) compare(pots []potObservation) (bool, []protocol.PotResult) {
	observed := make(map[string]potObservation, len(pots))
	drift := false
	for _, pot := range pots {
		if _, exists := d.desired[pot.ID]; !exists || observed[pot.ID].ID != "" {
			drift = true
			continue
		}
		observed[pot.ID] = pot
	}
	var changed []protocol.PotResult
	for id, want := range d.desired {
		if d.unsupported[id] {
			continue
		}
		actual, present := observed[id]
		if !present && want == "stopped" || present && actual.Status == want && actual.Error == "" {
			continue
		}
		status := actual.Status
		switch status {
		case "running", "stopped", "error", "unsupported":
		default:
			status = "pending"
		}
		changed = append(changed, protocol.PotResult{PotID: id, Status: status, Error: actual.Error})
	}
	return drift || len(changed) != 0, changed
}

func (g *AgentGateway) acceptPotReceipt(client *agentConnection, r protocol.PotReceipt) {
	d := &client.pots
	if r.NodeID != client.nodeID || r.Revision != d.revision || r.RefID == "" || r.RefID != d.refID || d.received {
		return
	}
	client.supportsPotReceipt = true
	if r.Success && (r.Results == nil || len(r.Results) != len(d.desired)) {
		return
	}
	seen := make(map[string]bool, len(r.Results))
	results := make([]protocol.PotResult, 0, len(r.Results))
	message := r.Error
	unsupported := make(map[string]bool)
	retry := false
	for _, item := range r.Results {
		if item.PotID == "" || seen[item.PotID] {
			return
		}
		seen[item.PotID] = true
		want, exists := d.desired[item.PotID]
		// A failed stop can still block a snapshot after the instance was deleted.
		if !exists && (r.Success || item.Success) {
			return
		}
		if !item.Success || item.Error != "" || item.Status != want {
			if item.Error == "" {
				item.Error = "实例状态与目标不符"
			}
			if message == "" {
				message = item.Error
			}
			if want == "running" && item.Status == "unsupported" {
				unsupported[item.PotID] = true
			} else {
				retry = true
			}
		}
		if exists {
			results = append(results, item)
		}
	}
	status := "synced"
	if !r.Success || message != "" {
		status = "error"
		if message == "" {
			message = "节点未能应用蜜罐配置"
		}
	}
	if !g.savePotResults(client, results, status, message) {
		return
	}
	if retry || len(results) != len(d.desired) {
		unsupported = nil
	}
	d.received, d.unsupported = true, unsupported
	if status == "synced" {
		d.backoff = 0
		d.retryAt = time.Now().Add(15 * time.Second)
	}
}

// Older Agents echo the command ID per instance. Preserve these observations
// but leave the node pending, including when its target list is empty.
func (g *AgentGateway) acceptLegacyPotResult(client *agentConnection, refID string, result protocol.PotResult) {
	d := &client.pots
	if refID == "" || refID != d.refID || d.desired[result.PotID] == "" {
		return
	}
	if !result.Success && result.Status != "unsupported" {
		result.Status = "error"
	}
	g.savePotResults(client, []protocol.PotResult{result}, "", "")
}

func controlError(value string) string {
	runes := []rune(value)
	return string(runes[:min(len(runes), 1024)])
}

// The node lock also fences edits committed after the snapshot was sent.
// Publish observations only after all instance and node updates commit.
func (g *AgentGateway) savePotResults(client *agentConnection, results []protocol.PotResult, status, message string) bool {
	var (
		node       store.Node
		appliedRev int64
		syncedAt   *time.Time
		errText    string
	)
	err := g.db.Transaction(func(tx *gorm.DB) error {
		appliedRev = 0
		syncedAt = nil
		errText = ""
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Select("id", "pot_revision", "pot_applied_revision", "pot_synced_at").
			First(&node, "id = ?", client.nodeID).Error; err != nil {
			return err
		}
		if node.PotRevision != client.pots.revision {
			return gorm.ErrRecordNotFound
		}
		for i := range results {
			result := &results[i]
			switch result.Status {
			case "running", "stopped", "pending", "error", "unsupported":
			default:
				result.Status = "error"
			}
			result.Error = controlError(result.Error)
			if err := tx.Model(&store.PotInstance{}).Where("id = ? AND node_id = ?", result.PotID, client.nodeID).
				Updates(map[string]any{"actual_status": result.Status, "last_error": result.Error}).Error; err != nil {
				return err
			}
		}
		if status == "" {
			return nil
		}
		errText = controlError(message)
		appliedRev = node.PotAppliedRevision
		syncedAt = node.PotSyncedAt
		updates := map[string]any{"pot_sync_status": status, "pot_sync_error": errText}
		if status == "synced" {
			now := time.Now()
			updates["pot_applied_revision"], updates["pot_synced_at"] = node.PotRevision, now
			appliedRev = node.PotRevision
			syncedAt = &now
		}
		return tx.Model(&node).Updates(updates).Error
	})
	if err != nil {
		return false
	}
	if g.console != nil {
		for _, result := range results {
			g.console.Broadcast("pot.status", gin.H{"id": result.PotID, "node_id": node.ID, "revision": node.PotRevision, "status": result.Status, "error": result.Error})
		}
		if status != "" {
			g.console.Broadcast("node.pots", gin.H{"id": node.ID, "pot_revision": node.PotRevision, "pot_applied_revision": appliedRev,
				"pot_sync_status": status, "pot_sync_error": errText, "pot_synced_at": syncedAt})
		}
	}
	return true
}

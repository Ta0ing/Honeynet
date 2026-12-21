package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

type darkIPDelivery struct {
	revision int64
	refID    string
	desired  map[string]string
	received bool
	resend   bool
	backoff  time.Duration
	retryAt  time.Time
}

func (a *API) refreshDomainDarkIPNodes(domainID string) {
	if a.db == nil || a.agents == nil {
		return
	}
	domainID = store.EffectiveDomainID(domainID)
	var nodeIDs []string
	if err := a.db.Model(&store.DarkIPLease{}).
		Where("domain_id = ? AND active_slot IS NOT NULL", domainID).
		Distinct().Pluck("target_node_id", &nodeIDs).Error; err != nil {
		return
	}
	for _, nid := range nodeIDs {
		_ = a.db.Transaction(func(tx *gorm.DB) error {
			return store.AdvanceDarkIPRevision(tx, nid)
		})
		_ = a.agents.SendDarkIPApply(nid)
	}
}

// SendDarkIPApply serializes and pushes the node's full Dark-IP lease snapshot
// to Dark-IP-capable Agents over mTLS WSS.
func (g *AgentGateway) SendDarkIPApply(nodeID string) error {
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil || client.handshaking || !client.supportsDarkIP {
		return nil
	}
	return g.sendDarkIPApplyLocked(client)
}

func (g *AgentGateway) sendDarkIPApplyLocked(client *agentConnection) error {
	if g.db == nil || !client.supportsDarkIP {
		return nil
	}
	nodeID := client.nodeID
	delivery := &client.darkIP
	var command protocol.DarkIPApply
	hasTable := true
	err := g.db.Transaction(func(tx *gorm.DB) error {
		var node store.Node
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Select("id", "dark_ip_revision", "primary_domain_id").
			First(&node, "id = ?", nodeID).Error; err != nil {
			return err
		}
		if node.DarkIPRevision == delivery.revision && !delivery.resend {
			return nil
		}
		now := time.Now().UTC()
		expireDueDarkIPLeases(tx, now)

		var leases []store.DarkIPLease
		if err := tx.Where("target_node_id = ? AND active_slot IS NOT NULL", nodeID).
			Order("created_at ASC, id ASC").Find(&leases).Error; err != nil {
			if isMissingTableError(err) {
				hasTable = false
				return nil
			}
			return err
		}

		// Collect union of protected CIDRs across the node's primary and lease domains.
		domainSet := []string{store.EffectiveDomainID(node.PrimaryDomainID)}
		targets := make([]protocol.DarkIPTarget, 0, len(leases))
		catchAllPorts := false
		catchAllBanner := ""
		for _, lease := range leases {
			if lease.CatchAllPorts {
				catchAllPorts = true
				if catchAllBanner == "" && lease.CatchAllBanner != "" {
					catchAllBanner = lease.CatchAllBanner
				}
			}
			dID := store.EffectiveDomainID(lease.DomainID)
			if !slices.Contains(domainSet, dID) {
				domainSet = append(domainSet, dID)
			}
			addr, parseErr := netip.ParseAddr(lease.DarkIP)
			if parseErr != nil {
				continue
			}
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			t := protocol.DarkIPTarget{
				LeaseID:   lease.ID,
				DomainID:  dID,
				IP:        addr.String(),
				PrefixLen: bits,
				Mode:      lease.Mode,
				Interface: lease.InterfaceName,
			}
			if lease.ExpiresAt != nil {
				unixSec := lease.ExpiresAt.UTC().Unix()
				t.ExpiresAt = &unixSec
			}
			targets = append(targets, t)
		}

		protected := []string{}
		if g.protectedResolver != nil {
			for _, dID := range domainSet {
				for _, cidr := range g.protectedResolver(tx, dID) {
					if !slices.Contains(protected, cidr) {
						protected = append(protected, cidr)
					}
				}
			}
		}
		command = protocol.DarkIPApply{
			NodeID:         nodeID,
			Revision:       node.DarkIPRevision,
			ProtectedCIDRs: protected,
			Leases:         targets,
			CatchAllPorts:  catchAllPorts,
			CatchAllBanner: catchAllBanner,
		}
		return nil
	})
	if err != nil || !hasTable || command.Leases == nil {
		return err
	}
	if command.Revision != delivery.revision {
		*delivery = darkIPDelivery{revision: command.Revision, desired: make(map[string]string, len(command.Leases))}
		for _, t := range command.Leases {
			delivery.desired[t.LeaseID] = t.IP
		}
	}
	delivery.received, delivery.resend = false, false
	delivery.backoff = min(4*time.Minute, max(15*time.Second, 2*delivery.backoff))
	delivery.refID = uuid.NewString()
	writeErr := client.writeWithID(delivery.refID, protocol.DarkIPApplyCommand, command)
	delivery.retryAt = time.Now().Add(delivery.backoff)
	if writeErr != nil {
		delivery.refID = ""
		return writeErr
	}
	return nil
}

func (g *AgentGateway) checkDarkIPHeartbeat(client *agentConnection, node store.Node, revision int64, observations []protocol.DarkIPObservation) bool {
	if !client.supportsDarkIP || node.ID == "" {
		return false
	}
	for _, obs := range observations {
		if obs.Status == protocol.DarkIPStatusConflictYielded && obs.LeaseID != "" {
			g.handleDarkIPConflictYield(client.nodeID, obs.LeaseID, obs.IP, obs.Error)
		}
	}
	d := &client.darkIP
	if node.DarkIPRevision != d.revision {
		return true
	}
	if revision > 0 && revision != node.DarkIPRevision && time.Now().After(d.retryAt) {
		d.resend = true
		return true
	}
	return false
}

func (g *AgentGateway) acceptDarkIPReceipt(client *agentConnection, r protocol.DarkIPReceipt) {
	if r.NodeID != "" && r.NodeID != client.nodeID {
		return
	}
	client.supportsDarkIP = true
	// Always honor async conflict_yielded notifications immediately, even if
	// sent out-of-band without matching the latest snapshot ref_id!
	yieldedAny := false
	for _, item := range r.Results {
		if item.Status == protocol.DarkIPStatusConflictYielded && item.LeaseID != "" {
			g.handleDarkIPConflictYield(client.nodeID, item.LeaseID, item.IP, item.Error)
			yieldedAny = true
		}
	}

	d := &client.darkIP
	if r.RefID == "" || r.RefID != d.refID || r.Revision != d.revision || d.received {
		if yieldedAny {
			_ = g.sendDarkIPApplyLocked(client)
		}
		return
	}

	status := "synced"
	msg := strings.TrimSpace(r.Error)
	if !r.Success {
		status = "error"
		if msg == "" {
			msg = "节点未能应用空闲 IP 迁移配置"
		}
	}
	for _, item := range r.Results {
		if item.Status == protocol.DarkIPStatusError || (!item.Success && item.Status != protocol.DarkIPStatusConflictYielded) {
			status = "error"
			if msg == "" {
				msg = item.Error
			}
		}
	}

	var node store.Node
	now := time.Now().UTC().Truncate(time.Millisecond)
	updatedLeases := []store.DarkIPLease{}
	err := g.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Select("id", "dark_ip_revision").First(&node, "id = ?", client.nodeID).Error; err != nil {
			return err
		}
		if node.DarkIPRevision != d.revision {
			return gorm.ErrRecordNotFound
		}
		for _, res := range r.Results {
			if res.LeaseID == "" || res.Status == protocol.DarkIPStatusConflictYielded {
				continue
			}
			var lease store.DarkIPLease
			if tx.Clauses(clause.Locking{Strength: "UPDATE"}).
				Where("id = ? AND target_node_id = ?", res.LeaseID, client.nodeID).First(&lease).Error != nil {
				continue
			}
			if lease.ActiveSlot == nil {
				continue
			}
			nodeSync := "synced"
			if !res.Success || res.Status == protocol.DarkIPStatusError {
				nodeSync = "error"
			}
			leaseUpdates := map[string]any{
				"node_applied_revision": node.DarkIPRevision,
				"node_sync_status":      nodeSync,
			}
			if nodeSync == "synced" && lease.Status == "candidate" && (lease.DeviceID == nil || lease.DeviceReceiptStatus == "applied") {
				leaseUpdates["status"] = "active"
			}
			if err := tx.Model(&lease).Updates(leaseUpdates).Error; err == nil {
				_ = tx.First(&lease, "id = ?", lease.ID).Error
				updatedLeases = append(updatedLeases, lease)
			}
		}
		nodeUpdates := map[string]any{
			"dark_ip_sync_status": status,
			"dark_ip_sync_error":  controlError(msg),
		}
		if status == "synced" {
			nodeUpdates["dark_ip_applied_revision"] = node.DarkIPRevision
			nodeUpdates["dark_ip_synced_at"] = now
		}
		return tx.Model(&store.Node{}).Where("id = ?", client.nodeID).Updates(nodeUpdates).Error
	})
	if err != nil {
		return
	}
	d.received = true
	if status == "synced" {
		d.backoff = 0
		d.retryAt = time.Now().Add(15 * time.Second)
	}
	if g.onBGPReconcile != nil {
		reconciledDomains := map[string]bool{}
		for _, l := range updatedLeases {
			dID := store.EffectiveDomainID(l.DomainID)
			if !reconciledDomains[dID] {
				reconciledDomains[dID] = true
				g.onBGPReconcile(dID)
			}
		}
	}
	if g.console != nil {
		g.console.Broadcast("node.darkip", gin.H{
			"id":                       client.nodeID,
			"dark_ip_revision":         d.revision,
			"dark_ip_applied_revision": d.revision,
			"dark_ip_sync_status":      status,
			"dark_ip_sync_error":       controlError(msg),
		})
		for _, l := range updatedLeases {
			g.console.Broadcast("steering.lease", gin.H{
				"kind":              "dark_ip",
				"id":                l.ID,
				"network_domain_id": store.EffectiveDomainID(l.DomainID),
				"status":            l.Status,
			})
		}
	}
}

// handleDarkIPConflictYield processes an urgent L2/DAD conflict yield from an
// Agent: clears ActiveSlot, quarantines the IP into KnownActiveAddrs, creates
// a high-severity operational alert, and triggers device rollback if linked.
func (g *AgentGateway) handleDarkIPConflictYield(nodeID, leaseID, darkIP, reason string) {
	if g.db == nil {
		return
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "节点检测到真实主机 ARP/DAD 声明该地址，已自动让位释放"
	}
	var yielded store.DarkIPLease
	var createdAlert store.Alert
	changed := false

	_ = g.db.Session(&gorm.Session{Logger: logger.Discard}).Transaction(func(tx *gorm.DB) error {
		q := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("target_node_id = ? AND active_slot IS NOT NULL", nodeID)
		if leaseID != "" {
			q = q.Where("id = ?", leaseID)
		} else if darkIP != "" {
			q = q.Where("dark_ip = ?", darkIP)
		} else {
			return nil
		}
		if err := q.First(&yielded).Error; err != nil {
			return nil
		}
		devReceipt := yielded.DeviceReceiptStatus
		if devReceipt == "applied" {
			devReceipt = "rollback_pending"
		}
		if err := tx.Model(&yielded).Updates(map[string]any{
			"status":                "conflict_yielded",
			"active_slot":           nil,
			"device_receipt_status": devReceipt,
			"yield_reason":          controlError(reason),
			"yielded_at":            now,
			"revision":              yielded.Revision + 1,
		}).Error; err != nil {
			return err
		}
		_ = tx.First(&yielded, "id = ?", yielded.ID).Error
		changed = true

		// Quarantine yielded IP into domain KnownActiveAddrs so it isn't re-proposed.
		dID := store.EffectiveDomainID(yielded.DomainID)
		var domain store.NetworkDomain
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&domain, "id = ?", dID).Error == nil {
			known := decodeStringArray(domain.KnownActiveAddrs)
			if !slices.Contains(known, yielded.DarkIP) && len(known) < maxDomainKnownActive {
				known = append(known, yielded.DarkIP)
				if _, canonical, normErr := steering.ParseUnicastAddrOrPrefixList(known, maxDomainKnownActive); normErr == nil {
					known = canonical
				} else {
					slices.Sort(known)
				}
				encoded, _ := json.Marshal(known)
				_ = tx.Model(&domain).Updates(map[string]any{
					"known_active_addrs": datatypes.JSON(encoded),
					"revision":           domain.Revision + 1,
				}).Error
			}
		}

		if yielded.DeviceID != nil && *yielded.DeviceID != "" && g.onConflictRollback != nil {
			_ = g.onConflictRollback(tx, yielded, now)
		}

		fp := fmt.Sprintf("%x", sha256.Sum256([]byte("darkip-conflict|"+yielded.ID)))
		createdAlert = store.Alert{
			Base:        store.NewBase(),
			Fingerprint: fp,
			Title:       fmt.Sprintf("空闲 IP 冲突自动让位：%s", yielded.DarkIP),
			Level:       "high",
			Status:      "new",
			SourceIP:    yielded.DarkIP,
			NodeID:      nodeID,
			Service:     "darkip",
			Description: fmt.Sprintf("节点检测到外部主机占用 %s，已立即释放绑定并转入活跃资产保护清单。原因：%s", yielded.DarkIP, controlError(reason)),
		}
		_ = tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&createdAlert).Error
		return store.AdvanceDarkIPRevision(tx, nodeID)
	})

	if !changed {
		return
	}
	if g.wakeSteering != nil {
		g.wakeSteering()
	}
	if g.onBGPReconcile != nil {
		g.onBGPReconcile(store.EffectiveDomainID(yielded.DomainID))
	}
	if g.console != nil {
		g.console.Broadcast("steering.lease", gin.H{
			"kind":              "dark_ip",
			"id":                yielded.ID,
			"network_domain_id": store.EffectiveDomainID(yielded.DomainID),
			"status":            "conflict_yielded",
		})
		if createdAlert.ID != "" {
			g.console.Broadcast("alert.new", createdAlert)
		}
	}
}

func (a *API) enqueueConflictRollback(tx *gorm.DB, yielded store.DarkIPLease, now time.Time) error {
	pair, dev, err := a.renderLeaseCommandPair(tx, yielded, "")
	if err != nil || dev == nil || !dev.Enabled || dev.ConnectorMode != "webhook" || pair.RollbackCommands == "" {
		return nil
	}
	return enqueueDarkIPDeviceWebhook(tx, *dev, yielded, pair, steering.DeliveryDarkIPRollback, now)
}

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

type AgentEnvelope struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	TS      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}

type agentSocket interface {
	SetWriteDeadline(time.Time) error
	WriteJSON(any) error
	Close() error
}

type agentConnection struct {
	nodeID             string
	generation         uint64
	conn               agentSocket
	writeMu            sync.Mutex
	handshaking        bool
	bootstrapDone      bool
	observedAt         time.Time // observedAt and observedRules are protected by the registry lock
	observedRules      bool
	trend              queueTrend
	canObserve         bool       // protected by the registry lock
	check              *nodeCheck // check and lastCheck are protected by the registry lock
	lastCheck          time.Time
	status             string
	pots               potDelivery
	darkIP             darkIPDelivery
	rules              ruleDelivery
	supportsPotReceipt bool
	supportsDarkIP     bool
}

func (c *agentConnection) write(messageType string, payload any) error {
	return c.writeWithID(uuid.NewString(), messageType, payload)
}

func (c *agentConnection) writeWithID(id, messageType string, payload any) error {
	return c.writeContext(context.Background(), id, messageType, payload)
}

func (c *agentConnection) writeContext(ctx context.Context, id, messageType string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	envelope := AgentEnvelope{ID: id, Type: messageType, TS: time.Now().Unix(), Payload: data}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	_ = c.conn.SetWriteDeadline(deadline)
	return c.conn.WriteJSON(envelope)
}

type AgentGateway struct {
	mu                 sync.RWMutex
	nodeLocks          sync.Map
	connections        map[string]*agentConnection
	generations        map[string]uint64
	nextGeneration     uint64
	disconnectGrace    time.Duration
	db                 *gorm.DB
	console            *Hub
	upgrades           *UpgradeManager
	updatePublicKey    string
	updateKeyID        string
	protectedResolver  func(*gorm.DB, string) []string
	onConflictRollback func(*gorm.DB, store.DarkIPLease, time.Time) error
	wakeSteering       func()
	onBGPReconcile     func(string)
}

// Serialize one node's connection changes, observations and snapshots without
// holding the entire gateway registry while waiting for storage or a socket.
func (g *AgentGateway) lockNode(nodeID string) func() {
	value, _ := g.nodeLocks.LoadOrStore(nodeID, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	lock.Lock()
	return lock.Unlock
}

var errNodeOffline = errors.New("node is offline")

func NewAgentGateway(db *gorm.DB, console *Hub) *AgentGateway {
	gateway := &AgentGateway{
		connections:     map[string]*agentConnection{},
		generations:     map[string]uint64{},
		disconnectGrace: 45 * time.Second,
		db:              db,
		console:         console,
	}
	// Presence is process-local. A clean or unclean Server restart cannot
	// preserve any Agent WebSocket, so do not expose stale "online" rows while
	// Agents reconnect to the new process.
	if db != nil {
		db.Model(&store.Node{}).
			Where("status IN ?", []string{"online", "degraded"}).
			Update("status", "offline")
	}
	return gateway
}

func (g *AgentGateway) SetUpgradeManager(manager *UpgradeManager) {
	g.upgrades = manager
}

func (g *AgentGateway) SetUpdateTrust(publicKey, keyID string) {
	g.updatePublicKey = publicKey
	g.updateKeyID = keyID
}

func (g *AgentGateway) Serve(c *gin.Context) {
	node := c.MustGet("agent.node").(store.Node)
	observedIP := requestRemoteIP(c.Request)
	upgrader := websocket.Upgrader{CheckOrigin: func(_ *http.Request) bool { return true }}
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	client := &agentConnection{nodeID: node.ID, conn: conn, handshaking: true}
	// Cleanup must cover failure of the first hello.ack as well.
	defer func() {
		_ = conn.Close()
		g.connectionClosed(client)
	}()
	if err := g.openSession(client, observedIP); err != nil {
		return
	}
	_ = g.SendDecoyApply(node.ID)
	_ = g.SendSenseApply(node.ID)

	conn.SetReadLimit(2 << 20)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		var message AgentEnvelope
		if err := conn.ReadJSON(&message); err != nil {
			return
		}
		if g.receive(client, message) {
			_ = g.SendPotApply(client.nodeID)
		}
		if message.Type == "heartbeat" {
			_ = client.write("heartbeat.ack", gin.H{"ref_id": message.ID, "server_time": time.Now().Unix()})
		}
	}
}

// Keep a concurrent edit from sending a snapshot before hello and rules.
// Retain the previous apply error until a new target or receipt supersedes it.
func (g *AgentGateway) openSession(client *agentConnection, observedIP string) error {
	id := client.nodeID
	unlock := g.lockNode(id)
	defer unlock()
	g.mu.Lock()
	g.nextGeneration++
	client.generation = g.nextGeneration
	old := g.connections[id]
	g.connections[id] = client
	g.generations[id] = client.generation
	if old != nil {
		old.finishCheck(nil)
	}
	g.mu.Unlock()
	if old != nil {
		_ = old.conn.Close()
	}

	now := time.Now()
	if err := g.db.Model(&store.Node{}).Where("id = ?", id).
		Updates(map[string]any{"status": "online", "last_heartbeat_at": now, "pot_sync_status": "pending", "health_observation": nil, "queued_events": 0}).Error; err != nil {
		return err
	}
	client.status = "online"
	addressNode, _ := updateNodeAddressReport(g.db, id, observedIP, nil)
	addressNode.ID, addressNode.Status, addressNode.LastHeartbeatAt = id, client.status, &now
	g.console.Broadcast("node.status", g.nodeView(addressNode, now).heartbeatMessage())
	if err := client.write("hello.ack", gin.H{"node_id": id, "heartbeat_interval": 30, "server_time": now.Unix(), "update_public_key": g.updatePublicKey, "update_key_id": g.updateKeyID}); err != nil {
		return err
	}
	if err := g.sendDetectionRulesLocked(client); err != nil {
		return err
	}
	client.handshaking = false
	_ = g.sendPotApplyLocked(client) // Heartbeats retry a missing initial snapshot.
	return nil
}

// Pin the generation until all writes based on this message have committed.
// Any requested resend runs after releasing the node lock.
func (g *AgentGateway) receive(client *agentConnection, message AgentEnvelope) bool {
	unlock := g.lockNode(client.nodeID)
	defer unlock()
	g.mu.RLock()
	current := g.connections[client.nodeID] == client && g.generations[client.nodeID] == client.generation
	g.mu.RUnlock()
	if !current {
		return false
	}
	switch message.Type {
	case "heartbeat":
		return g.handleHeartbeat(client, message)
	case protocol.ObservationReply:
		g.handleObservation(client, message)
	case "hello":
		g.handleHello(client, message)
	case "result":
		g.handleResult(client, message)
	}
	return false
}

// connectionClosed gives a transient network break a short reconnect grace
// period. The generation check is the important part: an old socket, or an
// earlier disconnect timer, can never mark a newer connection offline.
func (g *AgentGateway) connectionClosed(client *agentConnection) {
	unlock := g.lockNode(client.nodeID)
	g.mu.Lock()
	if g.connections[client.nodeID] != client {
		g.mu.Unlock()
		unlock()
		return
	}
	delete(g.connections, client.nodeID)
	client.finishCheck(nil)
	generation := client.generation
	grace := g.disconnectGrace
	g.mu.Unlock()
	// Invalidate service health immediately without changing presence until
	// the reconnect grace elapses.
	if grace > 0 && g.console != nil && client.status != "" {
		g.console.Broadcast("node.status", disconnectedNode(client.nodeID, client.status).statusMessage())
	}
	unlock()

	markOffline := func() {
		// Keep the connectivity decision, persisted status and notification in
		// the same critical section. Otherwise a replacement connection could be
		// registered after the check but before the old timer writes "offline".
		unlock := g.lockNode(client.nodeID)
		defer unlock()
		g.mu.RLock()
		stillDisconnected := g.connections[client.nodeID] == nil && g.generations[client.nodeID] == generation
		g.mu.RUnlock()
		if !stillDisconnected || g.db == nil {
			return
		}
		result := g.db.Model(&store.Node{}).
			Where("id = ? AND status IN ?", client.nodeID, []string{"online", "degraded"}).
			Updates(map[string]any{"status": "offline", "health_observation": nil, "queued_events": 0})
		if result.Error == nil && result.RowsAffected == 1 && g.console != nil {
			g.console.Broadcast("node.status", disconnectedNode(client.nodeID, "offline").statusMessage())
		}
	}
	if grace <= 0 {
		markOffline()
		return
	}
	time.AfterFunc(grace, markOffline)
}

func loadAgentRules(db *gorm.DB) ([]detection.Rule, int64, error) {
	var items []store.DetectionRule
	if err := db.Where("enabled = ? AND agent_enabled = ? AND validation_error = ''", true, true).Order("rule_key ASC").Find(&items).Error; err != nil {
		return nil, 0, err
	}
	rules := make([]detection.Rule, 0, len(items))
	var revision int64
	for _, item := range items {
		rule, err := detectionProtocolRule(item)
		if err != nil {
			return nil, 0, err
		}
		rules = append(rules, rule)
		if item.Revision > revision {
			revision = item.Revision
		}
	}
	return rules, revision, nil
}

// Rule revisions can stay unchanged when a lower-revision rule is removed.
// Correlate the digest of the full Agent ruleset with this socket's command.
type ruleDelivery struct {
	refID    string
	digest   string
	revision int64
	count    int
	verified bool
}

func (g *AgentGateway) SendDetectionRules(nodeID string) error {
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		return errNodeOffline
	}
	return g.sendDetectionRulesLocked(client)
}

func (g *AgentGateway) sendDetectionRulesLocked(client *agentConnection) error {
	rules, revision, err := loadAgentRules(g.db)
	if err != nil {
		return err
	}
	target := ruleDelivery{refID: uuid.NewString(), digest: detection.Digest(rules), revision: revision, count: len(rules)}
	// A repeated command may have exactly the same digest. Even then, wait
	// for a heartbeat following the new receipt before reporting readiness.
	g.mu.Lock()
	client.rules = target
	client.observedRules = false
	g.mu.Unlock()
	if err := g.db.Model(&store.Node{}).Where("id = ?", client.nodeID).
		Updates(map[string]any{"detection_rule_status": "pending", "detection_rule_error": ""}).Error; err != nil {
		return err
	}
	return client.writeWithID(target.refID, "cmd.rules.apply", gin.H{"revision": revision, "rules": rules, "digest": target.digest})
}

func (g *AgentGateway) BroadcastDetectionRules() {
	g.mu.RLock()
	nodeIDs := make([]string, 0, len(g.connections))
	for nodeID := range g.connections {
		nodeIDs = append(nodeIDs, nodeID)
	}
	g.mu.RUnlock()
	for _, nodeID := range nodeIDs {
		_ = g.SendDetectionRules(nodeID)
	}
}

func (g *AgentGateway) handleHello(client *agentConnection, message AgentEnvelope) {
	nodeID := client.nodeID
	var payload struct {
		Version           string                      `json:"version"`
		OS                string                      `json:"os"`
		Arch              string                      `json:"arch"`
		Capabilities      []string                    `json:"capabilities"`
		Interfaces        []protocol.NetworkInterface `json:"interfaces"`
		TransportMode     string                      `json:"transport_mode"`
		NetworkDomainHint string                      `json:"network_domain_hint"`
		Domain            string                      `json:"domain"`
	}
	if json.Unmarshal(message.Payload, &payload) != nil {
		return
	}
	client.supportsPotReceipt = client.supportsPotReceipt || slices.Contains(payload.Capabilities, protocol.PotReceiptCapability)
	client.supportsDarkIP = client.supportsDarkIP || hasDarkIPCapability(payload.Capabilities)
	g.mu.Lock()
	client.canObserve = slices.Contains(payload.Capabilities, protocol.ObservationCapability)
	g.mu.Unlock()
	updates := map[string]any{
		"version": payload.Version, "os": payload.OS, "arch": payload.Arch,
		"capabilities": reportedCapabilities(payload.Capabilities, false),
	}
	if payload.Interfaces != nil {
		updates["interfaces"] = normalizeNodeInterfaces(payload.Interfaces)
	}
	if strings.TrimSpace(payload.TransportMode) != "" {
		updates["transport_mode"] = normalizeTransportMode(payload.TransportMode)
	}
	domainHint := strings.TrimSpace(payload.NetworkDomainHint)
	if domainHint == "" {
		domainHint = strings.TrimSpace(payload.Domain)
	}
	if domainHint != "" {
		var cur store.Node
		if g.db.Select("primary_domain_id").First(&cur, "id = ?", nodeID).Error == nil && cur.PrimaryDomainID == "" {
			if resolvedID := resolveNetworkDomainHint(g.db, domainHint); resolvedID != "" {
				updates["primary_domain_id"] = resolvedID
			}
		}
	}
	if g.db.Model(&store.Node{}).Where("id = ?", nodeID).Updates(updates).Error != nil {
		return
	}
	g.console.Broadcast("node.capabilities", gin.H{"id": nodeID, "capabilities": json.RawMessage(updates["capabilities"].(datatypes.JSON))})
	if client.supportsDarkIP {
		_ = g.sendDarkIPApplyLocked(client)
	}
}

func hasDarkIPCapability(capabilities []string) bool {
	for _, capName := range capabilities {
		c := strings.ToLower(strings.TrimSpace(capName))
		if c == protocol.DarkIPReceiptCapability || strings.HasPrefix(c, "darkip.") {
			return true
		}
	}
	return false
}

func (g *AgentGateway) handleHeartbeat(client *agentConnection, message AgentEnvelope) bool {
	nodeID := client.nodeID
	var payload struct {
		Version              string                       `json:"version"`
		IP                   string                       `json:"ip"`
		IPs                  []string                     `json:"ips"`
		Interfaces           []protocol.NetworkInterface  `json:"interfaces"`
		TransportMode        string                       `json:"transport_mode"`
		NetworkDomainHint    string                       `json:"network_domain_hint"`
		Domain               string                       `json:"domain"`
		OS                   string                       `json:"os"`
		Arch                 string                       `json:"arch"`
		Capabilities         []string                     `json:"capabilities"`
		DarkIPRevision       int64                        `json:"darkip_revision"`
		LegacyDarkIPRevision int64                        `json:"dark_ip_revision"`
		DarkIP               []protocol.DarkIPObservation `json:"darkip"`
		LegacyDarkIPs        []protocol.DarkIPObservation `json:"dark_ips"`
		observationPayload
		Upgrade *nodeUpgradeReport     `json:"upgrade"`
		Sense   *protocol.SenseStatus  `json:"sense"`
		Decoys  []protocol.DecoyStatus `json:"decoys"`
	}
	if json.Unmarshal(message.Payload, &payload) != nil || payload.ObservationRef != "" {
		return false
	}
	now := time.Now()
	reportedIPs := payload.IPs
	if payload.IP != "" {
		reportedIPs = append(append([]string(nil), reportedIPs...), payload.IP)
	}
	for _, nic := range payload.Interfaces {
		for _, cidr := range append(nic.IPv4CIDRs, nic.IPv6CIDRs...) {
			if host, _, ok := strings.Cut(strings.TrimSpace(cidr), "/"); ok && host != "" {
				reportedIPs = append(reportedIPs, host)
			}
		}
	}
	addressNode, _ := updateNodeAddressReport(g.db, nodeID, "", reportedIPs)
	client.supportsPotReceipt = client.supportsPotReceipt || slices.Contains(payload.Capabilities, protocol.PotReceiptCapability)
	client.supportsDarkIP = client.supportsDarkIP || hasDarkIPCapability(payload.Capabilities)
	resend, verified := g.checkPotHeartbeat(client, addressNode, payload.PotRevision, payload.PotRefID, payload.Pots)
	healthy := payload.Healthy != nil && *payload.Healthy
	status := "online"
	if !healthy {
		status = "degraded"
	}
	updates := map[string]any{
		"version": payload.Version, "os": payload.OS, "arch": payload.Arch, "status": status,
		"last_heartbeat_at": now,
	}
	if payload.Interfaces != nil {
		normalizedIfaces := normalizeNodeInterfaces(payload.Interfaces)
		updates["interfaces"] = normalizedIfaces
		addressNode.Interfaces = normalizedIfaces
	}
	if strings.TrimSpace(payload.TransportMode) != "" {
		tm := normalizeTransportMode(payload.TransportMode)
		updates["transport_mode"] = tm
		addressNode.TransportMode = tm
	}
	domainHint := strings.TrimSpace(payload.NetworkDomainHint)
	if domainHint == "" {
		domainHint = strings.TrimSpace(payload.Domain)
	}
	if addressNode.PrimaryDomainID == "" && domainHint != "" {
		if resolvedID := resolveNetworkDomainHint(g.db, domainHint); resolvedID != "" {
			updates["primary_domain_id"] = resolvedID
			addressNode.PrimaryDomainID = resolvedID
		}
	}
	if payload.Capabilities != nil {
		updates["capabilities"] = normalizeCapabilities(payload.Capabilities)
		g.mu.Lock()
		client.canObserve = slices.Contains(payload.Capabilities, protocol.ObservationCapability)
		g.mu.Unlock()
	} else if strings.Contains(string(addressNode.Capabilities), "decoy.model.") {
		var previous []string
		if json.Unmarshal(addressNode.Capabilities, &previous) == nil {
			updates["capabilities"] = reportedCapabilities(previous, false)
		}
	}
	addressNode.ID, addressNode.Status, addressNode.LastHeartbeatAt = nodeID, status, &now
	fresh, rulesVerified := g.recordObservation(g.db, client, addressNode, now, payload.observationPayload, verified, updates)
	if fresh != nil {
		client.status = status
		g.console.Broadcast("node.status", fresh.heartbeatMessage())
	}
	for _, decoy := range payload.Decoys {
		g.updateDecoyStatus(nodeID, decoy)
	}
	if payload.Sense != nil {
		g.updateSenseStatus(nodeID, *payload.Sense)
	}
	darkRevision := payload.DarkIPRevision
	if darkRevision == 0 {
		darkRevision = payload.LegacyDarkIPRevision
	}
	darkObs := payload.DarkIP
	if len(darkObs) == 0 {
		darkObs = payload.LegacyDarkIPs
	}
	if g.checkDarkIPHeartbeat(client, addressNode, darkRevision, darkObs) {
		_ = g.sendDarkIPApplyLocked(client)
	}
	if g.upgrades != nil && payload.Upgrade != nil {
		// Shared upload backpressure must not trigger per-node rollbacks.
		ready := healthy && verified && payload.PotRevision == payload.Upgrade.PotRevision &&
			rulesVerified && client.rules.digest == payload.Upgrade.RuleDigest
		g.upgrades.NodeHeartbeat(nodeID, payload.Version, ready, payload.Upgrade)
	}
	return resend
}

type observationPayload struct {
	ObservationRef string                   `json:"observation_ref"`
	Healthy        *bool                    `json:"healthy"`
	QueuedEvents   *int                     `json:"queued_events"`
	Delivery       *protocol.DeliveryStatus `json:"delivery"`
	RuleRevision   *int64                   `json:"rule_revision"`
	RuleCount      *int                     `json:"rule_count"`
	PotRevision    int64                    `json:"pot_revision"`
	PotRefID       string                   `json:"pot_ref_id"`
	Pots           []potObservation         `json:"pots"`
}

// An observation records telemetry only. The caller owns all control effects.
func (g *AgentGateway) recordObservation(db *gorm.DB, client *agentConnection, node store.Node, now time.Time, payload observationPayload, verified bool, updates map[string]any) (*nodeView, bool) {
	obs := nodeObservation{At: now.UTC(), Healthy: payload.Healthy}
	if verified {
		obs.PotRevision = payload.PotRevision
	} else if d := &client.pots; d.received && d.refID != "" && d.refID == payload.PotRefID && d.revision == payload.PotRevision {
		for _, p := range payload.Pots {
			if d.desired[p.ID] == "running" && (p.Status == "error" || p.Status == "unsupported" || p.Error != "") {
				obs.PotRevision, obs.ListenerFailed = d.revision, true
				break
			}
		}
	}
	// Preserve the upgrade protocol's zero defaults. A health estimate needs
	// explicit values, even for an empty rule set.
	var revision int64
	var count int
	if payload.RuleRevision != nil {
		revision = *payload.RuleRevision
	}
	if payload.RuleCount != nil {
		count = *payload.RuleCount
	}
	rules := client.rules
	rulesVerified := rules.verified && revision == rules.revision && count == rules.count
	if rulesVerified && payload.RuleRevision != nil && payload.RuleCount != nil {
		obs.RuleDigest = rules.digest
	}
	queued := 0
	if payload.QueuedEvents != nil && *payload.QueuedEvents >= 0 && *payload.QueuedEvents <= protocol.QueueCapacity {
		queued = *payload.QueuedEvents
		if payload.Delivery.ValidFor(queued) {
			obs.Delivery = payload.Delivery
		}
	}
	obs.Forecast = client.trend.observe(now, queued, obs.Delivery)
	raw, _ := json.Marshal(obs)
	updates["queued_events"], updates["health_observation"] = queued, datatypes.JSON(raw)
	result := db.Model(&store.Node{}).Where("id = ?", node.ID).Updates(updates)
	// Fence even an unsuccessful write: the previous row no longer represents
	// the last heartbeat on this connection.
	g.mu.Lock()
	client.observedAt, client.observedRules = now, obs.RuleDigest != ""
	g.mu.Unlock()
	if result.Error == nil && result.RowsAffected == 1 {
		node.QueuedEvents, node.HealthObservation = queued, raw
		view := g.nodeView(node, time.Now())
		return &view, rulesVerified
	}
	client.trend = queueTrend{}
	return nil, false
}

func (g *AgentGateway) handleResult(client *agentConnection, message AgentEnvelope) {
	nodeID := client.nodeID
	var payload struct {
		protocol.PotReceipt
		RolloutID   string                `json:"rollout_id"`
		Attempt     int                   `json:"attempt"`
		Version     string                `json:"version"`
		TaskID      string                `json:"task_id"`
		PotID       string                `json:"pot_id"`
		DecoyID     string                `json:"decoy_id"`
		Status      string                `json:"status"`
		ManagedPath string                `json:"managed_path"`
		RuleCount   int                   `json:"rule_count"`
		Digest      string                `json:"digest"`
		Sense       *protocol.SenseStatus `json:"sense"`
	}
	if json.Unmarshal(message.Payload, &payload) != nil {
		return
	}
	if payload.Operation == "upgrade" {
		if g.upgrades != nil {
			g.upgrades.NodeResult(nodeID, payload.Version, nodeUpgradeReport{
				TaskID: payload.TaskID, RolloutID: payload.RolloutID, Attempt: payload.Attempt,
				Status: payload.Status, LastError: payload.Error,
			}, payload.Success)
		}
		return
	}
	if payload.Operation == "rules" {
		target := &client.rules
		if payload.RefID == "" || payload.RefID != target.refID {
			return
		}
		status := "synced"
		switch {
		case !payload.Success || payload.Error != "":
			status = "error"
		case payload.Revision != target.revision || payload.RuleCount != target.count:
			status = "stale"
		case payload.Digest == "":
			// Older Agents report revision/count without proof of content.
			status = "pending"
		case payload.Digest != target.digest:
			status = "stale"
		}
		updates := map[string]any{"detection_rule_status": status, "detection_rule_error": controlError(payload.Error)}
		if status == "synced" || status == "pending" {
			updates["detection_rule_revision"], updates["detection_rule_count"] = payload.Revision, payload.RuleCount
			updates["detection_rule_digest"] = payload.Digest
		}
		if status == "synced" {
			updates["detection_rule_synced_at"] = time.Now()
		}
		if err := g.db.Model(&store.Node{}).Where("id = ?", nodeID).Updates(updates).Error; err != nil {
			return
		}
		target.refID = ""
		target.verified = status == "synced"
		g.console.Broadcast("node.rules", gin.H{"id": nodeID, "revision": payload.Revision, "revision_text": strconv.FormatInt(payload.Revision, 10), "rule_count": payload.RuleCount, "status": status, "error": payload.Error})
		return
	}
	if payload.Operation == "sense" {
		status := protocol.SenseStatus{ActualStatus: payload.Status, LastError: payload.Error}
		if payload.Sense != nil {
			status = *payload.Sense
		}
		if !payload.Success {
			if status.ActualStatus != "unsupported" {
				status.ActualStatus = "error"
			}
			if status.LastError == "" {
				status.LastError = payload.Error
			}
		}
		g.updateSenseStatus(nodeID, status)
		return
	}
	if payload.Operation == "decoy" {
		status := payload.Status
		if !payload.Success {
			status = "error"
		}
		g.updateDecoyStatus(nodeID, protocol.DecoyStatus{ID: payload.DecoyID, Status: status, ManagedPath: payload.ManagedPath, LastError: payload.Error})
		return
	}
	if payload.Operation == protocol.DarkIPOperation {
		var darkReceipt protocol.DarkIPReceipt
		if json.Unmarshal(message.Payload, &darkReceipt) == nil {
			g.acceptDarkIPReceipt(client, darkReceipt)
		}
		return
	}
	if payload.Operation == "pot" {
		g.acceptPotReceipt(client, payload.PotReceipt)
	} else if payload.Operation == "" && payload.PotID != "" && !client.supportsPotReceipt {
		g.acceptLegacyPotResult(client, payload.RefID, protocol.PotResult{
			PotID: payload.PotID, Status: payload.Status, Success: payload.Success, Error: payload.Error,
		})
	}
}

func (g *AgentGateway) SendUpgrade(nodeID string, payload any) error {
	g.mu.RLock()
	client := g.connections[nodeID]
	ready := client != nil && client.bootstrapDone
	g.mu.RUnlock()
	if !ready {
		return errNodeOffline
	}
	return client.write("cmd.agent.upgrade", payload)
}

func (g *AgentGateway) SendSenseApply(nodeID string) error {
	item, err := ensureNodeSenseConfig(g.db, nodeID)
	if err != nil {
		return err
	}
	config, err := nodeSenseProtocolConfig(item)
	if err != nil {
		return err
	}
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		return errNodeOffline
	}
	return client.write("cmd.sense.apply", gin.H{"revision": time.Now().UnixNano(), "config": config})
}

func (g *AgentGateway) updateSenseStatus(nodeID string, status protocol.SenseStatus) {
	if status.ActualStatus == "" {
		return
	}
	item, err := ensureNodeSenseConfig(g.db, nodeID)
	if err != nil {
		return
	}
	updates := map[string]any{
		"actual_status": status.ActualStatus, "observed_packets": status.ObservedPackets,
		"detections": status.Detections, "started_at": status.StartedAt,
		"last_detection_at": status.LastDetectionAt, "last_error": status.LastError,
	}
	if g.db.Model(&item).Updates(updates).Error != nil {
		return
	}
	g.console.Broadcast("sense.status", gin.H{
		"node_id": nodeID, "actual_status": status.ActualStatus,
		"observed_packets": status.ObservedPackets, "detections": status.Detections,
		"started_at": status.StartedAt, "last_detection_at": status.LastDetectionAt,
		"last_error": status.LastError,
	})
}

func (g *AgentGateway) updateDecoyStatus(nodeID string, status protocol.DecoyStatus) {
	if status.ID == "" || status.Status == "" {
		return
	}
	updates := map[string]any{"actual_status": status.Status, "managed_path": status.ManagedPath, "last_error": status.LastError}
	if status.Status == "monitoring" || status.Status == "passive" {
		updates["deployed_at"] = gorm.Expr("COALESCE(deployed_at, ?)", time.Now())
	} else if status.Status == "stopped" {
		updates["deployed_at"] = nil
		updates["managed_path"] = ""
	}
	result := g.db.Model(&store.Decoy{}).Where("id = ? AND node_id = ?", status.ID, nodeID).Updates(updates)
	if result.Error != nil || result.RowsAffected == 0 {
		return
	}
	g.console.Broadcast("decoy.status", gin.H{"id": status.ID, "node_id": nodeID, "status": status.Status, "managed_path": updates["managed_path"], "error": status.LastError})
}

func potProtocolTarget(pot store.PotInstance) protocol.PotTarget {
	config := map[string]any{}
	if len(pot.Config) > 0 {
		_ = json.Unmarshal(pot.Config, &config)
	}
	target := protocol.PotTarget{ID: pot.ID, Service: pot.ServiceCode, Name: pot.Name, Port: pot.Port, Config: config, DesiredStatus: pot.DesiredStatus}
	if pot.Template != nil {
		target.Template = &protocol.WebTemplate{ID: pot.Template.ID, Name: pot.Template.Name, Version: pot.Template.Version, YAML: pot.Template.YAML}
	}
	return target
}

func (g *AgentGateway) SendDecoyApply(nodeID string) error {
	var decoys []store.Decoy
	if err := g.db.Where("node_id = ?", nodeID).Order("created_at").Find(&decoys).Error; err != nil {
		return err
	}
	targets := make([]protocol.DecoyTarget, 0, len(decoys))
	for _, decoy := range decoys {
		targets = append(targets, decoyProtocolTarget(decoy))
	}
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		return nil
	}
	return client.write("cmd.decoy.apply", gin.H{"revision": time.Now().UnixNano(), "decoys": targets})
}

func decoyProtocolTarget(decoy store.Decoy) protocol.DecoyTarget {
	config := map[string]any{}
	if len(decoy.Config) > 0 {
		_ = json.Unmarshal(decoy.Config, &config)
	}
	return protocol.DecoyTarget{ID: decoy.ID, Name: decoy.Name, Type: decoy.Type, Config: config, Status: decoy.Status}
}

func (g *AgentGateway) Online(nodeID string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.connections[nodeID] != nil
}

func (g *AgentGateway) Revoke(nodeID string) {
	unlock := g.lockNode(nodeID)
	g.mu.Lock()
	client := g.connections[nodeID]
	delete(g.connections, nodeID)
	if client != nil {
		client.finishCheck(nil)
	}
	// Invalidate a pending disconnect timer from the revoked connection.
	g.nextGeneration++
	g.generations[nodeID] = g.nextGeneration
	g.mu.Unlock()
	unlock()
	if client != nil {
		_ = client.write("cmd.revoke", map[string]string{"reason": "node credential rotated or revoked"})
		_ = client.conn.Close()
	}
}

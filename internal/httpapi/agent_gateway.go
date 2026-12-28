package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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

const nodeStatusQuarantined = "quarantined"

var errNodeQuarantined = errors.New("node is quarantined")

type agentConnection struct {
	gateway            *AgentGateway
	nodeID             string
	generation         uint64
	gatewayEpoch       int64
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
	response           responseDelivery
	edge               edgeDelivery
	supportsPotReceipt bool
	supportsDarkIP     bool
	supportsResponse   bool
	isEdgeLite         bool
}

func (c *agentConnection) write(messageType string, payload any) error {
	return c.writeWithID(uuid.NewString(), messageType, payload)
}

func (c *agentConnection) writeWithID(id, messageType string, payload any) error {
	return c.writeContext(context.Background(), id, messageType, payload)
}

func (c *agentConnection) writeContext(ctx context.Context, id, messageType string, payload any) error {
	if c.gateway != nil && c.gateway.IsQuarantined(c.nodeID) {
		var allowed bool
		payload, allowed = sanitizeQuarantinedGatewayPayload(c.nodeID, messageType, payload)
		if !allowed {
			return errNodeQuarantined
		}
	}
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
	quarantined        map[string]string
	ingestLimiter      *nodeIngestRateLimiter
	nextGeneration     uint64
	disconnectGrace    time.Duration
	db                 *gorm.DB
	console            *Hub
	ha                 *HACoordinator
	serverID           string
	upgrades           *UpgradeManager
	updatePublicKey    string
	updateKeyID        string
	protectedResolver  func(*gorm.DB, string) []string
	onConflictRollback func(*gorm.DB, store.DarkIPLease, time.Time) error
	wakeSteering          func()
	onBGPReconcile        func(string)
	decryptTractionConfig func([]byte) ([]byte, error)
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
	return NewAgentGatewayWithServerID(db, console, "")
}

func NewAgentGatewayWithServerID(db *gorm.DB, console *Hub, serverID string) *AgentGateway {
	gateway := &AgentGateway{
		connections:     map[string]*agentConnection{},
		generations:     map[string]uint64{},
		quarantined:     map[string]string{},
		ingestLimiter:   newNodeIngestRateLimiter(defaultNodeIngestRateConfig()),
		disconnectGrace: 45 * time.Second,
		db:              db,
		console:         console,
		serverID:        serverID,
	}
	// Presence is process-local. Mark ONLY orphan nodes owned by this server
	// instance (or stale >20s / unowned) offline; nodes held by live sibling
	// server_instances replicas stay online. Quarantined nodes remain quarantined.
	if db != nil && dbHasTable(db, &store.Node{}) {
		CleanupOrphanNodes(db, serverID, time.Now())
		var quarantinedNodes []store.Node
		if err := db.Select("id").Where("status = ?", nodeStatusQuarantined).Find(&quarantinedNodes).Error; err == nil {
			for _, n := range quarantinedNodes {
				gateway.quarantined[n.ID] = "persisted"
			}
		}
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
	if node.Status == nodeStatusQuarantined {
		g.markQuarantinedInMemory(node.ID, "persisted")
	}
	observedIP := requestRemoteIP(c.Request)
	upgrader := websocket.Upgrader{CheckOrigin: func(_ *http.Request) bool { return true }}
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	client := &agentConnection{gateway: g, nodeID: node.ID, conn: conn, handshaking: true}
	// Cleanup must cover failure of the first hello.ack as well.
	defer func() {
		_ = conn.Close()
		g.connectionClosed(client)
	}()
	if err := g.openSession(client, observedIP); err != nil {
		return
	}
	if !g.IsQuarantined(node.ID) {
		_ = g.SendDecoyApply(node.ID)
		_ = g.SendSenseApply(node.ID)
	}

	conn.SetReadLimit(2 << 20)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		var message AgentEnvelope
		if err := conn.ReadJSON(&message); err != nil {
			return
		}
		if g.receive(client, message) && !g.IsQuarantined(client.nodeID) {
			_ = g.SendPotApply(client.nodeID)
		}
		if message.Type == "heartbeat" {
			_ = client.write("heartbeat.ack", gin.H{"ref_id": message.ID, "server_time": time.Now().Unix()})
		}
	}
}

func (g *AgentGateway) enqueueRemoteCommand(nodeID, cmdType string, minRev int64) bool {
	if g == nil || g.db == nil || g.ha == nil || !dbHasTable(g.db, &store.Node{}) {
		return false
	}
	var node store.Node
	if err := g.db.Select("id", "connected_server_id", "status").First(&node, "id = ?", nodeID).Error; err != nil {
		return false
	}
	if node.ConnectedServerID == "" || node.ConnectedServerID == g.serverID {
		return false
	}
	if node.Status != "online" && node.Status != "degraded" {
		return false
	}
	_ = g.ha.EnqueueCommand(context.Background(), node.ConnectedServerID, nodeID, cmdType, minRev)
	return true
}

func (g *AgentGateway) recordGatewayEpochLocked(client *agentConnection) {
	if g.db == nil || !dbHasColumn(g.db, &store.Node{}, "gateway_epoch") {
		return
	}
	var node store.Node
	if err := g.db.Select("gateway_epoch").First(&node, "id = ?", client.nodeID).Error; err == nil {
		client.gatewayEpoch = node.GatewayEpoch
	}
}

// Keep a concurrent edit from sending a snapshot before hello and rules.
// Retain the previous apply error until a new target or receipt supersedes it.
func (g *AgentGateway) openSession(client *agentConnection, observedIP string) error {
	id := client.nodeID
	client.gateway = g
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

	var addressNode store.Node
	loadErr := g.db.First(&addressNode, "id = ?", id).Error
	quarantined := g.IsQuarantined(id)
	if !quarantined && loadErr == nil && addressNode.Status == nodeStatusQuarantined {
		g.markQuarantinedInMemory(id, "persisted")
		quarantined = true
	}
	addrChanged := false
	var addrUpdates map[string]any
	if loadErr == nil {
		prevAddr := nodeAddressSnapshot(addressNode)
		mergeNodeAddressReport(&addressNode, observedIP, nil)
		addrUpdates = addressReportUpdates(addressNode)
		addrChanged = prevAddr != nodeAddressSnapshot(addressNode)
	}
	now := time.Now()
	hasEpochCol := dbHasColumn(g.db, &store.Node{}, "gateway_epoch")
	if quarantined {
		qUpdates := map[string]any{"status": nodeStatusQuarantined, "last_heartbeat_at": now, "health_observation": nil, "queued_events": 0}
		for k, v := range addrUpdates {
			qUpdates[k] = v
		}
		if g.serverID != "" {
			qUpdates["connected_server_id"] = g.serverID
		}
		if hasEpochCol {
			qUpdates["gateway_epoch"] = gorm.Expr("gateway_epoch + 1")
		}
		if err := g.db.Model(&store.Node{}).Where("id = ?", id).Updates(qUpdates).Error; err != nil {
			return err
		}
		if addrChanged {
			invalidateAllDomainProtectedSetCaches(g.db)
		}
		g.recordGatewayEpochLocked(client)
		client.status = nodeStatusQuarantined
		addressNode.ID, addressNode.Status, addressNode.LastHeartbeatAt = id, nodeStatusQuarantined, &now
		if g.console != nil {
			g.console.Broadcast("node.status", g.nodeView(addressNode, now).heartbeatMessage())
		}
		if err := client.write("hello.ack", gin.H{"node_id": id, "heartbeat_interval": 30, "server_time": now.Unix(), "quarantined": true}); err != nil {
			return err
		}
		client.handshaking = false
		// Withhold active configs & WAF traction HMAC secrets: push an empty snapshot.
		_ = client.write("cmd.pot.apply", protocol.PotApply{NodeID: id, Revision: 0, Pots: []protocol.PotTarget{}})
		return nil
	}

	openUpdates := map[string]any{"status": "online", "last_heartbeat_at": now, "pot_sync_status": "pending", "health_observation": nil, "queued_events": 0}
	for k, v := range addrUpdates {
		openUpdates[k] = v
	}
	if g.serverID != "" {
		openUpdates["connected_server_id"] = g.serverID
	}
	if hasEpochCol {
		openUpdates["gateway_epoch"] = gorm.Expr("gateway_epoch + 1")
	}
	if err := g.db.Model(&store.Node{}).Where("id = ?", id).
		Updates(openUpdates).Error; err != nil {
		return err
	}
	if addrChanged {
		invalidateAllDomainProtectedSetCaches(g.db)
	}
	g.recordGatewayEpochLocked(client)
	client.status = "online"
	addressNode.ID, addressNode.Status, addressNode.LastHeartbeatAt = id, client.status, &now
	if g.console != nil {
		g.console.Broadcast("node.status", g.nodeView(addressNode, now).heartbeatMessage())
	}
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
	case protocol.EdgeReceiptType:
		var edgeReceipt protocol.EdgeReceipt
		if json.Unmarshal(message.Payload, &edgeReceipt) == nil {
			g.acceptEdgeReceipt(client, edgeReceipt)
		}
	case protocol.ResponseReceiptType:
		var respReceipt protocol.ResponseReceipt
		if json.Unmarshal(message.Payload, &respReceipt) == nil {
			g.acceptResponseReceipt(client, respReceipt)
		}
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
		defer recoverBackground("AgentGateway.markOffline")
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
		q := g.db.Model(&store.Node{}).
			Where("id = ? AND status IN ?", client.nodeID, []string{"online", "degraded"})
		if dbHasColumn(g.db, &store.Node{}, "connected_server_id") {
			q = q.Where("connected_server_id = ?", g.serverID)
		}
		if client.gatewayEpoch > 0 && dbHasColumn(g.db, &store.Node{}, "gateway_epoch") {
			q = q.Where("gateway_epoch = ?", client.gatewayEpoch)
		}
		result := q.Updates(map[string]any{"status": "offline", "health_observation": nil, "queued_events": 0})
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
	if g.IsQuarantined(nodeID) {
		return nil
	}
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		if g.enqueueRemoteCommand(nodeID, "rules.apply", 0) {
			return nil
		}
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
	if g.ha != nil && g.db != nil && dbHasColumn(g.db, &store.Node{}, "connected_server_id") {
		var remoteNodes []store.Node
		if err := g.db.Select("id", "connected_server_id").
			Where("status IN ? AND connected_server_id <> '' AND connected_server_id <> ?", []string{"online", "degraded"}, g.serverID).
			Find(&remoteNodes).Error; err == nil {
			for _, rn := range remoteNodes {
				_ = g.ha.EnqueueCommand(context.Background(), rn.ConnectedServerID, rn.ID, "rules.apply", 0)
			}
		}
	}
}

func (g *AgentGateway) handleHello(client *agentConnection, message AgentEnvelope) {
	nodeID := client.nodeID
	var payload struct {
		Version           string                      `json:"version"`
		OS                string                      `json:"os"`
		Arch              string                      `json:"arch"`
		Role              string                      `json:"role"`
		QueuedEvents      *int                        `json:"queued_events"`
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
	client.supportsResponse = client.supportsResponse || hasResponseCapability(payload.Capabilities)
	client.isEdgeLite = client.isEdgeLite || isEdgeLiteCapabilities(payload.Role, payload.Capabilities)
	g.mu.Lock()
	client.canObserve = slices.Contains(payload.Capabilities, protocol.ObservationCapability)
	g.mu.Unlock()
	updates := map[string]any{
		"version": payload.Version, "os": payload.OS, "arch": payload.Arch,
		"capabilities": reportedCapabilities(payload.Capabilities, false),
	}
	if strings.TrimSpace(payload.Role) != "" {
		if role, ok := normalizeNodeRole(payload.Role); ok {
			updates["role"] = role
		}
	}
	if payload.QueuedEvents != nil && *payload.QueuedEvents >= 0 && *payload.QueuedEvents <= protocol.QueueCapacity {
		updates["queued_events"] = *payload.QueuedEvents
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
	if _, hasIfaces := updates["interfaces"]; hasIfaces {
		invalidateAllDomainProtectedSetCaches(g.db)
	} else if _, hasDom := updates["primary_domain_id"]; hasDom {
		invalidateAllDomainProtectedSetCaches(g.db)
	}
	if g.console != nil {
		g.console.Broadcast("node.capabilities", gin.H{"id": nodeID, "capabilities": json.RawMessage(updates["capabilities"].(datatypes.JSON))})
	}
	if client.supportsDarkIP && !g.IsQuarantined(nodeID) {
		_ = g.sendDarkIPApplyLocked(client)
	}
	if client.isEdgeLite && !g.IsQuarantined(nodeID) {
		_ = g.sendPotApplyLocked(client)
		g.syncEdgeRoutesIfPresentLocked(client)
	}
	if client.supportsResponse && !g.IsQuarantined(nodeID) {
		g.syncResponseLeasesIfActiveLocked(client)
	}
}

func hasResponseCapability(capabilities []string) bool {
	for _, capName := range capabilities {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(capName)), "response.") {
			return true
		}
	}
	return false
}

func isEdgeLiteCapabilities(role string, capabilities []string) bool {
	if strings.EqualFold(strings.TrimSpace(role), protocol.AgentRoleEdgeLite) {
		return true
	}
	return slices.Contains(capabilities, protocol.EdgeForwardCapability) && !slices.Contains(capabilities, protocol.PotReceiptCapability)
}

func (g *AgentGateway) syncEdgeRoutesIfPresentLocked(client *agentConnection) {
	if g.db == nil {
		return
	}
	var node store.Node
	if err := g.db.Select("labels").First(&node, "id = ?", client.nodeID).Error; err != nil || len(node.Labels) == 0 {
		return
	}
	var labels map[string]json.RawMessage
	if json.Unmarshal(node.Labels, &labels) != nil {
		return
	}
	if raw, ok := labels[nodeLabelEdgeRoutes]; ok && len(raw) > 2 {
		_ = g.sendEdgeApplyLocked(client)
	}
}

func (g *AgentGateway) syncResponseLeasesIfActiveLocked(client *agentConnection) {
	if g.db == nil || !dbHasTable(g.db, &store.ResponseLease{}) {
		return
	}
	var cnt int64
	if err := g.db.Model(&store.ResponseLease{}).
		Where("node_id = ? AND active_slot IS NOT NULL", client.nodeID).
		Count(&cnt).Error; err == nil && cnt > 0 {
		_ = g.sendResponseApplyLocked(client)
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
		Role                 string                       `json:"role"`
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
	var addressNode store.Node
	loadErr := g.db.First(&addressNode, "id = ?", nodeID).Error
	addrChanged := false
	prevIfaces := ""
	prevDomain := ""
	var addrUpdates map[string]any
	if loadErr == nil {
		prevAddr := nodeAddressSnapshot(addressNode)
		prevIfaces = string(addressNode.Interfaces)
		prevDomain = addressNode.PrimaryDomainID
		mergeNodeAddressReport(&addressNode, "", reportedIPs)
		addrUpdates = addressReportUpdates(addressNode)
		addrChanged = prevAddr != nodeAddressSnapshot(addressNode)
	}
	quarantined := g.IsQuarantined(nodeID)
	if !quarantined && loadErr == nil && addressNode.Status == nodeStatusQuarantined {
		g.markQuarantinedInMemory(nodeID, "persisted")
		quarantined = true
	}
	if quarantined {
		client.status = nodeStatusQuarantined
		qUpdates := map[string]any{
			"status":            nodeStatusQuarantined,
			"last_heartbeat_at": now,
			"queued_events":     0,
		}
		for k, v := range addrUpdates {
			qUpdates[k] = v
		}
		if err := g.db.Model(&store.Node{}).Where("id = ?", nodeID).Updates(qUpdates).Error; err == nil && addrChanged {
			invalidateAllDomainProtectedSetCaches(g.db)
		}
		addressNode.ID, addressNode.Status, addressNode.LastHeartbeatAt = nodeID, nodeStatusQuarantined, &now
		if g.console != nil {
			g.console.Broadcast("node.status", g.nodeView(addressNode, now).heartbeatMessage())
		}
		return false
	}
	client.supportsPotReceipt = client.supportsPotReceipt || slices.Contains(payload.Capabilities, protocol.PotReceiptCapability)
	client.supportsDarkIP = client.supportsDarkIP || hasDarkIPCapability(payload.Capabilities)
	client.supportsResponse = client.supportsResponse || hasResponseCapability(payload.Capabilities)
	client.isEdgeLite = client.isEdgeLite || isEdgeLiteCapabilities(payload.Role, payload.Capabilities)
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
	for k, v := range addrUpdates {
		updates[k] = v
	}
	protectedDirty := addrChanged
	if strings.TrimSpace(payload.Role) != "" {
		if role, ok := normalizeNodeRole(payload.Role); ok {
			updates["role"] = role
			addressNode.Role = role
		}
	}
	if payload.Interfaces != nil {
		normalizedIfaces := normalizeNodeInterfaces(payload.Interfaces)
		updates["interfaces"] = normalizedIfaces
		addressNode.Interfaces = normalizedIfaces
		if string(normalizedIfaces) != prevIfaces {
			protectedDirty = true
		}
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
			if resolvedID != prevDomain {
				protectedDirty = true
			}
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
	if protectedDirty {
		invalidateAllDomainProtectedSetCaches(g.db)
	}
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
	if g.IsQuarantined(nodeID) {
		return
	}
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
	if g.IsQuarantined(nodeID) {
		return nil
	}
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
		if g.enqueueRemoteCommand(nodeID, "sense.apply", 0) {
			return nil
		}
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
	if g.IsQuarantined(nodeID) {
		return nil
	}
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
		g.enqueueRemoteCommand(nodeID, "decoy.apply", 0)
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
	if g.quarantined != nil {
		delete(g.quarantined, nodeID)
	}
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

func (g *AgentGateway) IsQuarantined(nodeID string) bool {
	if g == nil || nodeID == "" {
		return false
	}
	g.mu.RLock()
	_, ok := g.quarantined[nodeID]
	g.mu.RUnlock()
	return ok
}

func (g *AgentGateway) QuarantineReason(nodeID string) string {
	if g == nil || nodeID == "" {
		return ""
	}
	g.mu.RLock()
	reason := g.quarantined[nodeID]
	g.mu.RUnlock()
	return reason
}

func (g *AgentGateway) markQuarantinedInMemory(nodeID, reason string) {
	if g == nil || nodeID == "" {
		return
	}
	if reason == "" {
		reason = "quarantined"
	}
	g.mu.Lock()
	if g.quarantined == nil {
		g.quarantined = map[string]string{}
	}
	g.quarantined[nodeID] = reason
	g.mu.Unlock()
}

func (g *AgentGateway) checkAndSyncDBQuarantineLocked(nodeID string) bool {
	if g == nil || nodeID == "" {
		return false
	}
	if g.IsQuarantined(nodeID) {
		return true
	}
	if g.db != nil {
		var rows []store.Node
		if res := g.db.Select("status").Where("id = ?", nodeID).Limit(1).Find(&rows); res.Error == nil && len(rows) > 0 && rows[0].Status == nodeStatusQuarantined {
			g.markQuarantinedInMemory(nodeID, "persisted")
			return true
		}
	}
	return false
}

func sanitizeQuarantinedGatewayPayload(nodeID, messageType string, payload any) (any, bool) {
	switch messageType {
	case "cmd.pot.apply":
		var rev int64
		if cmd, ok := payload.(protocol.PotApply); ok {
			rev = cmd.Revision
		}
		return protocol.PotApply{NodeID: nodeID, Revision: rev, Pots: []protocol.PotTarget{}}, true
	case protocol.DarkIPApplyCommand:
		var rev int64
		if cmd, ok := payload.(protocol.DarkIPApply); ok {
			rev = cmd.Revision
		}
		return protocol.DarkIPApply{NodeID: nodeID, Revision: rev, Leases: []protocol.DarkIPTarget{}}, true
	case "cmd.decoy.apply":
		return gin.H{"revision": time.Now().UnixNano(), "decoys": []protocol.DecoyTarget{}}, true
	case "cmd.rules.apply":
		return gin.H{"revision": int64(0), "rules": []detection.Rule{}, "digest": detection.Digest(nil)}, true
	case "cmd.sense.apply":
		return nil, false
	case "cmd.agent.upgrade":
		return nil, false
	default:
		return payload, true
	}
}

// QuarantineNode activates in-memory quarantine and strips any live gateway
// session of active honeypot configs, WAF traction HMAC secrets, Dark-IP leases,
// and decoys without altering the desired database rows.
func (g *AgentGateway) QuarantineNode(nodeID, reason string) {
	if g == nil || nodeID == "" {
		return
	}
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.setQuarantinedLocked(nodeID, reason)
}

func (g *AgentGateway) setQuarantinedLocked(nodeID, reason string) {
	if reason == "" {
		reason = "quarantined"
	}
	g.mu.Lock()
	if g.quarantined == nil {
		g.quarantined = map[string]string{}
	}
	g.quarantined[nodeID] = reason
	client := g.connections[nodeID]
	if client != nil {
		client.finishCheck(nil)
		client.status = nodeStatusQuarantined
		client.bootstrapDone = false
		client.pots = potDelivery{}
		client.darkIP = darkIPDelivery{}
		client.rules = ruleDelivery{}
		client.observedRules = false
	}
	g.mu.Unlock()
	if client != nil {
		client.gateway = g
		_ = client.write("cmd.pot.apply", protocol.PotApply{NodeID: nodeID, Revision: 0, Pots: []protocol.PotTarget{}})
		_ = client.write("cmd.decoy.apply", gin.H{"revision": time.Now().UnixNano(), "decoys": []protocol.DecoyTarget{}})
		if client.supportsDarkIP {
			_ = client.write(protocol.DarkIPApplyCommand, protocol.DarkIPApply{NodeID: nodeID, Revision: 0, Leases: []protocol.DarkIPTarget{}})
		}
	}
}

// UnquarantineNode clears in-memory quarantine and, if an Agent WebSocket
// session is live, restores rule/pot/decoy/sense/darkip configuration sync.
func (g *AgentGateway) UnquarantineNode(nodeID string) bool {
	if g == nil || nodeID == "" {
		return false
	}
	unlock := g.lockNode(nodeID)
	defer unlock()
	return g.clearQuarantinedLocked(nodeID)
}

func (g *AgentGateway) clearQuarantinedLocked(nodeID string) bool {
	g.mu.Lock()
	if g.quarantined != nil {
		delete(g.quarantined, nodeID)
	}
	if g.ingestLimiter != nil {
		g.ingestLimiter.resetNode(nodeID)
	}
	client := g.connections[nodeID]
	if client != nil {
		client.status = "online"
		client.pots = potDelivery{}
		client.darkIP = darkIPDelivery{}
		client.rules = ruleDelivery{}
	}
	g.mu.Unlock()
	if client == nil {
		return false
	}
	if g.db != nil {
		_ = g.sendDetectionRulesLocked(client)
		_ = g.sendPotApplyLocked(client)
		if client.supportsDarkIP {
			_ = g.sendDarkIPApplyLocked(client)
		}
		if client.isEdgeLite {
			g.syncEdgeRoutesIfPresentLocked(client)
		}
		if client.supportsResponse {
			g.syncResponseLeasesIfActiveLocked(client)
		}
		var decoys []store.Decoy
		if g.db.Where("node_id = ?", nodeID).Order("created_at").Find(&decoys).Error == nil {
			targets := make([]protocol.DecoyTarget, 0, len(decoys))
			for _, d := range decoys {
				targets = append(targets, decoyProtocolTarget(d))
			}
			_ = client.write("cmd.decoy.apply", gin.H{"revision": time.Now().UnixNano(), "decoys": targets})
		}
		if item, err := ensureNodeSenseConfig(g.db, nodeID); err == nil {
			if cfg, err := nodeSenseProtocolConfig(item); err == nil {
				_ = client.write("cmd.sense.apply", gin.H{"revision": time.Now().UnixNano(), "config": cfg})
			}
		}
	}
	return true
}

func (a *API) isNodeQuarantined(node store.Node) bool {
	if node.Status == nodeStatusQuarantined {
		if a.agents != nil {
			a.agents.markQuarantinedInMemory(node.ID, "persisted")
		}
		return true
	}
	if a.agents != nil && a.agents.IsQuarantined(node.ID) {
		return true
	}
	if node.Status == "" && node.ID != "" && a.db != nil && dbHasTable(a.db, &store.Node{}) {
		var rows []store.Node
		if res := a.db.Select("status").Where("id = ?", node.ID).Limit(1).Find(&rows); res.Error == nil && len(rows) > 0 && rows[0].Status == nodeStatusQuarantined {
			if a.agents != nil {
				a.agents.markQuarantinedInMemory(node.ID, "persisted")
			}
			return true
		}
	}
	return false
}

// guardQuarantinedAgentHeartbeat prevents legacy HTTP POST /agent/v1/heartbeat
// calls from overwriting a quarantined node's status back to "online" or "degraded".
func (a *API) guardQuarantinedAgentHeartbeat() gin.HandlerFunc {
	return func(c *gin.Context) {
		rawNode, exists := c.Get("agent.node")
		if !exists {
			c.Next()
			return
		}
		node, isNode := rawNode.(store.Node)
		if !isNode || !a.isNodeQuarantined(node) {
			c.Next()
			return
		}
		now := time.Now()
		if a.db != nil {
			_ = a.db.Model(&store.Node{}).Where("id = ?", node.ID).Updates(map[string]any{
				"status":             nodeStatusQuarantined,
				"last_heartbeat_at":  now,
				"health_observation": nil,
				"queued_events":      0,
			}).Error
		}
		ok(c, gin.H{"server_time": now.Unix(), "heartbeat_interval": 30, "status": nodeStatusQuarantined, "quarantined": true})
		c.Abort()
	}
}

func (a *API) applyNodeQuarantine(ctx context.Context, nodeID, reason string) (gin.H, string, int, string, error) {
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 512 {
		return nil, "", http.StatusBadRequest, "INVALID_ARGUMENT", errors.New("隔离原因不能超过 512 个字符")
	}
	if reason == "" {
		reason = "疑似失陷节点人工隔离"
	}
	if a.agents != nil {
		unlock := a.agents.lockNode(nodeID)
		defer unlock()
	}
	db := a.db.WithContext(ctx)
	var item store.Node
	if db.First(&item, "id = ?", nodeID).Error != nil || item.Status == "revoked" {
		return nil, "", http.StatusNotFound, "NODE_NOT_FOUND", errors.New("节点不存在")
	}
	beforeStatus := item.Status
	if err := db.Model(&store.Node{}).Where("id = ?", item.ID).Updates(map[string]any{
		"status":             nodeStatusQuarantined,
		"health_observation": nil,
		"queued_events":      0,
	}).Error; err != nil {
		return nil, "", http.StatusInternalServerError, "QUARANTINE_FAILED", errors.New("隔离节点失败")
	}
	invalidateAllDomainProtectedSetCaches(db)
	item.Status = nodeStatusQuarantined
	item.HealthObservation = nil
	item.QueuedEvents = 0

	if a.agents != nil {
		a.agents.setQuarantinedLocked(item.ID, reason)
	}
	if a.hub != nil {
		now := time.Now()
		var view nodeView
		if a.agents != nil {
			view = a.agents.nodeView(item, now)
		} else {
			view = disconnectedNode(item.ID, nodeStatusQuarantined)
		}
		a.hub.Broadcast("node.status", view.statusMessage())
	}
	return gin.H{
		"node_id":     item.ID,
		"status":      nodeStatusQuarantined,
		"quarantined": true,
		"reason":      reason,
	}, beforeStatus, http.StatusOK, "", nil
}

func (a *API) quarantineNode(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req struct {
		Reason string `json:"reason"`
	}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "隔离请求格式错误")
			return
		}
	}
	id := c.Param("id")
	res, beforeStatus, st, code, err := a.applyNodeQuarantine(c.Request.Context(), id, req.Reason)
	if err != nil {
		fail(c, st, code, err.Error())
		return
	}
	setAuditChange(c, "node_quarantine", id,
		gin.H{"status": beforeStatus},
		gin.H{"status": nodeStatusQuarantined, "quarantined": true, "reason": res["reason"]},
	)
	ok(c, res)
}

func (a *API) unquarantineNode(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var unlock func()
	if a.agents != nil {
		unlock = a.agents.lockNode(id)
	}

	var item store.Node
	if a.db.First(&item, "id = ?", id).Error != nil || item.Status == "revoked" {
		if unlock != nil {
			unlock()
		}
		fail(c, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	beforeStatus := item.Status
	liveSession := a.agents != nil && a.agents.Online(item.ID)
	nextStatus := "offline"
	updates := map[string]any{"status": nextStatus}
	if liveSession {
		nextStatus = "online"
		updates["status"] = nextStatus
		updates["pot_sync_status"] = "pending"
	}
	if err := a.db.Model(&store.Node{}).Where("id = ?", item.ID).Updates(updates).Error; err != nil {
		if unlock != nil {
			unlock()
		}
		fail(c, http.StatusInternalServerError, "UNQUARANTINE_FAILED", "解除节点隔离失败")
		return
	}
	invalidateAllDomainProtectedSetCaches(a.db)
	item.Status = nextStatus
	if a.agents != nil {
		a.agents.clearQuarantinedLocked(item.ID)
	} else {
		a.nodeIngestLimiter().resetNode(item.ID)
	}
	if unlock != nil {
		unlock()
	}

	setAuditChange(c, "node_quarantine", item.ID,
		gin.H{"status": beforeStatus, "quarantined": beforeStatus == nodeStatusQuarantined},
		gin.H{"status": nextStatus, "quarantined": false},
	)
	if a.hub != nil {
		now := time.Now()
		var view nodeView
		if a.agents != nil {
			view = a.agents.nodeView(item, now)
		} else {
			view = disconnectedNode(item.ID, nextStatus)
		}
		a.hub.Broadcast("node.status", view.statusMessage())
	}
	ok(c, gin.H{
		"node_id":     item.ID,
		"status":      nextStatus,
		"quarantined": false,
	})
}

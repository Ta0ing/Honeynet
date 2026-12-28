package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

type edgeDelivery struct {
	revision int64
	refID    string
	received bool
}

type brokerWaiter struct {
	role    string // "edge" | "sandbox"
	peerID  string
	conn    net.Conn
	doneCh  chan error
	addedAt time.Time
}

const (
	nodeLabelEdgeRoutes   = "_edge_routes"
	nodeLabelEdgeRevision = "_edge_revision"
	brokerPairTimeout     = 15 * time.Second
	maxBrokerWaiters      = 256
	maxEdgeTunnels        = 128
)

func (a *API) sweepBrokerWaitersLocked(now time.Time) {
	for k, w := range a.brokerWaiters {
		if now.Sub(w.addedAt) > brokerPairTimeout {
			delete(a.brokerWaiters, k)
			_ = w.conn.Close()
		}
	}
}

func edgeNodeHasRouteToSandbox(rawLabels datatypes.JSON, sandboxID string) bool {
	if len(rawLabels) == 0 || sandboxID == "" {
		return false
	}
	var labels map[string]json.RawMessage
	if json.Unmarshal(rawLabels, &labels) != nil {
		return false
	}
	rawRoutes, ok := labels[nodeLabelEdgeRoutes]
	if !ok || len(rawRoutes) == 0 {
		return false
	}
	var routes []protocol.EdgeTunnelRoute
	if json.Unmarshal(rawRoutes, &routes) != nil {
		return false
	}
	for _, r := range routes {
		if strings.TrimSpace(r.SandboxNodeID) == sandboxID {
			return true
		}
	}
	return false
}

func (a *API) ensureTunnelBroker() *tunnel.BrokerBridge {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	if a.tunnelBroker == nil {
		a.tunnelBroker = tunnel.NewBrokerBridge(tunnel.BrokerBridgeConfig{})
	}
	if a.brokerWaiters == nil {
		a.brokerWaiters = map[string]*brokerWaiter{}
	}
	return a.tunnelBroker
}

// isTunnelUpgradeRequest reports whether r requests the honeynet-tunnel-v1 upgrade bridge.
func isTunnelUpgradeRequest(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), protocol.EdgeTunnelALPN)
}

// tunnelUpgradeMiddleware intercepts Upgrade: honeynet-tunnel-v1 requests on :8443
// after strict mTLS peer authentication, allowing both edge_lite and sandbox nodes
// to bridge raw L4 streams through Server :8443.
func (a *API) tunnelUpgradeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !isTunnelUpgradeRequest(c.Request) {
			c.Next()
			return
		}
		a.handleTunnelUpgrade(c)
		c.Abort()
	}
}

func (a *API) handleTunnelUpgrade(c *gin.Context) {
	if c.Request.TLS == nil || len(c.Request.TLS.VerifiedChains) == 0 || len(c.Request.TLS.VerifiedChains[0]) == 0 {
		fail(c, http.StatusUnauthorized, "NODE_CERTIFICATE_REQUIRED", "隧道桥接需要有效 mTLS 客户端证书")
		return
	}
	leaf := c.Request.TLS.VerifiedChains[0][0]
	edgeID := tunnel.ExtractStrictEdgeNodeID(leaf)
	sbxID := nodepki.CertificateSandboxID(leaf)

	var role, selfID, targetID string
	switch {
	case nodepki.IsSandboxCertificate(leaf) && sbxID != "":
		role = "sandbox"
		selfID = sbxID
		targetID = firstNonEmptyString(c.GetHeader("X-Tunnel-Edge-ID"), c.Query("edge_node_id"), c.Query("edge_id"))
	case edgeID != "":
		role = "edge"
		selfID = edgeID
		targetID = firstNonEmptyString(c.GetHeader("X-Tunnel-Sandbox-ID"), c.Query("sandbox_node_id"), c.Query("sandbox_id"))
	default:
		fail(c, http.StatusUnauthorized, "TUNNEL_PEER_UNAUTHORIZED", "证书缺少有效的 SPIFFE node/sandbox 身份")
		return
	}
	if targetID == "" {
		fail(c, http.StatusBadRequest, "TUNNEL_TARGET_REQUIRED", "请提供对端节点标识 X-Tunnel-Sandbox-ID 或 X-Tunnel-Edge-ID")
		return
	}
	var node store.Node
	if a.db != nil && dbHasTable(a.db, &store.Node{}) {
		if err := a.db.Select("id", "status", "role", "primary_domain_id", "labels").First(&node, "id = ?", selfID).Error; err != nil || node.Status == "revoked" || node.Status == nodeStatusQuarantined {
			fail(c, http.StatusForbidden, "TUNNEL_NODE_REJECTED", "节点不存在、已吊销或已隔离")
			return
		}
		if node.Role == protocol.AgentRoleSandbox && role != "sandbox" {
			fail(c, http.StatusForbidden, "TUNNEL_ROLE_MISMATCH", "sandbox 节点必须使用包含 spiffe://honeynet/sandbox/<id> 的证书接入隧道")
			return
		}
		var peer store.Node
		if err := a.db.Select("id", "status", "role", "primary_domain_id", "labels").First(&peer, "id = ?", targetID).Error; err != nil || peer.Status == "revoked" || peer.Status == nodeStatusQuarantined {
			fail(c, http.StatusForbidden, "TUNNEL_TARGET_REJECTED", "对端节点不存在、已吊销或已隔离")
			return
		}
		if role == "edge" {
			if !edgeNodeHasRouteToSandbox(node.Labels, targetID) {
				fail(c, http.StatusForbidden, "TUNNEL_ROUTE_UNAUTHORIZED", "边缘节点未配置通往目标 sandbox 节点的隧道路由")
				return
			}
		} else {
			if !edgeNodeHasRouteToSandbox(peer.Labels, selfID) {
				fail(c, http.StatusForbidden, "TUNNEL_ROUTE_UNAUTHORIZED", "目标边缘节点未授权接入当前 sandbox 节点")
				return
			}
		}
	}

	pairKey := selfID + "|" + targetID
	if role == "sandbox" {
		pairKey = targetID + "|" + selfID
	}
	broker := a.ensureTunnelBroker()

	a.tunnelMu.Lock()
	a.sweepBrokerWaitersLocked(time.Now())
	if _, exists := a.brokerWaiters[pairKey]; !exists && len(a.brokerWaiters) >= maxBrokerWaiters {
		a.tunnelMu.Unlock()
		fail(c, http.StatusServiceUnavailable, "TUNNEL_BUSY", "隧道等待队列已满，请稍后重试")
		return
	}
	a.tunnelMu.Unlock()

	hijacker, ok := c.Writer.(http.Hijacker)
	if !ok {
		fail(c, http.StatusInternalServerError, "HIJACK_UNSUPPORTED", "当前连接不支持隧道升级")
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	if _, ok := conn.(*tls.Conn); !ok {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		_ = conn.Close()
		return
	}
	_ = rw

	a.tunnelMu.Lock()
	a.sweepBrokerWaitersLocked(time.Now())
	existing := a.brokerWaiters[pairKey]
	if existing == nil && len(a.brokerWaiters) >= maxBrokerWaiters {
		a.tunnelMu.Unlock()
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
		_ = conn.Close()
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+protocol.EdgeTunnelALPN+"\r\nConnection: Upgrade\r\n\r\n")
	if existing != nil && existing.role != role {
		delete(a.brokerWaiters, pairKey)
		a.tunnelMu.Unlock()

		var edgeConn, sbxConn net.Conn
		var eID, sID string
		if role == "edge" {
			edgeConn, eID = conn, selfID
			sbxConn, sID = existing.conn, existing.peerID
		} else {
			edgeConn, eID = existing.conn, existing.peerID
			sbxConn, sID = conn, selfID
		}
		bridgeErr := broker.Bridge(context.Background(), edgeConn, eID, sbxConn, sID)
		existing.doneCh <- bridgeErr
		return
	}
	// Replace any stale waiter from the same role.
	if existing != nil {
		_ = existing.conn.Close()
		close(existing.doneCh)
	}
	waiter := &brokerWaiter{
		role:    role,
		peerID:  selfID,
		conn:    conn,
		doneCh:  make(chan error, 1),
		addedAt: time.Now(),
	}
	a.brokerWaiters[pairKey] = waiter
	a.tunnelMu.Unlock()

	timer := time.NewTimer(brokerPairTimeout)
	defer timer.Stop()
	select {
	case <-waiter.doneCh:
	case <-timer.C:
		a.tunnelMu.Lock()
		if a.brokerWaiters[pairKey] == waiter {
			delete(a.brokerWaiters, pairKey)
		}
		a.tunnelMu.Unlock()
		_ = conn.Close()
	}
}

func (a *API) configureNodeEdgeRoutes(c *gin.Context) {
	nodeID := strings.TrimSpace(c.Param("id"))
	var req struct {
		Revision int64                      `json:"revision"`
		Tunnels  []protocol.EdgeTunnelRoute `json:"tunnels"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "边缘隧道路由参数无效")
		return
	}
	if len(req.Tunnels) > maxEdgeTunnels {
		fail(c, http.StatusBadRequest, "TOO_MANY_TUNNELS", "单节点边缘隧道路由数量超出上限")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	var node store.Node
	if err := db.First(&node, "id = ?", nodeID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "NODE_QUERY_FAILED", "查询节点失败")
		return
	}
	if node.Status == nodeStatusQuarantined {
		fail(c, http.StatusConflict, "NODE_QUARANTINED", "节点处于安全隔离状态，禁止下发边缘路由")
		return
	}

	// Validate every tunnel route and fail closed on any BindIP colliding with BuildProtectedSet.
	domainSet := []string{store.EffectiveDomainID(node.PrimaryDomainID)}
	for i := range req.Tunnels {
		t := &req.Tunnels[i]
		t.RouteID = strings.TrimSpace(t.RouteID)
		if t.RouteID == "" {
			t.RouteID = uuid.NewString()
		}
		t.NetworkDomainID = store.EffectiveDomainID(t.NetworkDomainID)
		if !slices.Contains(domainSet, t.NetworkDomainID) {
			domainSet = append(domainSet, t.NetworkDomainID)
		}
		t.Protocol = strings.ToLower(strings.TrimSpace(t.Protocol))
		if t.Protocol == "" {
			t.Protocol = "tcp"
		}
		if t.Protocol != "tcp" && t.Protocol != "udp" {
			fail(c, http.StatusBadRequest, "INVALID_PROTOCOL", "tunnel protocol 仅支持 tcp 或 udp")
			return
		}
		t.ListenMode = strings.ToLower(strings.TrimSpace(t.ListenMode))
		if t.ListenMode == "" {
			t.ListenMode = protocol.EdgeListenModePortBind
		}
		if t.ListenMode != protocol.EdgeListenModePortBind && t.ListenMode != protocol.EdgeListenModeDarkIPTProxy {
			fail(c, http.StatusBadRequest, "INVALID_LISTEN_MODE", "listen_mode 仅支持 port_bind 或 darkip_tproxy")
			return
		}
		if t.ListenPort < 0 || t.ListenPort > 65535 || (t.ListenMode == protocol.EdgeListenModePortBind && t.ListenPort == 0) {
			fail(c, http.StatusBadRequest, "INVALID_LISTEN_PORT", "listen_port 必须在 1-65535 之间（darkip_tproxy 允许 0）")
			return
		}
		if t.SandboxNodeID == "" || t.TargetPotID == "" {
			fail(c, http.StatusBadRequest, "TARGET_REQUIRED", "sandbox_node_id 和 target_pot_id 不能为空")
			return
		}
		if dbHasTable(db, &store.Node{}) {
			var sbx store.Node
			if err := db.Select("id", "status").First(&sbx, "id = ?", t.SandboxNodeID).Error; err != nil || sbx.Status == "revoked" || sbx.Status == nodeStatusQuarantined {
				fail(c, http.StatusBadRequest, "SANDBOX_NOT_FOUND", "目标 sandbox 节点不存在或不可用")
				return
			}
		}
		if dbHasTable(db, &store.PotInstance{}) {
			var pot store.PotInstance
			if err := db.Select("id", "node_id").First(&pot, "id = ? AND node_id = ?", t.TargetPotID, t.SandboxNodeID).Error; err != nil {
				fail(c, http.StatusBadRequest, "TARGET_POT_NOT_FOUND", "目标蜜罐实例不存在或不属于指定 sandbox 节点")
				return
			}
		}
		if strings.TrimSpace(t.BindIP) != "" {
			addr, err := steering.ParseCanonicalHostIP(t.BindIP)
			if err != nil {
				fail(c, http.StatusBadRequest, "INVALID_BIND_IP", err.Error())
				return
			}
			guard, _, gErr := a.buildDomainProtectedSet(db, t.NetworkDomainID, "")
			if gErr != nil {
				fail(c, http.StatusInternalServerError, "PROTECTED_SET_ERROR", "受保护地址集合校验失败")
				return
			}
			if guard != nil {
				if blocked, reason := guard.CheckDarkIP(addr); blocked {
					fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "bind_ip 命中受保护地址集合 ("+reason+")，已拒绝边缘路由下发")
					return
				}
			}
			t.BindIP = addr.String()
		}
		if t.MaxConns <= 0 {
			t.MaxConns = 1024
		}
		if t.IdleTimeoutSec <= 0 {
			t.IdleTimeoutSec = 120
		}
	}

	labels := map[string]any{}
	if len(node.Labels) > 0 {
		_ = json.Unmarshal(node.Labels, &labels)
	}
	rev := req.Revision
	if rev <= 0 {
		rev = time.Now().UnixNano()
	}
	labels[nodeLabelEdgeRoutes] = req.Tunnels
	labels[nodeLabelEdgeRevision] = rev
	encodedLabels, err := json.Marshal(labels)
	if err != nil {
		fail(c, http.StatusInternalServerError, "ENCODE_FAILED", "编码边缘路由配置失败")
		return
	}
	if err := db.Model(&store.Node{}).Where("id = ?", node.ID).Update("labels", datatypes.JSON(encodedLabels)).Error; err != nil {
		fail(c, http.StatusInternalServerError, "EDGE_ROUTE_SAVE_FAILED", "保存边缘路由配置失败")
		return
	}

	protected := []string{}
	for _, dID := range domainSet {
		guard, _, gErr := a.buildDomainProtectedSet(db, dID, "")
		if gErr == nil && guard != nil {
			for _, cidr := range guard.ProtectedCIDRStrings() {
				if !slices.Contains(protected, cidr) {
					protected = append(protected, cidr)
				}
			}
		}
	}
	cmd := protocol.EdgeForwardApply{
		NodeID:         node.ID,
		Revision:       rev,
		ProtectedCIDRs: protected,
		Tunnels:        req.Tunnels,
	}
	pushed := false
	queuedRemote := false
	if a.agents != nil {
		if err := a.agents.SendEdgeApply(node.ID); err == nil {
			pushed = true
		} else if a.agents.enqueueRemoteCommand(node.ID, "edge.apply", rev) {
			queuedRemote = true
		}
	}
	setAuditChange(c, "node_edge_routes", node.ID, nil, gin.H{"revision": rev, "tunnel_count": len(req.Tunnels), "pushed": pushed, "queued_remote": queuedRemote})
	ok(c, gin.H{"node_id": node.ID, "revision": rev, "tunnels": req.Tunnels, "pushed": pushed, "queued_remote": queuedRemote, "command": cmd})
}

func (g *AgentGateway) SendEdgeApply(nodeID string) error {
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		if g.enqueueRemoteCommand(nodeID, "edge.apply", 0) {
			return nil
		}
		return errNodeOffline
	}
	return g.sendEdgeApplyLocked(client)
}

func (g *AgentGateway) sendEdgeApplyLocked(client *agentConnection) error {
	if g.db == nil {
		return nil
	}
	var node store.Node
	if err := g.db.Select("id", "primary_domain_id", "labels").First(&node, "id = ?", client.nodeID).Error; err != nil {
		return err
	}
	labels := map[string]json.RawMessage{}
	if len(node.Labels) > 0 {
		_ = json.Unmarshal(node.Labels, &labels)
	}
	tunnels := []protocol.EdgeTunnelRoute{}
	if rawRoutes, ok := labels[nodeLabelEdgeRoutes]; ok {
		_ = json.Unmarshal(rawRoutes, &tunnels)
	}
	var rev int64
	if rawRev, ok := labels[nodeLabelEdgeRevision]; ok {
		_ = json.Unmarshal(rawRev, &rev)
	}
	if rev <= 0 {
		rev = time.Now().UnixNano()
	}
	protected := g.collectNodeProtectedCIDRs(client.nodeID)
	for _, t := range tunnels {
		if t.BindIP != "" {
			if _, err := netip.ParseAddr(t.BindIP); err != nil {
				continue
			}
		}
	}
	cmd := protocol.EdgeForwardApply{
		NodeID:         client.nodeID,
		Revision:       rev,
		ProtectedCIDRs: protected,
		Tunnels:        tunnels,
	}
	refID := uuid.NewString()
	client.edge = edgeDelivery{revision: rev, refID: refID}
	return client.writeWithID(refID, protocol.EdgeApplyCommand, cmd)
}

func (g *AgentGateway) acceptEdgeReceipt(client *agentConnection, r protocol.EdgeReceipt) {
	if r.NodeID != "" && r.NodeID != client.nodeID {
		return
	}
	client.edge.received = true
	if g.console != nil {
		g.console.Broadcast("steering.receipt", gin.H{
			"kind":             "edge_forward",
			"node_id":          client.nodeID,
			"applied_revision": r.AppliedRevision,
			"applied_digest":   r.AppliedDigest,
			"active_route_ids": r.ActiveRouteIDs,
			"status":           r.Status,
			"warnings":         r.Warnings,
			"error":            r.Error,
		})
	}
}

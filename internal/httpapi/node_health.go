package httpapi

import (
	"encoding/json"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

const nodeObservationTTL = 90 * time.Second // three heartbeat intervals

// Keep evidence from one heartbeat together. A handshake also changes
// last_heartbeat_at, so it cannot serve as the observation clock.
type nodeObservation struct {
	At             time.Time                `json:"at"`
	Healthy        *bool                    `json:"healthy"`
	PotRevision    int64                    `json:"pot_revision"`
	ListenerFailed bool                     `json:"listener_failed"`
	RuleDigest     string                   `json:"rule_digest"` // empty until verified
	Delivery       *protocol.DeliveryStatus `json:"delivery"`
	Forecast       *queueForecast           `json:"queue_forecast,omitempty"`
}

type nodeHealth struct {
	State      string     `json:"state"`
	Reason     string     `json:"reason"`
	ObservedAt *time.Time `json:"observed_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

type nodeView struct {
	store.Node
	PrimaryDomainName      string                      `json:"primary_domain_name,omitempty"`
	ParsedInterfaces       []protocol.NetworkInterface `json:"interfaces"`
	DomainBindings         []nodeDomainBindingView     `json:"domain_bindings,omitempty"`
	CanRecheck             bool                        `json:"can_recheck"`
	Health                 nodeHealth                  `json:"health"`
	Delivery               *protocol.DeliveryStatus    `json:"delivery"`
	Forecast               *queueForecast              `json:"queue_forecast,omitempty"`
	ForecastExpired        bool                        `json:"queue_forecast_expired,omitempty"`
	potObservationMismatch bool
}

func disconnectedNode(id, status string) nodeView {
	return nodeView{
		Node:   store.Node{Base: store.Base{ID: id}, Status: status},
		Health: nodeHealth{State: "unknown", Reason: "offline"},
	}
}

// Recheck the current session and targets at read time. No per-node database
// queries or expiry timers are needed, including during the disconnect grace.
func (g *AgentGateway) nodeView(node store.Node, now time.Time) nodeView {
	if node.TransportMode == "" {
		node.TransportMode = protocol.TransportDirect
	}
	if node.Role == "" {
		node.Role = protocol.AgentRoleFull
	}
	v := nodeView{
		Node:             node,
		ParsedInterfaces: decodeNodeInterfaces(node.Interfaces),
		Health:           nodeHealth{State: "unknown", Reason: "offline"},
	}
	v.QueuedEvents = 0
	if node.Status != "online" && node.Status != "degraded" {
		return v
	}
	var last time.Time
	var connected, observedRules bool
	if g != nil {
		g.mu.RLock()
		if client := g.connections[node.ID]; client != nil && client.generation == g.generations[node.ID] {
			connected = true
			v.CanRecheck = client.canObserve && client.bootstrapDone
			last, observedRules = client.observedAt, client.observedRules
		}
		g.mu.RUnlock()
	}
	var obs nodeObservation
	if json.Unmarshal(node.HealthObservation, &obs) != nil || obs.At.IsZero() {
		v.Health.Reason = "no_heartbeat"
		return v
	}
	if !connected {
		return v
	}
	if !obs.At.Equal(last) {
		v.Health.Reason = "no_heartbeat"
		return v
	}
	expires := obs.At.Add(nodeObservationTTL)
	v.Health.ObservedAt, v.Health.ExpiresAt = &obs.At, &expires
	// Check both wall time and the in-process monotonic clock. A backwards
	// clock adjustment must never extend the lifetime of an observation.
	if now.Before(obs.At) || !now.Before(expires) || now.Sub(last) >= nodeObservationTTL {
		v.Health.Reason = "stale_heartbeat"
		return v
	}
	// A recheck may contradict an earlier stop receipt without changing it.
	v.potObservationMismatch = obs.PotRevision <= 0 || obs.PotRevision != node.PotRevision || obs.ListenerFailed
	if node.QueuedEvents >= 0 && node.QueuedEvents <= protocol.QueueCapacity {
		v.QueuedEvents = node.QueuedEvents
	}
	if obs.Delivery.ValidFor(node.QueuedEvents) {
		v.Delivery = obs.Delivery
		if f := obs.Forecast; f != nil && node.QueuedEvents > 0 && !v.Delivery.High && !v.Delivery.WriteFailed {
			if now.Before(f.deadline(obs.At)) && now.Before(f.deadline(last)) {
				v.Forecast = f
			} else {
				v.ForecastExpired = true
			}
		}
	}
	if !observedRules {
		obs.RuleDigest = ""
	}
	v.Health.State, v.Health.Reason = v.estimateHealth(obs)
	return v
}

func (v nodeView) estimateHealth(obs nodeObservation) (string, string) {
	switch {
	case v.PotSyncStatus == "error" || obs.ListenerFailed && obs.PotRevision == v.PotRevision:
		return "unhealthy", "pots_error"
	case v.DetectionRuleStatus == "error":
		return "unhealthy", "rules_error"
	case v.Delivery != nil && v.Delivery.WriteFailed:
		return "unhealthy", "queue_write_failed"
	case obs.Healthy == nil || v.Delivery == nil:
		return "unknown", "incomplete_heartbeat"
	case v.potObservationMismatch || v.PotAppliedRevision != v.PotRevision || v.PotSyncStatus != "synced":
		return "unknown", "pots_unverified"
	case obs.RuleDigest == "" || obs.RuleDigest != v.DetectionRuleDigest || v.DetectionRuleStatus != "synced":
		return "unknown", "rules_unverified"
	case !*obs.Healthy:
		return "unhealthy", "agent_unhealthy"
	case v.Delivery.High:
		return "degraded", "queue_high"
	case v.Delivery.Failures >= protocol.UploadFailureThreshold:
		return "degraded", "upload_failures"
	default:
		return "healthy", "ok"
	}
}

func (v nodeView) statusMessage() gin.H {
	return gin.H{
		"id": v.ID, "status": v.Status, "health": v.Health, "can_recheck": v.CanRecheck,
		"delivery": v.Delivery, "queued_events": v.QueuedEvents,
		"queue_forecast": v.Forecast, "queue_forecast_expired": v.ForecastExpired,
	}
}

func (v nodeView) heartbeatMessage() gin.H {
	m := v.statusMessage()
	m["last_heartbeat_at"], m["ip"], m["address_mode"] = v.LastHeartbeatAt, v.IP, v.AddressMode
	m["public_ip"], m["public_ips"], m["private_ips"] = v.PublicIP, v.PublicIPs, v.PrivateIPs
	m["primary_domain_id"] = store.EffectiveDomainID(v.PrimaryDomainID)
	m["transport_mode"] = v.TransportMode
	m["interfaces"] = v.ParsedInterfaces
	m["dark_ip_revision"] = v.DarkIPRevision
	m["dark_ip_applied_revision"] = v.DarkIPAppliedRevision
	m["dark_ip_sync_status"] = v.DarkIPSyncStatus
	return m
}

func (a *API) agentHeartbeat(c *gin.Context) {
	node := c.MustGet("agent.node").(store.Node)
	var req struct {
		Version       string                      `json:"version"`
		IP            string                      `json:"ip"`
		IPs           []string                    `json:"ips"`
		Interfaces    []protocol.NetworkInterface `json:"interfaces"`
		TransportMode string                      `json:"transport_mode"`
		OS            string                      `json:"os"`
		Arch          string                      `json:"arch"`
		Healthy       bool                        `json:"healthy"`
	}
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "心跳格式错误")
		return
	}
	if len(req.Version) > 64 || len(req.OS) > 64 || len(req.Arch) > 64 || len(req.IPs) > 128 || len(req.Interfaces) > 64 {
		fail(c, 400, "INVALID_ARGUMENT", "心跳字段超过允许范围")
		return
	}
	// A legacy HTTP heartbeat has no session or command correlation. It must
	// neither supersede a live WebSocket nor renew its service observations.
	if a.agents != nil {
		unlock := a.agents.lockNode(node.ID)
		defer unlock()
		if a.agents.Online(node.ID) {
			ok(c, gin.H{"server_time": time.Now().Unix(), "heartbeat_interval": 30})
			return
		}
	}
	status := "online"
	if !req.Healthy {
		status = "degraded"
	}
	now := time.Now()
	hbUpdates := map[string]any{
		"version": req.Version, "os": req.OS, "arch": req.Arch,
		"status": status, "last_heartbeat_at": now, "health_observation": nil, "queued_events": 0,
	}
	if req.TransportMode != "" {
		hbUpdates["transport_mode"] = normalizeTransportMode(req.TransportMode)
	}
	if len(req.Interfaces) > 0 {
		hbUpdates["interfaces"] = normalizeNodeInterfaces(req.Interfaces)
	}
	reportedIPs := req.IPs
	if req.IP != "" {
		reportedIPs = append(append([]string(nil), reportedIPs...), req.IP)
	}
	prevAddr := nodeAddressSnapshot(node)
	mergeNodeAddressReport(&node, requestRemoteIP(c.Request), reportedIPs)
	for k, v := range addressReportUpdates(node) {
		hbUpdates[k] = v
	}
	if err := a.db.Model(&store.Node{}).Where("id = ?", node.ID).Updates(hbUpdates).Error; err == nil {
		if len(req.Interfaces) > 0 || prevAddr != nodeAddressSnapshot(node) {
			invalidateAllDomainProtectedSetCaches(a.db)
		}
	}
	node.Status, node.Version, node.OS, node.Arch, node.LastHeartbeatAt = status, req.Version, req.OS, req.Arch, &now
	a.hub.Broadcast("node.status", a.agents.nodeView(node, now))
	ok(c, gin.H{"server_time": now.Unix(), "heartbeat_interval": 30})
}

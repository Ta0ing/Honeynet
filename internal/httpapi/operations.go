package httpapi

import (
	"context"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func (a *API) operationsRoutes(authed *gin.RouterGroup) {
	ops := authed.Group("/operations")
	ops.GET("/posture", a.operationsPosture)
	staff := ops.Group("", requireRoles("admin", "operator"))
	staff.POST("/nodes/:id/recheck", a.recheckNode)
	a.piRoutes(staff).followupRoutes(staff)
}

// The dashboard reports managed nodes. Explicit IP evidence is loaded only
// for coverage briefings and follow-ups, never as part of the public posture.
type operationsTotals struct {
	Nodes    int `json:"nodes"`
	Coverage struct {
		Confirmed     int `json:"confirmed"`
		NoTarget      int `json:"no_target"`
		Unverified    int `json:"unverified"`
		PendingDecoys int `json:"pending_decoys"`
	} `json:"coverage"`
	Delivery struct {
		Unknown        int   `json:"unknown"`
		High           int   `json:"high"`
		WriteFailed    int   `json:"write_failed"`
		Failures       int   `json:"failures"`
		Approaching    int   `json:"approaching"`
		AwaitingSample int   `json:"awaiting_sample"`
		Attention      int   `json:"attention"`
		Queued         int64 `json:"queued"`
	} `json:"delivery"`
	Alerts       pendingAlertCounts `json:"alerts"`
	addresses    *addressCoverage
	interactions *piInteractionCoverage
	steering     *piSteeringSummary
}

type piSteeringSummary struct {
	NetworkDomains        int64 `json:"network_domains"`
	ActiveTractionLeases  int64 `json:"active_traction_leases"`
	ActiveDarkIPLeases    int64 `json:"active_darkip_leases"`
	ConflictYieldedLeases int64 `json:"conflict_yielded_leases"`
}

func (p *piSteeringSummary) enabled() bool {
	return p != nil && (p.NetworkDomains > 1 || p.ActiveTractionLeases > 0 || p.ActiveDarkIPLeases > 0 || p.ConflictYieldedLeases > 0)
}

func readPiSteeringSummary(tx *gorm.DB, now time.Time) *piSteeringSummary {
	if tx == nil {
		return nil
	}
	var out piSteeringSummary
	_ = tx.Model(&store.NetworkDomain{}).Count(&out.NetworkDomains).Error
	expCol, expBound := sqlClock(tx, "expires_at")
	_ = tx.Model(&store.TractionLease{}).
		Where("status = ? AND active_slot IS NOT NULL AND "+expCol+" > "+expBound, "active", now).
		Count(&out.ActiveTractionLeases).Error
	_ = tx.Model(&store.DarkIPLease{}).
		Where("status = ? AND active_slot IS NOT NULL", "active").
		Count(&out.ActiveDarkIPLeases).Error
	_ = tx.Model(&store.DarkIPLease{}).
		Where("status = ?", "conflict_yielded").
		Count(&out.ConflictYieldedLeases).Error
	if !out.enabled() {
		return nil
	}
	return &out
}

type operationsSnapshot struct {
	operationsTotals
	ObservedAt time.Time `json:"observed_at"`
	ValidUntil time.Time `json:"valid_until"`
	nodes      []nodePosture
}

type nodePosture struct {
	Status          string                   `json:"status"`
	ID              string                   `json:"node_id"`
	Name            string                   `json:"name"`
	Health          nodeHealth               `json:"health"`
	CanRecheck      bool                     `json:"can_recheck"`
	Coverage        string                   `json:"coverage"`
	Desired         int                      `json:"desired"`
	Running         int                      `json:"running"`
	PendingDecoys   int                      `json:"pending_decoys"`
	Queued          int                      `json:"queued_events"`
	Delivery        *protocol.DeliveryStatus `json:"delivery"`
	ForecastExpired bool                     `json:"queue_forecast_expired,omitempty"`
	Forecast        *queueForecast           `json:"queue_forecast,omitempty"`

	// Pi coverage only, never in the public posture.
	webDefense, webInteraction, webChat, aiTerminal bool
	decoyModel                                      string
}

type potCounts struct {
	NodeID                                  string
	Instances, Desired, Running, Mismatched int
}

func (a *API) operationsSnapshot(ctx context.Context) (operationsSnapshot, error) {
	return a.briefingSnapshot(ctx, false)
}

func (a *API) briefingSnapshot(ctx context.Context, includeAddresses bool) (operationsSnapshot, error) {
	return a.readSnapshot(ctx, includeAddresses, false)
}

func (a *API) readSnapshot(ctx context.Context, includeAddresses, includeInteractions bool) (operationsSnapshot, error) {
	var s operationsSnapshot
	err := a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		s, err = a.readOperations(tx, includeInteractions)
		if err != nil {
			return err
		}
		if includeInteractions {
			s.interactions = &piInteractionCoverage{}
		}
		if includeAddresses {
			s.addresses, err = readAddressCoverage(tx, s.nodes, s.interactions)
		}
		// An interaction-only check doesn't need an inventory. This also
		// keeps it available on a pre-inventory installation.
		if err == nil && s.addresses == nil && includeInteractions {
			_, err = matchScopeAddresses(tx, s.nodes, nil, s.interactions)
		}
		return err
	})
	// Don't hold the control-plane transaction across analytical store I/O.
	if err == nil && s.interactions.enabled() {
		s.interactions.Activity = a.piActivity(ctx, s.ObservedAt)
	}
	return s, err
}

func (a *API) readOperations(tx *gorm.DB, includeInteractions bool) (operationsSnapshot, error) {
	var s operationsSnapshot
	var nodes []store.Node
	var pots []potCounts
	var decoys []struct {
		NodeID  string
		Pending int
	}
	observed := time.Now()
	s.ObservedAt = observed.UTC()
	fields := []string{"id", "name", "status", "health_observation", "queued_events", "pot_revision", "pot_applied_revision",
		"pot_sync_status", "detection_rule_status", "detection_rule_digest"}
	if includeInteractions {
		fields = append(fields, "capabilities")
	}
	if err := tx.Select(fields).Where("status <> ?", "revoked").Find(&nodes).Error; err != nil {
		return s, err
	}
	if err := tx.Model(&store.PotInstance{}).Select(`node_id, COUNT(*) AS instances,
			SUM(CASE WHEN desired_status='running' THEN 1 ELSE 0 END) AS desired,
			SUM(CASE WHEN actual_status='running' THEN 1 ELSE 0 END) AS running,
			SUM(CASE WHEN actual_status=desired_status THEN 0 ELSE 1 END) AS mismatched`).
		Group("node_id").Scan(&pots).Error; err != nil {
		return s, err
	}
	if err := tx.Model(&store.Decoy{}).Select("node_id, COUNT(*) AS pending").
		Where("status = ? AND (actual_status IS NULL OR actual_status NOT IN ?)", "enabled", []string{"passive", "monitoring"}).
		Group("node_id").Scan(&decoys).Error; err != nil {
		return s, err
	}
	var err error
	s.Alerts, err = readPendingAlerts(tx, s.ObservedAt)
	if err != nil {
		return s, err
	}
	s.steering = readPiSteeringSummary(tx, s.ObservedAt)

	instances := make(map[string]potCounts, len(pots))
	for _, p := range pots {
		instances[p.NodeID] = p
	}
	pending := make(map[string]int, len(decoys))
	for _, d := range decoys {
		pending[d.NodeID] = d.Pending
	}
	s.Nodes = len(nodes)
	s.nodes = make([]nodePosture, 0, len(nodes))
	s.ValidUntil = s.ObservedAt.Add(nodeObservationTTL)
	for _, node := range nodes {
		v := a.agents.nodeView(node, observed)
		if expiry := v.Health.ExpiresAt; expiry != nil && expiry.After(s.ObservedAt) && expiry.Before(s.ValidUntil) {
			s.ValidUntil = *expiry
		}
		if v.Forecast != nil {
			if deadline := v.Forecast.deadline(*v.Health.ObservedAt); deadline.Before(s.ValidUntil) {
				s.ValidUntil = deadline
			}
		}
		p := instances[node.ID]
		item := nodePosture{
			ID: node.ID, Name: node.Name, Status: node.Status, Health: v.Health, CanRecheck: v.CanRecheck,
			Desired: p.Desired, Running: p.Running, PendingDecoys: pending[node.ID],
			Queued: v.QueuedEvents, Delivery: v.Delivery, Forecast: v.Forecast, ForecastExpired: v.ForecastExpired,
		}
		s.Coverage.PendingDecoys += item.PendingDecoys
		// A failed stop or removal is still work to verify, even if there
		// are no remaining targets. A brand-new empty node has no such work.
		empty := p.Instances == 0 && node.PotRevision == 1 && node.PotAppliedRevision == 0 && node.PotSyncStatus == "pending"
		synced := node.PotSyncStatus == "synced" && node.PotAppliedRevision == node.PotRevision
		switch {
		case p.Desired == 0 && p.Mismatched == 0 && (empty || synced) && !v.potObservationMismatch:
			s.Coverage.NoTarget++
			item.Coverage = "not_deployed"
			if p.Instances > 0 {
				item.Coverage = "stopped"
			}
		case p.Desired > 0 && p.Mismatched == 0 && (v.Health.State == "healthy" || v.Health.State == "degraded"):
			s.Coverage.Confirmed++
			item.Coverage = "confirmed"
		default:
			s.Coverage.Unverified++
			item.Coverage = "unverified"
		}
		if includeInteractions && p.Desired > 0 {
			item.readPiCapabilities(node.Capabilities)
		}
		if d := v.Delivery; d == nil {
			s.Delivery.Unknown++
		} else {
			s.Delivery.Queued += int64(item.Queued)
			if d.High {
				s.Delivery.High++
			}
			if d.WriteFailed {
				s.Delivery.WriteFailed++
			}
			if d.Failures >= protocol.UploadFailureThreshold {
				s.Delivery.Failures++
			}
			if item.Forecast != nil {
				s.Delivery.Approaching++
			}
			if item.ForecastExpired {
				s.Delivery.AwaitingSample++
			}
			if item.deliveryPriority() < deliveryUnknown {
				s.Delivery.Attention++
			}
		}
		s.nodes = append(s.nodes, item)
	}
	return s, nil
}

// Counters can overlap. A node appears only once, under its most urgent signal.
const deliveryUnknown = 4

func (n nodePosture) deliveryPriority() int {
	switch {
	case n.Delivery == nil:
		return deliveryUnknown
	case n.Delivery.WriteFailed:
		return 0
	case n.Delivery.High:
		return 1
	case n.Delivery.Failures >= protocol.UploadFailureThreshold:
		return 2
	case n.Forecast != nil || n.ForecastExpired:
		return 3
	default:
		return 5
	}
}

func (n nodePosture) priority(topic string) int {
	switch {
	case topic == "delivery":
		return n.deliveryPriority()
	case n.Coverage == "unverified" && n.Health.State == "unhealthy":
		return 0
	case n.Coverage == "unverified":
		return 1
	case n.PendingDecoys > 0:
		return 2
	case n.Coverage == "not_deployed":
		return 3
	case n.Coverage == "stopped":
		return 4
	default:
		return 5
	}
}

func (a *API) operationsPosture(c *gin.Context) {
	topic := c.DefaultQuery("topic", "coverage")
	if topic != "coverage" && topic != "delivery" {
		fail(c, 400, "INVALID_TOPIC", "请选择覆盖或投递巡检")
		return
	}
	s, err := a.operationsSnapshot(c.Request.Context())
	if err != nil {
		fail(c, 503, "POSTURE_UNAVAILABLE", "巡检数据暂不可用")
		return
	}
	sort.Slice(s.nodes, func(i, j int) bool {
		left, right := s.nodes[i], s.nodes[j]
		if l, r := left.priority(topic), right.priority(topic); l != r {
			return l < r
		}
		return left.ID < right.ID
	})
	p, size := page(c)
	start := s.Nodes
	if p-1 <= s.Nodes/size {
		start = (p - 1) * size
	}
	c.Header("Cache-Control", "no-store")
	result := pageResult(s.nodes[start:min(start+size, s.Nodes)], int64(s.Nodes), p, size)
	result["snapshot"] = s
	ok(c, result)
}

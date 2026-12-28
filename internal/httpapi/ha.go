package httpapi

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	haInstanceHeartbeatInterval = 5 * time.Second
	haInstanceStaleThreshold    = 20 * time.Second
	haLeaseTTL                  = 15 * time.Second
	haLeaseRenewInterval        = 5 * time.Second
	haOutboxPollInterval        = 250 * time.Millisecond
	haBroadcastPollInterval     = 250 * time.Millisecond
	haBroadcastRetentionRows    = uint64(5000)
	haBroadcastPruneEvery       = uint64(100)
	haLeaseSweepInterval        = 20 * time.Second

	haLeaseKeyBGP      = "bgp"
	haLeaseKeyUpgrades = "upgrades"
	haLeaseKeyWebhooks = "webhooks"
	haLeaseKeySweeper  = "sweeper"
)

// HACoordinator wires MySQL-backed replica registration, CAS leader election,
// cross-replica command outbox delivery, and console broadcast fan-out.
type HACoordinator struct {
	serverID string
	addr     string
	db       *gorm.DB
	hub      *Hub
	agents   *AgentGateway
	onSweep  func(context.Context, time.Time)

	mu           sync.RWMutex
	leaderStates map[string]bool
	lastSeq      uint64
	started      atomic.Bool
	startOnce    sync.Once
}

// SetLeaseSweeper registers a periodic leader-gated lease expiry callback.
func (h *HACoordinator) SetLeaseSweeper(fn func(context.Context, time.Time)) {
	if h == nil {
		return
	}
	h.onSweep = fn
}

// NewHACoordinator builds an HACoordinator. An empty serverID generates a
// transient UUID for the running process instance.
func NewHACoordinator(db *gorm.DB, serverID, addr string, hub *Hub, agents *AgentGateway) *HACoordinator {
	if serverID == "" {
		serverID = uuid.NewString()
	}
	return &HACoordinator{
		serverID:     serverID,
		addr:         addr,
		db:           db,
		hub:          hub,
		agents:       agents,
		leaderStates: map[string]bool{},
	}
}

// ServerID returns the unique replica identifier for this server process.
func (h *HACoordinator) ServerID() string {
	if h == nil {
		return ""
	}
	return h.serverID
}

// IsLeader returns whether this server instance currently holds the named CAS lease.
func (h *HACoordinator) IsLeader(leaseKey string) bool {
	if h == nil {
		return true
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.started.Load() {
		return true
	}
	return h.leaderStates[leaseKey]
}

// Heartbeat updates this server instance's liveness timestamp in server_instances.
func (h *HACoordinator) Heartbeat(ctx context.Context, now time.Time) error {
	if h == nil || h.db == nil || !dbHasTable(h.db, &store.ServerInstance{}) {
		return nil
	}
	row := store.ServerInstance{
		ID:              h.serverID,
		Addr:            h.addr,
		LastHeartbeatAt: now.UTC(),
	}
	return h.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"addr", "last_heartbeat_at"}),
	}).Create(&row).Error
}

// TryAcquireOrRenewLease performs atomic CAS leader election on server_leases.
func (h *HACoordinator) TryAcquireOrRenewLease(ctx context.Context, leaseKey string, now time.Time) (bool, error) {
	if h == nil || h.db == nil || !dbHasTable(h.db, &store.ServerLease{}) {
		return true, nil
	}
	now = now.UTC()
	expiresAt := now.Add(haLeaseTTL)
	db := h.db.WithContext(ctx)

	// 1. Renew if already held by self, or take over if expired.
	upd := db.Model(&store.ServerLease{}).
		Where("lease_key = ? AND (holder_id = ? OR expires_at <= ?)", leaseKey, h.serverID, now).
		Updates(map[string]any{
			"holder_id":  h.serverID,
			"expires_at": expiresAt,
			"updated_at": now,
		})
	if upd.Error != nil {
		h.setLeader(leaseKey, false)
		return false, upd.Error
	}
	if upd.RowsAffected == 1 {
		h.setLeader(leaseKey, true)
		return true, nil
	}

	// 2. Insert lease row if it does not exist yet.
	lease := store.ServerLease{
		LeaseKey:  leaseKey,
		HolderID:  h.serverID,
		ExpiresAt: expiresAt,
		UpdatedAt: now,
	}
	ins := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&lease)
	if ins.Error != nil {
		h.setLeader(leaseKey, false)
		return false, ins.Error
	}
	if ins.RowsAffected == 1 {
		h.setLeader(leaseKey, true)
		return true, nil
	}

	// 3. Re-read to confirm current holder (guards against duplicate insert races).
	var cur store.ServerLease
	if err := db.First(&cur, "lease_key = ?", leaseKey).Error; err != nil {
		h.setLeader(leaseKey, false)
		return false, err
	}
	won := cur.HolderID == h.serverID && cur.ExpiresAt.After(now)
	h.setLeader(leaseKey, won)
	return won, nil
}

func (h *HACoordinator) setLeader(key string, held bool) {
	h.mu.Lock()
	h.leaderStates[key] = held
	h.mu.Unlock()
}

// Start launches background heartbeats, CAS lease renewal, outbox polling, and
// cross-replica WebSocket broadcast fan-out.
func (h *HACoordinator) Start(ctx context.Context, onBGPLeader func(bool), onUpgradeLeader func(bool)) {
	if h == nil || h.db == nil {
		return
	}
	h.startOnce.Do(func() {
		now := time.Now().UTC()
		_ = h.Heartbeat(ctx, now)
		if dbHasTable(h.db, &store.ConsoleBroadcastLog{}) {
			var maxSeq uint64
			_ = h.db.Model(&store.ConsoleBroadcastLog{}).Select("COALESCE(MAX(seq), 0)").Scan(&maxSeq).Error
			h.mu.Lock()
			h.lastSeq = maxSeq
			h.mu.Unlock()
		}
		h.started.Store(true)

		bgpWon, _ := h.TryAcquireOrRenewLease(ctx, haLeaseKeyBGP, now)
		upgWon, _ := h.TryAcquireOrRenewLease(ctx, haLeaseKeyUpgrades, now)
		_, _ = h.TryAcquireOrRenewLease(ctx, haLeaseKeyWebhooks, now)
		_, _ = h.TryAcquireOrRenewLease(ctx, haLeaseKeySweeper, now)
		if onBGPLeader != nil {
			onBGPLeader(bgpWon)
		}
		if onUpgradeLeader != nil {
			onUpgradeLeader(upgWon)
		}

		go func() {
			defer recoverBackground("HACoordinator.loop")
			hbTicker := time.NewTicker(haInstanceHeartbeatInterval)
			leaseTicker := time.NewTicker(haLeaseRenewInterval)
			outboxTicker := time.NewTicker(haOutboxPollInterval)
			bcastTicker := time.NewTicker(haBroadcastPollInterval)
			sweepTicker := time.NewTicker(haLeaseSweepInterval)
			defer hbTicker.Stop()
			defer leaseTicker.Stop()
			defer outboxTicker.Stop()
			defer bcastTicker.Stop()
			defer sweepTicker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case t := <-hbTicker.C:
					_ = h.Heartbeat(ctx, t)
				case t := <-leaseTicker.C:
					prevBGP := h.IsLeader(haLeaseKeyBGP)
					prevUpg := h.IsLeader(haLeaseKeyUpgrades)
					nowBGP, _ := h.TryAcquireOrRenewLease(ctx, haLeaseKeyBGP, t)
					nowUpg, _ := h.TryAcquireOrRenewLease(ctx, haLeaseKeyUpgrades, t)
					_, _ = h.TryAcquireOrRenewLease(ctx, haLeaseKeyWebhooks, t)
					_, _ = h.TryAcquireOrRenewLease(ctx, haLeaseKeySweeper, t)
					if onBGPLeader != nil && nowBGP != prevBGP {
						onBGPLeader(nowBGP)
					}
					if onUpgradeLeader != nil && nowUpg != prevUpg {
						onUpgradeLeader(nowUpg)
					}
				case <-outboxTicker.C:
					h.DrainOutboxOnce(ctx)
				case <-bcastTicker.C:
					h.PollBroadcastsOnce(ctx)
				case t := <-sweepTicker.C:
					if h.onSweep != nil && h.IsLeader(haLeaseKeySweeper) {
						func() {
							defer recoverBackground("HACoordinator.leaseSweep")
							h.onSweep(ctx, t.UTC())
						}()
					}
				}
			}
		}()
	})
}

// EnqueueCommand writes a cross-replica command notification to server_command_outbox.
func (h *HACoordinator) EnqueueCommand(ctx context.Context, targetServerID, nodeID, cmdType string, minRev int64) error {
	if h == nil || h.db == nil || !dbHasTable(h.db, &store.ServerCommandOutbox{}) {
		return nil
	}
	row := store.ServerCommandOutbox{
		TargetServerID: targetServerID,
		NodeID:         nodeID,
		CmdType:        cmdType,
		MinRevision:    minRev,
		CreatedAt:      time.Now().UTC(),
	}
	return h.db.WithContext(ctx).Create(&row).Error
}

// DrainOutboxOnce processes pending commands targeting this server instance.
func (h *HACoordinator) DrainOutboxOnce(ctx context.Context) int {
	if h == nil || h.db == nil || h.agents == nil || !dbHasTable(h.db, &store.ServerCommandOutbox{}) {
		return 0
	}
	var cmds []store.ServerCommandOutbox
	if err := h.db.WithContext(ctx).
		Where("target_server_id = ?", h.serverID).
		Order("id ASC").Limit(100).Find(&cmds).Error; err != nil || len(cmds) == 0 {
		return 0
	}
	processed := 0
	for _, cmd := range cmds {
		switch cmd.CmdType {
		case "pot.apply":
			_ = h.agents.SendPotApply(cmd.NodeID)
		case "darkip.apply":
			_ = h.agents.SendDarkIPApply(cmd.NodeID)
		case "decoy.apply":
			_ = h.agents.SendDecoyApply(cmd.NodeID)
		case "sense.apply":
			_ = h.agents.SendSenseApply(cmd.NodeID)
		case "rules.apply":
			_ = h.agents.SendDetectionRules(cmd.NodeID)
		case "response.apply":
			_ = h.agents.SendResponseApply(cmd.NodeID)
		case "response.kill_switch":
			_ = h.agents.SendResponseKillSwitch(cmd.NodeID)
		case "edge.apply":
			_ = h.agents.SendEdgeApply(cmd.NodeID)
		}
		_ = h.db.WithContext(ctx).Delete(&store.ServerCommandOutbox{}, cmd.ID).Error
		processed++
	}
	return processed
}

type haBroadcastEnvelope struct {
	OriginServerID string          `json:"origin_server_id"`
	Data           json.RawMessage `json:"data"`
}

// AppendBroadcast persists a WebSocket notification for peer replicas to relay.
func (h *HACoordinator) AppendBroadcast(ctx context.Context, topic string, payload any) error {
	if h == nil || h.db == nil || !dbHasTable(h.db, &store.ConsoleBroadcastLog{}) {
		return nil
	}
	rawData, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	env, err := json.Marshal(haBroadcastEnvelope{
		OriginServerID: h.serverID,
		Data:           rawData,
	})
	if err != nil {
		return err
	}
	row := store.ConsoleBroadcastLog{
		Topic:     clampVARCHAR(topic, 64),
		Payload:   datatypes.JSON(env),
		CreatedAt: time.Now().UTC(),
	}
	if err := h.db.WithContext(ctx).Create(&row).Error; err != nil {
		return err
	}
	if row.Seq > haBroadcastRetentionRows && row.Seq%haBroadcastPruneEvery == 0 {
		cutoffSeq := row.Seq - haBroadcastRetentionRows
		_ = h.db.WithContext(ctx).Where("seq <= ?", cutoffSeq).Delete(&store.ConsoleBroadcastLog{}).Error
	}
	return nil
}

// PollBroadcastsOnce relays broadcast log entries created by sibling replicas.
func (h *HACoordinator) PollBroadcastsOnce(ctx context.Context) int {
	if h == nil || h.db == nil || h.hub == nil || !dbHasTable(h.db, &store.ConsoleBroadcastLog{}) {
		return 0
	}
	h.mu.RLock()
	since := h.lastSeq
	h.mu.RUnlock()

	var rows []store.ConsoleBroadcastLog
	if err := h.db.WithContext(ctx).Where("seq > ?", since).Order("seq ASC").Limit(200).Find(&rows).Error; err != nil || len(rows) == 0 {
		return 0
	}
	relayed := 0
	maxSeq := since
	for _, row := range rows {
		if row.Seq > maxSeq {
			maxSeq = row.Seq
		}
		var env haBroadcastEnvelope
		if json.Unmarshal(row.Payload, &env) != nil {
			continue
		}
		if env.OriginServerID == h.serverID {
			continue
		}
		h.hub.BroadcastLocal(row.Topic, env.Data)
		relayed++
	}
	h.mu.Lock()
	if maxSeq > h.lastSeq {
		h.lastSeq = maxSeq
	}
	h.mu.Unlock()
	return relayed
}

func (a *API) appendHABroadcast(topic string, payload any) {
	if a.ha != nil {
		_ = a.ha.AppendBroadcast(context.Background(), topic, payload)
	}
}

// CleanupOrphanNodes marks nodes offline ONLY when they belonged to this server
// instance, have no assigned server owner, or their owner replica is stale (>20s).
// Nodes actively held by live sibling server_instances replicas stay online.
func CleanupOrphanNodes(db *gorm.DB, selfServerID string, now time.Time) {
	if db == nil || !dbHasTable(db, &store.Node{}) {
		return
	}
	cutoff := now.UTC().Add(-haInstanceStaleThreshold)
	hasServerInstances := dbHasTable(db, &store.ServerInstance{})
	hasConnectedCol := dbHasColumn(db, &store.Node{}, "connected_server_id")

	// Preserve legacy single-node restart sweep when the schema lacks HA columns/tables.
	if !hasConnectedCol || !hasServerInstances {
		db.Model(&store.Node{}).
			Where("status IN ?", []string{"online", "degraded"}).
			Update("status", "offline")
		return
	}

	var liveServerIDs []string
	_ = db.Model(&store.ServerInstance{}).
		Where("last_heartbeat_at >= ? AND id <> ?", cutoff, selfServerID).
		Pluck("id", &liveServerIDs).Error

	q := db.Model(&store.Node{}).Where("status IN ?", []string{"online", "degraded"})
	if len(liveServerIDs) == 0 {
		// No live sibling replicas: safe to mark all nodes owned by self, unowned, or stale offline.
		if selfServerID == "" {
			q.Update("status", "offline")
			return
		}
		q.Where("connected_server_id = ? OR connected_server_id = '' OR last_heartbeat_at IS NULL OR last_heartbeat_at < ?", selfServerID, cutoff).
			Update("status", "offline")
		return
	}
	q.Where("connected_server_id = ? OR connected_server_id = '' OR connected_server_id NOT IN ? OR last_heartbeat_at IS NULL OR last_heartbeat_at < ?",
		selfServerID, liveServerIDs, cutoff).
		Update("status", "offline")
}

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/ingest"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (a *API) initIngestPipeline(ctx context.Context) error {
	if a.cfg.WALDir == "" {
		return nil
	}
	shardCount := ingest.DefaultShardCount()
	p, err := ingest.OpenPipeline(ingest.PipelineConfig{
		WAL: ingest.WALConfig{
			Dir:           a.cfg.WALDir,
			MaxTotalBytes: a.cfg.WALMaxBytes,
		},
		ShardCount:    shardCount,
		MaxBatch:      ingest.DefaultShardMaxBatch,
		FlushInterval: ingest.DefaultShardFlushInterval,
		PreInsertHook: func(hookCtx context.Context, shardID int, items []ingest.EventItem) error {
			return a.preCorrelateWALBatch(hookCtx, shardID, items)
		},
		Processor: &serverIngestProcessor{api: a},
	})
	if err != nil {
		return err
	}
	if err := p.Start(ctx); err != nil {
		_ = p.Close()
		return err
	}
	a.ingestPipeline = p
	reg := a.ensureMetrics()
	reg.IngestWALCapacityBytes.Set(float64(a.cfg.WALMaxBytes))
	if !a.managedShutdown {
		go func() {
			defer recoverBackground("ingestPipeline.Close")
			<-ctx.Done()
			_ = p.Close()
		}()
	}
	return nil
}

func attackEventToWALItem(ev store.AttackEvent, domainID string) ingest.EventItem {
	return ingest.EventItem{
		EventID:       ev.EventID,
		NodeID:        ev.NodeID,
		DomainID:      store.EffectiveDomainID(domainID),
		PotID:         ev.PotID,
		DecoyID:       ev.DecoyID,
		Service:       ev.Service,
		EventType:     ev.EventType,
		EventTime:     ev.Timestamp,
		IngestedAt:    ev.CreatedAt,
		SourceIP:      ev.SrcIP,
		SourcePort:    uint16(max(0, min(65535, ev.SrcPort))),
		TargetIP:      ev.DstIP,
		TargetPort:    uint16(max(0, min(65535, ev.DstPort))),
		Geo:           ev.Geo,
		ASN:           ev.ASN,
		SessionID:     ev.SessionID,
		RawPacket:     ev.RawPacket,
		Payload:       json.RawMessage(ev.Payload),
		Tags:          json.RawMessage(ev.Tags),
		Detections:    json.RawMessage(ev.Detections),
		AgentRuleRev:  ev.AgentRuleRevision,
		ServerRuleRev: ev.ServerRuleRevision,
	}
}

func walItemToAttackEvent(it ingest.EventItem) store.AttackEvent {
	created := it.IngestedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	payload := it.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	tags := it.Tags
	if len(tags) == 0 {
		tags = json.RawMessage("[]")
	}
	dets := it.Detections
	if len(dets) == 0 {
		dets = json.RawMessage("[]")
	}
	return store.AttackEvent{
		EventID:            it.EventID,
		NodeID:             it.NodeID,
		PotID:              it.PotID,
		DecoyID:            it.DecoyID,
		Service:            it.Service,
		EventType:          it.EventType,
		Timestamp:          it.EventTime,
		SrcIP:              it.SourceIP,
		SrcPort:            int(it.SourcePort),
		DstIP:              it.TargetIP,
		DstPort:            int(it.TargetPort),
		Geo:                it.Geo,
		ASN:                it.ASN,
		RawPacket:          it.RawPacket,
		Payload:            datatypes.JSON(payload),
		Tags:               datatypes.JSON(tags),
		Detections:         datatypes.JSON(dets),
		AgentRuleRevision:  it.AgentRuleRev,
		ServerRuleRevision: it.ServerRuleRev,
		SessionID:          it.SessionID,
		CreatedAt:          created,
	}
}

const (
	preCorrEntryTTL   = 15 * time.Minute
	preCorrMaxEntries = 16384
)

type preCorrEntry struct {
	res        correlation.ProcessResult
	baseAlerts int
	storedAt   time.Time
}

func (a *API) storePreCorrAt(eventID string, entry preCorrEntry, now time.Time, ttl time.Duration, maxEntries int) {
	if eventID == "" {
		return
	}
	if ttl <= 0 {
		ttl = preCorrEntryTTL
	}
	if maxEntries <= 0 {
		maxEntries = preCorrMaxEntries
	}
	entry.storedAt = now
	a.preCorrMu.Lock()
	if a.preCorrByEvent == nil {
		a.preCorrByEvent = make(map[string]any, 64)
	}
	if _, exists := a.preCorrByEvent[eventID]; !exists && len(a.preCorrByEvent) >= maxEntries {
		a.prunePreCorrLocked(now, ttl, maxEntries)
	}
	a.preCorrByEvent[eventID] = entry
	a.preCorrMu.Unlock()
}

func (a *API) prunePreCorrLocked(now time.Time, ttl time.Duration, maxEntries int) {
	if len(a.preCorrByEvent) == 0 {
		return
	}
	for id, raw := range a.preCorrByEvent {
		entry, ok := raw.(preCorrEntry)
		if !ok {
			delete(a.preCorrByEvent, id)
			continue
		}
		if !entry.storedAt.IsZero() && now.Sub(entry.storedAt) >= ttl {
			delete(a.preCorrByEvent, id)
		}
	}
	if maxEntries <= 0 || len(a.preCorrByEvent) < maxEntries {
		return
	}
	target := max(maxEntries-max(maxEntries/8, 1), 0)
	type cand struct {
		id       string
		storedAt time.Time
	}
	cands := make([]cand, 0, len(a.preCorrByEvent))
	for id, raw := range a.preCorrByEvent {
		var ts time.Time
		if entry, ok := raw.(preCorrEntry); ok {
			ts = entry.storedAt
		}
		cands = append(cands, cand{id: id, storedAt: ts})
	}
	slices.SortFunc(cands, func(x, y cand) int {
		if !x.storedAt.Equal(y.storedAt) {
			return x.storedAt.Compare(y.storedAt)
		}
		if x.id < y.id {
			return -1
		}
		if x.id > y.id {
			return 1
		}
		return 0
	})
	for _, c := range cands {
		if len(a.preCorrByEvent) <= target {
			break
		}
		delete(a.preCorrByEvent, c.id)
	}
}

func (a *API) preCorrelateWALBatch(ctx context.Context, shardID int, items []ingest.EventItem) error {
	if len(items) == 0 {
		return nil
	}
	now := time.Now().UTC()
	a.preCorrMu.Lock()
	a.prunePreCorrLocked(now, preCorrEntryTTL, preCorrMaxEntries)
	a.preCorrMu.Unlock()
	eventIDs := make([]string, 0, len(items))
	for _, it := range items {
		eventIDs = append(eventIDs, it.EventID)
	}
	skipByID := map[string]bool{}
	if a.db != nil && dbHasTable(a.db, &store.EventReceipt{}) {
		var existing []store.EventReceipt
		if err := a.db.WithContext(ctx).Where("event_id IN ?", eventIDs).Find(&existing).Error; err == nil {
			ownerByID := make(map[string]store.EventReceipt, len(existing))
			for _, r := range existing {
				ownerByID[r.EventID] = r
			}
			for _, it := range items {
				if rc, ok := ownerByID[it.EventID]; ok {
					if rc.NodeID != it.NodeID || rc.ProcessedAt != nil {
						skipByID[it.EventID] = true
					}
				}
			}
		}
	}
	seenInBatch := make(map[string]string, len(items))
	qdb := a.db
	if qdb != nil {
		qdb = qdb.WithContext(ctx)
	}
	for i := range items {
		it := &items[i]
		if skipByID[it.EventID] {
			continue
		}
		if _, dup := seenInBatch[it.EventID]; dup {
			continue
		}
		seenInBatch[it.EventID] = it.NodeID
		ev := walItemToAttackEvent(*it)
		var dets []map[string]any
		if len(ev.Detections) > 0 {
			_ = json.Unmarshal(ev.Detections, &dets)
		}
		baseAlerts := len(dets)
		res := a.runCorrelationEvent(qdb, shardID, ev, baseAlerts)
		a.storePreCorrAt(it.EventID, preCorrEntry{res: res, baseAlerts: baseAlerts}, now, preCorrEntryTTL, preCorrMaxEntries)
		if !res.Skipped && res.Episode != nil && res.Episode.State.ID != "" {
			it.Payload = attachEpisodeIDToPayload(it.Payload, res.Episode.State.ID)
		}
	}
	return nil
}

func attachEpisodeIDToPayload(raw json.RawMessage, episodeID string) json.RawMessage {
	if episodeID == "" {
		return raw
	}
	pm := map[string]any{}
	if len(raw) > 0 {
		if json.Unmarshal(raw, &pm) != nil {
			return raw
		}
	}
	pm["episode_id"] = episodeID
	encoded, err := json.Marshal(pm)
	if err != nil {
		return raw
	}
	return json.RawMessage(encoded)
}

func readEpisodeIDFromPayload(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var pm map[string]any
	if json.Unmarshal(raw, &pm) != nil {
		return ""
	}
	if s, ok := pm["episode_id"].(string); ok && s != "" {
		return s
	}
	if corr, ok := pm["correlation"].(map[string]any); ok {
		if s, ok := corr["episode_id"].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func (a *API) clearPreCorrForItems(items []ingest.EventItem) {
	if len(items) == 0 {
		return
	}
	a.preCorrMu.Lock()
	for _, it := range items {
		delete(a.preCorrByEvent, it.EventID)
	}
	a.preCorrMu.Unlock()
}

type serverIngestProcessor struct {
	api *API
}

func (p *serverIngestProcessor) ProcessBatch(ctx context.Context, shardID int, items []ingest.EventItem) error {
	if len(items) == 0 {
		return nil
	}
	a := p.api
	db := a.db.WithContext(ctx)

	eventIDs := make([]string, 0, len(items))
	receipts := make([]store.EventReceipt, 0, len(items))
	now := time.Now().UTC()
	for _, it := range items {
		eventIDs = append(eventIDs, it.EventID)
		receipts = append(receipts, store.EventReceipt{
			EventID:    it.EventID,
			NodeID:     it.NodeID,
			ReceivedAt: now,
		})
	}

	// 1. Bulk INSERT IGNORE receipts and single bulk SELECT to verify ownership
	//    and strictly reject cross-node event_id spoofing.
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipts).Error; err != nil {
		return err
	}
	var existingReceipts []store.EventReceipt
	if err := db.Where("event_id IN ?", eventIDs).Find(&existingReceipts).Error; err != nil {
		return err
	}
	receiptByID := make(map[string]store.EventReceipt, len(existingReceipts))
	for _, r := range existingReceipts {
		receiptByID[r.EventID] = r
	}

	toProcess := make([]store.AttackEvent, 0, len(items))
	spoofed := make([]ingest.EventItem, 0)
	for _, it := range items {
		rc, ok := receiptByID[it.EventID]
		if !ok {
			continue
		}
		if rc.NodeID != it.NodeID {
			spoofed = append(spoofed, it)
			continue
		}
		if rc.ProcessedAt != nil {
			continue
		}
		toProcess = append(toProcess, walItemToAttackEvent(it))
	}
	for _, sp := range spoofed {
		if dbHasTable(db, &store.AuditLog{}) {
			detail, _ := json.Marshal(map[string]any{
				"event_id": sp.EventID,
				"node_id":  sp.NodeID,
				"reason":   "cross_node_event_id_spoof_rejected",
			})
			_ = db.Create(&store.AuditLog{
				Base:     store.NewBase(),
				Username: "system:ingest-wal",
				Action:   "SPOOF_REJECT",
				Object:   "/agent/v1/events:batch",
				Detail:   datatypes.JSON(detail),
			}).Error
		}
	}
	if len(toProcess) == 0 {
		a.clearPreCorrForItems(items)
		return nil
	}

	// 2. Bulk event persistence (ClickHouse batch or SQLite/MySQL compat batch).
	reg := a.ensureMetrics()
	if a.analytics != nil {
		chBatch := make([]analytics.Event, 0, len(toProcess))
		epByEvent := make(map[string]string, len(toProcess))
		a.preCorrMu.Lock()
		for _, ev := range toProcess {
			if raw, ok := a.preCorrByEvent[ev.EventID]; ok {
				if entry, ok := raw.(preCorrEntry); ok && !entry.res.Skipped && entry.res.Episode != nil {
					epByEvent[ev.EventID] = entry.res.Episode.State.ID
				}
			}
		}
		a.preCorrMu.Unlock()
		for _, ev := range toProcess {
			chEv := analytics.FromAttackEvent(ev)
			chEv.EpisodeID = epByEvent[ev.EventID]
			if chEv.EpisodeID == "" {
				chEv.EpisodeID = readEpisodeIDFromPayload(ev.Payload)
			}
			chBatch = append(chBatch, chEv)
		}
		reg.ClickHouseBatchSize.Set(float64(len(chBatch)))
		if err := a.analytics.InsertEvents(ctx, chBatch); err != nil {
			reg.ClickHouseFlushErrorsTotal.Inc()
			return err
		}
	} else {
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&toProcess).Error; err != nil {
			return err
		}
	}

	// 3. Single batched MySQL transaction for business effects, correlation convergence,
	//    automated episode response escalation, and marking event_receipts.processed_at.
	var (
		allAlerts     []store.Alert
		allRelated    []store.AttackEvent
		allCorr       []correlation.ProcessResult
		allCanaryWS   []any
		allTractionWS []store.TractionLease
		allResponseWS []store.ResponseLease
	)
	consumedPreCorr := make([]string, 0, len(toProcess))
	err := db.Transaction(func(tx *gorm.DB) error {
		for _, ev := range toProcess {
			if ev.DecoyID != "" && len(ev.EventType) >= 6 && ev.EventType[:6] == "decoy." {
				if err := recordDecoyHit(tx, ev.DecoyID, ev.NodeID, ev.Timestamp); err != nil {
					return err
				}
			}
			alerts, err := a.createAlertAndIOC(ctx, tx, ev, nil)
			if err != nil {
				return err
			}
			allAlerts = append(allAlerts, alerts...)
			canaryAlert, canaryWS, err := a.processCanaryPivotEffects(tx, ev)
			if err != nil {
				return err
			}
			if canaryAlert != nil {
				allAlerts = append(allAlerts, *canaryAlert)
				alerts = append(alerts, *canaryAlert)
			}
			if canaryWS != nil {
				allCanaryWS = append(allCanaryWS, canaryWS)
			}
			related, relatedAlerts, err := a.matchNetworkDecoys(ctx, tx, ev, nil)
			if err != nil {
				return err
			}
			allRelated = append(allRelated, related...)
			allAlerts = append(allAlerts, relatedAlerts...)
			alerts = append(alerts, relatedAlerts...)
			triggered := a.evaluateTractionOnEvent(ctx, tx, ev, alerts)
			allTractionWS = append(allTractionWS, triggered...)

			var corrRes correlation.ProcessResult
			a.preCorrMu.Lock()
			rawPre, hasPre := a.preCorrByEvent[ev.EventID]
			a.preCorrMu.Unlock()
			if hasPre {
				entry := rawPre.(preCorrEntry)
				corrRes = entry.res
				// Copy Episode before adjusting AlertCount so a transient DB error
				// retry reading the preserved preCorrByEvent entry never double-counts.
				if !corrRes.Skipped && corrRes.Episode != nil && len(alerts) > entry.baseAlerts {
					epCopy := *corrRes.Episode
					epCopy.StoreModel.AlertCount += len(alerts) - entry.baseAlerts
					corrRes.Episode = &epCopy
				}
				consumedPreCorr = append(consumedPreCorr, ev.EventID)
			} else {
				corrRes = a.runCorrelationEvent(tx, shardID, ev, len(alerts))
			}
			if err := a.persistCorrelationResult(tx, corrRes); err != nil {
				return err
			}
			allCorr = append(allCorr, corrRes)
			if !corrRes.Skipped && corrRes.Episode != nil {
				escLeases := a.evaluateResponsePoliciesOnEpisode(ctx, tx, corrRes.Episode.StoreModel, ev.NodeID)
				allResponseWS = append(allResponseWS, escLeases...)
			}

			doneAt := time.Now().UTC()
			if err := tx.Model(&store.EventReceipt{}).
				Where("event_id = ? AND node_id = ? AND processed_at IS NULL", ev.EventID, ev.NodeID).
				Updates(map[string]any{"processed_at": doneAt, "last_error": ""}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.clearPreCorrForItems(items)

	// 4. Fan out notifications & conflict-yield reactions after durable commit.
	if a.alerts != nil {
		a.alerts.Notify()
	}
	for _, ev := range toProcess {
		if ev.EventType == protocol.DarkIPConflictEvent && a.agents != nil {
			pm := map[string]any{}
			_ = json.Unmarshal(ev.Payload, &pm)
			var et []string
			_ = json.Unmarshal(ev.Tags, &et)
			pv := protocol.ReadProvenance(pm, et)
			yieldIP := pv.MigratedIP
			if yieldIP == "" {
				yieldIP = ev.DstIP
			}
			reason, _ := pm["reason"].(string)
			a.agents.handleDarkIPConflictYield(ev.NodeID, pv.LeaseID, yieldIP, reason)
		}
		if a.hub != nil {
			a.hub.Broadcast("event.new", a.realtimeEventView(ev))
		}
	}
	if a.hub != nil {
		for _, al := range allAlerts {
			a.hub.Broadcast("alert.new", al)
		}
		for _, rel := range allRelated {
			a.hub.Broadcast("event.new", a.realtimeEventView(rel))
		}
		for _, ws := range allCanaryWS {
			a.hub.Broadcast("canary.triggered", ws)
		}
	}
	if len(allTractionWS) > 0 {
		if a.steering != nil {
			a.steering.Notify()
		}
		if a.hub != nil {
			for _, lease := range allTractionWS {
				a.hub.Broadcast("steering.lease", ginHLease(lease))
			}
		}
	}
	for _, cr := range allCorr {
		a.broadcastCorrelationResult(cr)
	}
	a.dispatchEscalatedResponseLeases(allResponseWS)
	if a.ingestPipeline != nil {
		st := a.ingestPipeline.Stats()
		reg.IngestWALUsedBytes.Set(float64(st.WAL.UnconsumedBytes))
		reg.IngestWALCapacityBytes.Set(float64(st.WAL.MaxTotalBytes))
	}
	return nil
}

func ginHLease(lease store.TractionLease) map[string]any {
	return map[string]any{
		"kind":              "traction",
		"id":                lease.ID,
		"network_domain_id": store.EffectiveDomainID(lease.DomainID),
		"status":            lease.Status,
	}
}

func isWALBackpressure(err error) bool {
	return errors.Is(err, ingest.ErrWALBackpressure)
}

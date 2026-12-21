package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/threatintel"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type eventInput struct {
	EventID   string `json:"event_id"`
	PotID     string `json:"pot_id"`
	DecoyID   string `json:"decoy_id"`
	Service   string `json:"service"`
	EventType string `json:"event_type"`
	TS        int64  `json:"ts"`
	Src       struct {
		IP   string `json:"ip"`
		Port int    `json:"port"`
	} `json:"src"`
	Dst struct {
		IP   string `json:"ip"`
		Port int    `json:"port"`
	} `json:"dst"`
	Geo          string          `json:"geo"`
	ASN          string          `json:"asn"`
	RawPacket    string          `json:"raw_packet"`
	Payload      json.RawMessage `json:"payload"`
	Tags         json.RawMessage `json:"tags"`
	Detections   []detection.Hit `json:"detections"`
	RuleRevision int64           `json:"rule_revision"`
}

// eventRejection extends the original reject response without breaking older
// Agents. Fatal is omitted for retryable failures and batch-local duplicates;
// a newer Agent may move only fatal rejections to its local dead-letter file.
type eventRejection struct {
	EventID string `json:"event_id"`
	Reason  string `json:"reason"`
	Fatal   bool   `json:"fatal,omitempty"`
}

func rejectEvent(eventID, reason string, fatal bool) eventRejection {
	return eventRejection{EventID: eventID, Reason: reason, Fatal: fatal}
}

// Bound the number of decoded structs as well as request bytes. A small
// compressed array can otherwise expand to hundreds of thousands of objects.
func decodeEventBatch(data []byte) []eventInput {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return nil
	}
	var inputs []eventInput
	for decoder.More() {
		var input eventInput
		if len(inputs) == protocol.MaxBatchEvents || decoder.Decode(&input) != nil {
			return nil
		}
		inputs = append(inputs, input)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return inputs
}

func (a *API) ingestEvents(c *gin.Context) {
	reader := http.MaxBytesReader(c.Writer, c.Request.Body, protocol.MaxBatchWireBytes)
	if strings.EqualFold(c.GetHeader("Content-Encoding"), "gzip") {
		gzipReader, err := gzip.NewReader(reader)
		if err != nil {
			fail(c, 400, "INVALID_GZIP", "事件批次压缩格式无效")
			return
		}
		defer gzipReader.Close()
		reader = http.MaxBytesReader(c.Writer, gzipReader, protocol.MaxBatchJSONBytes)
	}
	// Read through EOF to enforce both limits and validate the gzip trailer
	// before any receipt or business side effect can be committed.
	data, err := io.ReadAll(reader)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(c, http.StatusRequestEntityTooLarge, "BATCH_TOO_LARGE", "事件批次超过字节限制")
		return
	}
	if err != nil {
		fail(c, 400, "INVALID_BATCH", "事件批次读取失败")
		return
	}
	inputs := decodeEventBatch(data)
	if len(inputs) == 0 {
		fail(c, 400, "INVALID_BATCH", fmt.Sprintf("事件批次必须包含 1-%d 条记录", protocol.MaxBatchEvents))
		return
	}
	node := c.MustGet("agent.node").(store.Node)
	acks := []string{}
	rejects := []eventRejection{}
	accepted := make([]store.AttackEvent, 0, len(inputs))
	batchEventIDs := make(map[string]struct{}, len(inputs))
	for _, in := range inputs {
		if parsed, err := uuid.Parse(in.EventID); err != nil || parsed.String() != in.EventID {
			rejects = append(rejects, rejectEvent(in.EventID, "event_id must be a canonical UUID", true))
			continue
		}
		if _, duplicate := batchEventIDs[in.EventID]; duplicate {
			rejects = append(rejects, rejectEvent(in.EventID, "duplicate event_id in batch", false))
			continue
		}
		batchEventIDs[in.EventID] = struct{}{}
		if in.EventType == "" || in.TS == 0 {
			rejects = append(rejects, rejectEvent(in.EventID, "event_type and ts are required", true))
			continue
		}
		eventTime := time.Unix(in.TS, 0)
		receivedAt := time.Now()
		// Agent clocks may drift, but an extreme timestamp would either bypass
		// ClickHouse retention or be deleted before responders can investigate.
		// Reject it as a permanent bad record while preserving ordinary drift.
		if eventTime.Before(receivedAt.AddDate(-1, 0, -1)) || eventTime.After(receivedAt.Add(24*time.Hour)) {
			rejects = append(rejects, rejectEvent(in.EventID, "event timestamp is outside the accepted retention window", true))
			continue
		}
		if len(in.Payload) == 0 {
			in.Payload = json.RawMessage("{}")
		}
		if len(in.Tags) == 0 {
			in.Tags = json.RawMessage("[]")
		}
		payloadMap := map[string]any{}
		if json.Unmarshal(in.Payload, &payloadMap) != nil || payloadMap == nil {
			rejects = append(rejects, rejectEvent(in.EventID, "payload must be a JSON object", true))
			continue
		}
		var eventTags []string
		if json.Unmarshal(in.Tags, &eventTags) != nil {
			rejects = append(rejects, rejectEvent(in.EventID, "tags must be a JSON string array", true))
			continue
		}
		if in.RawPacket == "" {
			in.RawPacket, _ = payloadMap["raw_request"].(string)
		}
		if len(in.RawPacket) > 256<<10 {
			rejects = append(rejects, rejectEvent(in.EventID, "raw_packet exceeds 256 KiB", true))
			continue
		}
		serverHits, serverRuleRevision := a.matchServerDetectionsWithRevision(detection.Event{EventType: in.EventType, Service: in.Service, RawPacket: in.RawPacket, Payload: payloadMap})
		allHits := mergeDetectionHits(serverHits, in.Detections)
		detectionData, _ := json.Marshal(allHits)
		if len(allHits) > 0 {
			eventTags = appendUniqueStrings(eventTags, "detected", "server-reviewed")
		}
		if a.threatIntel != nil {
			if intelligence, found := a.threatIntel.Lookup(in.Src.IP); found {
				eventTags = appendUniqueStrings(eventTags, threatintel.EventTags(intelligence)...)
			}
		}
		prov := protocol.ReadProvenance(payloadMap, eventTags)
		resolvedDomainID := resolveEventDomainID(a.db, node, in.Dst.IP, prov)
		_, hasIncomingProv := payloadMap[protocol.ProvenanceKey]
		payloadChanged := false
		if prov.IngressMode != protocol.IngressDirect || resolvedDomainID != store.DefaultNetworkDomainID || hasIncomingProv {
			prov.DomainID = resolvedDomainID
			ev := protocol.Event{Payload: payloadMap, Tags: eventTags}
			protocol.AttachProvenance(&ev, prov)
			eventTags = ev.Tags
			payloadChanged = true
		}
		if a.attributeCanaryOnIngest(payloadMap, &eventTags, in.EventType, eventTime) {
			payloadChanged = true
		}
		if payloadChanged {
			if encodedPayload, mErr := json.Marshal(payloadMap); mErr == nil {
				in.Payload = encodedPayload
			}
		}
		in.Tags, _ = json.Marshal(eventTags)
		location, asn := a.eventLocation(in.Src.IP, in.Geo, in.ASN)
		item := store.AttackEvent{EventID: in.EventID, NodeID: node.ID, PotID: in.PotID, DecoyID: in.DecoyID, Service: in.Service, EventType: in.EventType, Timestamp: eventTime, SrcIP: in.Src.IP, SrcPort: in.Src.Port, DstIP: in.Dst.IP, DstPort: in.Dst.Port, Geo: location, ASN: asn, RawPacket: in.RawPacket, Payload: datatypes.JSON(in.Payload), Tags: datatypes.JSON(in.Tags), Detections: datatypes.JSON(detectionData), AgentRuleRevision: in.RuleRevision, ServerRuleRevision: serverRuleRevision, CreatedAt: receivedAt}
		_, item.SessionID = projectInteraction(item)
		accepted = append(accepted, item)
	}
	type pendingEvent struct {
		event           store.AttackEvent
		needsInsert     bool
		laterAtSameTime []string
	}
	pending := make([]pendingEvent, 0, len(accepted))
	for _, submitted := range accepted {
		item := submitted
		receipt := store.EventReceipt{EventID: item.EventID, NodeID: node.ID, ReceivedAt: time.Now()}
		receiptResult := a.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt)
		if receiptResult.Error != nil {
			rejects = append(rejects, rejectEvent(item.EventID, "control-plane receipt error", false))
			continue
		}
		var existingReceipt store.EventReceipt
		if err := a.db.First(&existingReceipt, "event_id = ?", item.EventID).Error; err != nil {
			rejects = append(rejects, rejectEvent(item.EventID, "control-plane receipt query error", false))
			continue
		}
		if existingReceipt.NodeID != node.ID {
			rejects = append(rejects, rejectEvent(item.EventID, "event_id belongs to another node", true))
			continue
		}
		if existingReceipt.ProcessedAt != nil {
			acks = append(acks, item.EventID)
			continue
		}
		canonicalFound := false
		if a.analytics != nil {
			canonical, err := a.analytics.Get(c.Request.Context(), item.EventID)
			switch {
			case err == nil:
				item = analytics.ToAttackEvent(canonical)
				canonicalFound = true
			case !errors.Is(err, analytics.ErrNotFound):
				fail(c, http.StatusServiceUnavailable, "ANALYTICS_UNAVAILABLE", "安全事件分析服务查询失败，Agent 将自动重试")
				return
			}
			if item.NodeID != node.ID {
				if receiptResult.RowsAffected > 0 {
					a.db.Where("event_id = ? AND node_id = ? AND processed_at IS NULL", item.EventID, node.ID).Delete(&store.EventReceipt{})
				}
				rejects = append(rejects, rejectEvent(submitted.EventID, "event_id belongs to another node", true))
				continue
			}
		} else {
			eventResult := a.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&item)
			if eventResult.Error != nil {
				rejects = append(rejects, rejectEvent(item.EventID, "database error", false))
				continue
			}
			var canonical store.AttackEvent
			if err := a.db.First(&canonical, "event_id = ?", item.EventID).Error; err != nil {
				rejects = append(rejects, rejectEvent(item.EventID, "database event query error", false))
				continue
			}
			if canonical.NodeID != node.ID {
				if receiptResult.RowsAffected > 0 {
					a.db.Where("event_id = ? AND node_id = ? AND processed_at IS NULL", item.EventID, node.ID).Delete(&store.EventReceipt{})
				}
				rejects = append(rejects, rejectEvent(item.EventID, "event_id belongs to another node", true))
				continue
			}
			item = canonical
		}
		pending = append(pending, pendingEvent{event: item, needsInsert: a.analytics != nil && !canonicalFound})
	}
	// Use the canonical event clock, preserving upload order for ties. SQL
	// stores the entire batch above. ClickHouse can already contain pending
	// events on a retry. Neither should count later observations at the same
	// instant toward an earlier threshold. Share each bounded suffix of IDs.
	sort.SliceStable(pending, func(i, j int) bool {
		return pending[i].event.Timestamp.Before(pending[j].event.Timestamp)
	})
	for i := len(pending) - 2; i >= 0; i-- {
		next := &pending[i+1]
		if pending[i].event.Timestamp.Equal(next.event.Timestamp) {
			ids := next.laterAtSameTime
			if !next.needsInsert {
				ids = append(ids, next.event.EventID)
			}
			pending[i].laterAtSameTime = ids
		}
	}
	for _, pendingItem := range pending {
		item := pendingItem.event
		if a.analytics != nil && pendingItem.needsInsert {
			if err := a.analytics.InsertEvent(c.Request.Context(), analytics.FromAttackEvent(item)); err != nil {
				receiptUpdate := a.db.Model(&store.EventReceipt{}).Where("event_id = ? AND node_id = ? AND processed_at IS NULL", item.EventID, node.ID).Update("last_error", "ClickHouse event write failed")
				if receiptUpdate.Error != nil || receiptUpdate.RowsAffected != 1 {
					fail(c, http.StatusServiceUnavailable, "RECEIPT_UNAVAILABLE", "事件处理状态写入失败，Agent 将自动重试")
					return
				}
				rejects = append(rejects, rejectEvent(item.EventID, "analytics event write failed", false))
				continue
			}
		}
		alerts, relatedEvents, processErr := a.processEventBusinessEffects(c.Request.Context(), item, pendingItem.laterAtSameTime...)
		if processErr != nil {
			receiptUpdate := a.db.Model(&store.EventReceipt{}).Where("event_id = ? AND node_id = ? AND processed_at IS NULL", item.EventID, node.ID).Update("last_error", truncateEventProcessingError(processErr.Error()))
			if receiptUpdate.Error != nil || receiptUpdate.RowsAffected != 1 {
				fail(c, http.StatusServiceUnavailable, "RECEIPT_UNAVAILABLE", "事件处理状态写入失败，Agent 将自动重试")
				return
			}
			rejects = append(rejects, rejectEvent(item.EventID, "business side effects failed", false))
			continue
		}
		acks = append(acks, item.EventID)
		if item.EventType == protocol.DarkIPConflictEvent && a.agents != nil {
			pm := map[string]any{}
			_ = json.Unmarshal(item.Payload, &pm)
			var et []string
			_ = json.Unmarshal(item.Tags, &et)
			pv := protocol.ReadProvenance(pm, et)
			yieldIP := pv.MigratedIP
			if yieldIP == "" {
				yieldIP = item.DstIP
			}
			reason, _ := pm["reason"].(string)
			a.agents.handleDarkIPConflictYield(node.ID, pv.LeaseID, yieldIP, reason)
		}
		a.alerts.Notify()
		a.hub.Broadcast("event.new", a.realtimeEventView(item))
		for _, alert := range alerts {
			a.hub.Broadcast("alert.new", alert)
		}
		for _, related := range relatedEvents {
			a.hub.Broadcast("event.new", a.realtimeEventView(related))
		}
	}
	ok(c, gin.H{"ack_ids": acks, "reject": rejects})
}

func stableUUID(namespace, value string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(namespace+"|"+value)).String()
}

func truncateEventProcessingError(message string) string {
	if len(message) > 1000 {
		return message[:1000]
	}
	return message
}

func (a *API) processEventBusinessEffects(ctx context.Context, event store.AttackEvent, laterAtSameTime ...string) ([]store.Alert, []store.AttackEvent, error) {
	createdAlerts := []store.Alert{}
	relatedEvents := []store.AttackEvent{}
	var triggeredLeases []store.TractionLease
	var canaryWSPayload gin.H
	err := a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if event.DecoyID != "" && strings.HasPrefix(event.EventType, "decoy.") {
			if err := recordDecoyHit(tx, event.DecoyID, event.NodeID, event.Timestamp); err != nil {
				return err
			}
		}
		alerts, err := a.createAlertAndIOC(ctx, tx, event, laterAtSameTime)
		if err != nil {
			return err
		}
		createdAlerts = append(createdAlerts, alerts...)
		canaryAlert, canaryWS, err := a.processCanaryPivotEffects(tx, event)
		if err != nil {
			return err
		}
		if canaryAlert != nil {
			createdAlerts = append(createdAlerts, *canaryAlert)
		}
		canaryWSPayload = canaryWS
		related, relatedAlerts, err := a.matchNetworkDecoys(ctx, tx, event, laterAtSameTime)
		if err != nil {
			return err
		}
		relatedEvents = append(relatedEvents, related...)
		createdAlerts = append(createdAlerts, relatedAlerts...)
		triggeredLeases = a.evaluateTractionOnEvent(ctx, tx, event, createdAlerts)
		now := time.Now()
		result := tx.Model(&store.EventReceipt{}).Where("event_id = ? AND node_id = ? AND processed_at IS NULL", event.EventID, event.NodeID).Updates(map[string]any{"processed_at": now, "last_error": ""})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errors.New("event receipt already processed or missing")
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if canaryWSPayload != nil && a.hub != nil {
		a.hub.Broadcast("canary.triggered", canaryWSPayload)
	}
	if len(triggeredLeases) > 0 {
		if a.steering != nil {
			a.steering.Notify()
		}
		if a.hub != nil {
			for _, lease := range triggeredLeases {
				a.hub.Broadcast("steering.lease", gin.H{
					"kind":              "traction",
					"id":                lease.ID,
					"network_domain_id": store.EffectiveDomainID(lease.DomainID),
					"status":            lease.Status,
				})
			}
		}
	}
	return createdAlerts, relatedEvents, nil
}

func (a *API) createAlertAndIOC(ctx context.Context, tx *gorm.DB, event store.AttackEvent, laterAtSameTime []string) ([]store.Alert, error) {
	alerts, err := a.createDetectionAlerts(tx, event)
	if err != nil {
		return nil, err
	}
	thresholdAlerts, err := a.evaluateAlertRules(ctx, tx, event, laterAtSameTime...)
	if err != nil {
		return nil, err
	}
	alerts = append(alerts, thresholdAlerts...)
	if event.SrcIP != "" {
		now := time.Now()
		ioc := store.IOC{Base: store.NewBase(), Type: "ip", Value: event.SrcIP, Source: "honeynet", Confidence: 60, EventID: event.EventID, FirstSeen: now, LastSeen: now}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "type"}, {Name: "value"}}, DoUpdates: clause.Assignments(map[string]any{"last_seen": now, "event_id": event.EventID, "updated_at": now})}).Create(&ioc).Error; err != nil {
			return nil, err
		}
	}
	return alerts, nil
}

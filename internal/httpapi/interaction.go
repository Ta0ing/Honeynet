package httpapi

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func (a *API) eventByID(c *gin.Context) (store.AttackEvent, bool) {
	var item store.AttackEvent
	var err error
	if a.analytics != nil {
		var event analytics.Event
		event, err = a.analytics.Get(c.Request.Context(), c.Param("id"))
		if err == nil {
			item = analytics.ToAttackEvent(event)
		}
	} else {
		err = a.db.WithContext(c.Request.Context()).First(&item, "event_id = ?", c.Param("id")).Error
	}
	switch {
	case err == nil:
		return item, true
	case errors.Is(err, analytics.ErrNotFound), errors.Is(err, gorm.ErrRecordNotFound):
		fail(c, 404, "EVENT_NOT_FOUND", "事件不存在")
	case a.analytics != nil:
		fail(c, 503, "ANALYTICS_UNAVAILABLE", "安全事件分析服务暂不可用")
	default:
		fail(c, 503, "EVENT_QUERY_FAILED", "安全事件查询暂不可用")
	}
	return store.AttackEvent{}, false
}

const maxInteractionSteps = 64

var validInteractionID = regexp.MustCompile("^[0-9a-f]{32}$")

type interactionStep struct {
	EventID    string    `json:"event_id"`
	Time       time.Time `json:"ts"`
	Step       uint32    `json:"step"`
	Stage      string    `json:"stage,omitempty"`
	Intent     string    `json:"intent,omitempty"`
	Status     string    `json:"status,omitempty"`
	Page       uint32    `json:"page,omitempty"`
	Turn       uint32    `json:"turn,omitempty"`
	Source     string    `json:"source,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Action     string    `json:"action,omitempty"`
	Hits       uint32    `json:"hits,omitempty"`
	Signals    []string  `json:"signals,omitempty"`
	Prior      []string  `json:"prior_signals,omitempty"`
	Pattern    string    `json:"pattern,omitempty"`
	Retry      uint32    `json:"retry_after_seconds,omitempty"`
	AlertCount int64     `json:"alert_count,omitempty"`
}

// Only the listener's independent evidence identifier can become a grouping
// key. Never index a request cookie, a template field or an arbitrary session.
func projectInteraction(event store.AttackEvent) (interactionStep, string) {
	switch event.EventType {
	case protocol.AIInteractionCapability, protocol.AIChatCapability, protocol.AIDefenseCapability:
		if event.Service != "http" && event.Service != "https" {
			return interactionStep{}, ""
		}
	case protocol.AITerminalCapability:
		if event.Service != "ssh" && event.Service != "telnet" {
			return interactionStep{}, ""
		}
	default:
		return interactionStep{}, ""
	}
	if event.NodeID == "" || event.PotID == "" || event.SrcIP == "" {
		return interactionStep{}, ""
	}
	var value struct {
		interactionStep
		ID string `json:"interaction_id"`
	}
	if json.Unmarshal(event.Payload, &value) != nil || value.Step == 0 || !validInteractionID.MatchString(value.ID) {
		return interactionStep{}, ""
	}
	// Build a narrow response even when raw evidence disclosure is enabled.
	step := interactionStep{EventID: event.EventID, Time: event.Timestamp, Step: value.Step}
	if event.EventType == protocol.AIDefenseCapability {
		if value.Hits == 0 || value.Hits > 3 || value.Retry > 30 ||
			(value.Hits < 3 && (value.Action != "observe" || value.Retry != 0)) ||
			(value.Hits == 3 && (value.Action != "rate_limit" || value.Retry == 0)) {
			return interactionStep{}, ""
		}
		step.Action, step.Hits, step.Retry = value.Action, value.Hits, value.Retry
		step.Pattern = protocol.ProbePattern(int(value.Hits), value.Signals, value.Prior)
		if step.Pattern != "" {
			step.Signals, step.Prior = value.Signals, value.Prior
		}
		return step, value.ID
	}
	if value.Turn == 0 || value.Turn > value.Step || value.Page == 0 ||
		(value.Status != "" && !slices.Contains([]string{"healthy", "monitoring", "maintenance"}, value.Status)) {
		return interactionStep{}, ""
	}
	fixed := false
	switch event.EventType {
	case protocol.AIInteractionCapability:
		if !slices.Contains([]string{"overview", "details", "history"}, value.Stage) ||
			value.Page > 2 || value.Page == 2 && value.Stage != "history" || value.Intent != "" {
			return interactionStep{}, ""
		}
	case protocol.AIChatCapability:
		fixed = slices.Contains([]string{"welcome", "help", "unknown"}, value.Intent)
		if value.Stage != "chat" || value.Page != 1 ||
			!fixed && !slices.Contains([]string{"status", "details", "history", "total"}, value.Intent) {
			return interactionStep{}, ""
		}
	case protocol.AITerminalCapability:
		fixed = slices.Contains([]string{"help", "identity", "location", "list", "navigate", "unsupported", "exit"}, value.Intent)
		if value.Stage != "terminal" || value.Page != 1 || value.Step != value.Turn || value.Step > maxInteractionSteps ||
			!fixed && !slices.Contains([]string{"overview", "details", "history"}, value.Intent) {
			return interactionStep{}, ""
		}
	}
	if fixed != (value.Source == "local") {
		return interactionStep{}, ""
	}
	switch value.Source {
	case "local":
		if value.Reason != "fixed" {
			return interactionStep{}, ""
		}
	case "model":
		if value.Reason != "ok" {
			return interactionStep{}, ""
		}
	case "fallback":
		if !slices.Contains([]string{"unconfigured", "invalid_config", "busy", "budget", "timeout", "canceled", "unavailable", "invalid_response"}, value.Reason) {
			return interactionStep{}, ""
		}
	default:
		return interactionStep{}, ""
	}
	step.Stage, step.Page, step.Turn = value.Stage, value.Page, value.Turn
	step.Intent, step.Status = value.Intent, value.Status
	step.Source, step.Reason = value.Source, value.Reason
	return step, value.ID
}

type interactionAlerts struct {
	Total        int64 `json:"total"`
	Acknowledged int64 `json:"acknowledged"`
	Sent         int64 `json:"sent"`
	Pending      int64 `json:"pending"`
	Failed       int64 `json:"failed"`
}

func (a *API) getInteraction(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	anchor, found := a.eventByID(c)
	if !found {
		return
	}
	if _, key := projectInteraction(anchor); key == "" || key != anchor.SessionID {
		fail(c, 404, "NO_INTERACTION", "此事件没有关联交互")
		return
	}

	// Fixed listener lifetime is five minutes. Allow for an in-flight reply.
	const horizon = 5*time.Minute + 5*time.Second
	from, to := anchor.Timestamp.Add(-horizon), anchor.Timestamp.Add(horizon)
	db := a.db.WithContext(c.Request.Context())
	var events []store.AttackEvent
	var truncated bool
	if a.analytics != nil {
		page, err := a.analytics.List(c.Request.Context(), analytics.EventFilter{
			NodeID: anchor.NodeID, PotID: anchor.PotID, SessionID: anchor.SessionID, Service: anchor.Service,
			ExactSourceIP: anchor.SrcIP, From: from, To: to, SkipTotal: true, Limit: maxInteractionSteps + 1,
		})
		if err != nil {
			fail(c, 503, "ANALYTICS_UNAVAILABLE", "交互记录暂不可用")
			return
		}
		for _, v := range page.Items {
			events = append(events, analytics.ToAttackEvent(v))
		}
		truncated = page.HasMore || len(events) > maxInteractionSteps
	} else {
		scope := "session_id = ? AND node_id = ? AND pot_id = ? AND service = ? AND src_ip = ?"
		if db.Dialector.Name() == "mysql" {
			// DEFAULT collations may match a different identifier before the
			// LIMIT. Keep column indexes available by casting the parameters.
			scope = strings.ReplaceAll(scope, "?", "CAST(? AS BINARY)")
		}
		err := db.Select("event_id, node_id, pot_id, service, src_ip, session_id, event_type, ts, payload").
			Where(scope, anchor.SessionID, anchor.NodeID, anchor.PotID, anchor.Service, anchor.SrcIP).
			Where("ts BETWEEN ? AND ?", from, to).
			Order("CAST(JSON_EXTRACT(payload, '$.step') AS UNSIGNED) DESC, ts DESC, event_id DESC").
			Limit(maxInteractionSteps + 1).Find(&events).Error
		if err != nil {
			fail(c, 503, "EVENT_QUERY_FAILED", "交互记录暂不可用")
			return
		}
		truncated = len(events) > maxInteractionSteps
	}
	steps := make([]interactionStep, 0, len(events))
	ids := make([]string, 0, len(events))
	for _, item := range events {
		if item.NodeID != anchor.NodeID || item.PotID != anchor.PotID || item.Service != anchor.Service ||
			item.SrcIP != anchor.SrcIP || item.SessionID != anchor.SessionID ||
			item.Timestamp.Before(from) || item.Timestamp.After(to) {
			continue
		}
		step, key := projectInteraction(item)
		if key != anchor.SessionID {
			truncated = true
			continue
		}
		steps = append(steps, step)
		ids = append(ids, item.EventID)
		if len(steps) == maxInteractionSteps {
			break
		}
	}
	// Agent timestamps have second precision. Step preserves order across
	// page views and defensive actions even inside a single upload batch.
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].Step < steps[j].Step })
	for i, step := range steps {
		if step.Step != uint32(i+1) {
			truncated = true
			break
		}
	}
	var alerts interactionAlerts
	if len(ids) == 0 {
		fail(c, 404, "NO_INTERACTION", "此事件没有可核实的交互记录")
		return
	}
	var receipts []struct {
		EventID string
		Counts  interactionAlerts `gorm:"embedded"`
	}
	err := db.Model(&store.Alert{}).
		Select(`alerts.event_id, COUNT(DISTINCT alerts.id) AS total,
			COUNT(DISTINCT CASE WHEN alerts.status = 'acked' THEN alerts.id END) AS acknowledged,
			COUNT(CASE WHEN d.status = 'sent' THEN 1 END) AS sent,
			COUNT(CASE WHEN d.status IN ('pending','retrying','sending') THEN 1 END) AS pending,
			COUNT(CASE WHEN d.status = 'failed' THEN 1 END) AS failed`).
		Joins("LEFT JOIN alert_deliveries d ON d.alert_id = alerts.id AND d.deleted_at IS NULL").
		Where("alerts.event_id IN ? AND alerts.node_id = ?", ids, anchor.NodeID).
		Group("alerts.event_id").Scan(&receipts).Error
	if err != nil {
		fail(c, 503, "ALERT_QUERY_FAILED", "关联告警暂不可用")
		return
	}
	counts := make(map[string]int64, len(receipts))
	for _, row := range receipts {
		counts[row.EventID] = row.Counts.Total
		alerts.Total += row.Counts.Total
		alerts.Acknowledged += row.Counts.Acknowledged
		alerts.Sent += row.Counts.Sent
		alerts.Pending += row.Counts.Pending
		alerts.Failed += row.Counts.Failed
	}
	for i := range steps {
		steps[i].AlertCount = counts[steps[i].EventID]
	}
	ok(c, gin.H{"items": steps, "truncated": truncated, "alerts": alerts})
}

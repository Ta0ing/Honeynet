package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (a *API) listAlerts(c *gin.Context) {
	p, s := page(c)
	q := a.db.WithContext(c.Request.Context()).Model(&store.Alert{})
	if eventID := c.Query("related_event"); eventID != "" {
		q = q.Where("event_id = ?", eventID)
	}
	status, focus := c.Query("status"), c.Query("focus")
	if status != "" {
		q = q.Where("status = ?", status)
	}
	switch {
	case focus == "":
	case status == "new" && focus == "urgent":
		q = q.Where(urgentAlertSQL)
	case status == "new" && focus == "aging":
		aging, cutoff := agingAlertSQL(q, time.Now().UTC())
		q = q.Where(aging, cutoff)
	default:
		fail(c, http.StatusBadRequest, "INVALID_ALERT_FOCUS", "请选择待确认告警中的高危及紧急或已满一小时")
		return
	}
	if value := c.Query("level"); value != "" {
		q = q.Where("level = ?", value)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "ALERT_QUERY_FAILED", "告警总数查询暂不可用")
		return
	}
	var items []store.Alert
	if err := q.Order("created_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "ALERT_QUERY_FAILED", "告警列表查询暂不可用")
		return
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) ackAlert(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	var item store.Alert
	if err := db.First(&item, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "ALERT_NOT_FOUND", "告警不存在")
		} else {
			fail(c, http.StatusServiceUnavailable, "ALERT_QUERY_FAILED", "告警查询暂不可用")
		}
		return
	}
	if item.Status == "acked" {
		ok(c, item)
		return
	}
	// Preserve the original operator and timestamp on retries or concurrent acknowledgements.
	if err := db.Model(&item).Where("status = ?", "new").Updates(map[string]any{
		"status": "acked", "acked_by": currentUser(c).ID, "acked_at": time.Now(),
	}).Error; err != nil {
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "确认告警失败")
		return
	}
	var saved store.Alert
	if err := db.First(&saved, "id = ?", item.ID).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "ALERT_QUERY_FAILED", "无法读取告警确认结果，请刷新核对")
		return
	}
	if saved.Status != "acked" {
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "告警确认未生效")
		return
	}
	ok(c, saved)
}

func (a *API) listAlertRules(c *gin.Context) {
	var items []store.AlertRule
	a.db.Order("created_at DESC").Find(&items)
	ok(c, items)
}

type alertRuleRequest struct {
	Name          *string   `json:"name"`
	Enabled       *bool     `json:"enabled"`
	EventType     *string   `json:"event_type"`
	Level         *string   `json:"level"`
	Threshold     *int      `json:"threshold"`
	WindowMinute  *int      `json:"window_minute"`
	SilenceMinute *int      `json:"silence_minute"`
	ChannelIDs    *[]string `json:"channel_ids"`
}

func (a *API) createAlertRule(c *gin.Context) {
	var req alertRuleRequest
	if c.ShouldBindJSON(&req) != nil || req.Name == nil || req.EventType == nil {
		fail(c, 400, "INVALID_ARGUMENT", "规则名称和事件匹配不能为空")
		return
	}
	item := store.AlertRule{
		Base: store.NewBase(), Name: strings.TrimSpace(*req.Name), EventType: strings.TrimSpace(*req.EventType),
		Enabled: true, Level: "medium", Threshold: 1, WindowMinute: 1, ChannelIDs: datatypes.JSON("[]"),
	}
	applyAlertRuleRequest(&item, req)
	if err := a.validateAlertRule(item); err != nil {
		fail(c, 400, "INVALID_RULE", err.Error())
		return
	}
	if a.db.Create(&item).Error != nil {
		fail(c, 500, "CREATE_FAILED", "创建告警规则失败")
		return
	}
	created(c, item)
}

func (a *API) updateAlertRule(c *gin.Context) {
	var item store.AlertRule
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "RULE_NOT_FOUND", "规则不存在")
		return
	}
	var req alertRuleRequest
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请求格式错误")
		return
	}
	applyAlertRuleRequest(&item, req)
	if err := a.validateAlertRule(item); err != nil {
		fail(c, 400, "INVALID_RULE", err.Error())
		return
	}
	updates := map[string]any{
		"name": item.Name, "enabled": item.Enabled, "event_type": item.EventType, "level": item.Level,
		"threshold": item.Threshold, "window_minute": item.WindowMinute, "silence_minute": item.SilenceMinute, "channel_ids": item.ChannelIDs,
	}
	if err := a.db.Model(&store.AlertRule{}).Where("id = ?", item.ID).Updates(updates).Error; err != nil {
		fail(c, 500, "UPDATE_FAILED", "更新告警规则失败")
		return
	}
	a.db.First(&item, "id = ?", item.ID)
	ok(c, item)
}

func applyAlertRuleRequest(item *store.AlertRule, req alertRuleRequest) {
	if req.Name != nil {
		item.Name = strings.TrimSpace(*req.Name)
	}
	if req.Enabled != nil {
		item.Enabled = *req.Enabled
	}
	if req.EventType != nil {
		item.EventType = strings.TrimSpace(*req.EventType)
	}
	if req.Level != nil {
		item.Level = strings.TrimSpace(*req.Level)
	}
	if req.Threshold != nil {
		item.Threshold = *req.Threshold
	}
	if req.WindowMinute != nil {
		item.WindowMinute = *req.WindowMinute
	}
	if req.SilenceMinute != nil {
		item.SilenceMinute = *req.SilenceMinute
	}
	if req.ChannelIDs != nil {
		data, _ := json.Marshal(*req.ChannelIDs)
		item.ChannelIDs = datatypes.JSON(data)
	}
}

func (a *API) validateAlertRule(item store.AlertRule) error {
	if item.Name == "" || item.EventType == "" {
		return errors.New("规则名称和事件匹配不能为空")
	}
	if _, err := path.Match(item.EventType, "validation.event"); err != nil {
		return errors.New("事件匹配表达式无效")
	}
	validLevel := item.Level == "info" || item.Level == "low" || item.Level == "medium" || item.Level == "high" || item.Level == "critical"
	if !validLevel {
		return errors.New("告警级别无效")
	}
	if item.Threshold < 1 || item.WindowMinute < 1 || item.SilenceMinute < 0 {
		return errors.New("阈值和时间窗必须大于零，静默时间不能为负数")
	}
	var channelIDs []string
	if json.Unmarshal(item.ChannelIDs, &channelIDs) != nil {
		return errors.New("投递通道格式无效")
	}
	if len(channelIDs) > 0 {
		unique := map[string]struct{}{}
		for _, id := range channelIDs {
			unique[id] = struct{}{}
		}
		var count int64
		a.db.Model(&store.AlertChannel{}).Where("id IN ?", channelIDs).Count(&count)
		if count != int64(len(unique)) {
			return errors.New("包含不存在的告警通道")
		}
	}
	return nil
}

func (a *API) evaluateAlertRules(ctx context.Context, tx *gorm.DB, event store.AttackEvent, laterAtSameTime ...string) ([]store.Alert, error) {
	var rules []store.AlertRule
	if err := tx.Where("enabled = ?", true).Order("created_at ASC").Find(&rules).Error; err != nil {
		return nil, err
	}
	createdAlerts := []store.Alert{}
	for _, rule := range rules {
		matched, err := path.Match(rule.EventType, event.EventType)
		if err != nil {
			return nil, fmt.Errorf("invalid alert rule %s pattern: %w", rule.ID, err)
		}
		if !matched {
			continue
		}
		threshold := rule.Threshold
		if threshold < 1 {
			threshold = 1
		}
		window := rule.WindowMinute
		if window < 1 {
			window = 1
		}
		var count int64
		if a.analytics != nil {
			value, err := a.analytics.CountAlertWindow(ctx, analytics.AlertWindowFilter{
				From: event.Timestamp.Add(-time.Duration(window) * time.Minute), To: event.Timestamp,
				EventTypePattern: rule.EventType, Service: event.Service, SourceIP: event.SrcIP, NodeID: event.NodeID,
				ExcludeEventIDs: laterAtSameTime,
			})
			if err != nil {
				return nil, err
			}
			count = int64(value)
		} else {
			query := tx.Model(&store.AttackEvent{}).
				Where("ts >= ? AND ts <= ? AND service = ?", event.Timestamp.Add(-time.Duration(window)*time.Minute), event.Timestamp, event.Service)
			if strings.Contains(rule.EventType, "*") {
				query = query.Where("event_type LIKE ? ESCAPE '!'", wildcardSQL(rule.EventType))
			} else {
				query = query.Where("event_type = ?", rule.EventType)
			}
			if len(laterAtSameTime) > 0 {
				query = query.Where("event_id NOT IN ?", laterAtSameTime)
			}
			if event.SrcIP != "" {
				query = query.Where("src_ip = ?", event.SrcIP)
			} else {
				query = query.Where("node_id = ?", event.NodeID)
			}
			if err := query.Count(&count).Error; err != nil {
				return nil, err
			}
		}
		if count < int64(threshold) {
			continue
		}
		silenceRaw := fmt.Sprintf("%s|%s|%s|%s", rule.ID, event.SrcIP, event.NodeID, event.Service)
		silenceSum := sha256.Sum256([]byte(silenceRaw))
		silenceKey := hex.EncodeToString(silenceSum[:])
		if rule.SilenceMinute > 0 {
			var recent int64
			if err := tx.Model(&store.Alert{}).Where("silence_key = ? AND created_at >= ?", silenceKey, time.Now().Add(-time.Duration(rule.SilenceMinute)*time.Minute)).Count(&recent).Error; err != nil {
				return nil, err
			}
			if recent > 0 {
				continue
			}
		}
		fingerprintSum := sha256.Sum256([]byte(silenceKey + "|" + event.EventID))
		fingerprint := hex.EncodeToString(fingerprintSum[:])
		alert := store.Alert{
			Base: store.Base{ID: stableUUID("threshold-alert", rule.ID+"|"+event.EventID)}, EventID: event.EventID, RuleID: rule.ID, Fingerprint: fingerprint, SilenceKey: silenceKey,
			Title: fmt.Sprintf("%s：%s 捕获 %s", rule.Name, strings.ToUpper(event.Service), event.EventType),
			Level: rule.Level, Status: "new", SourceIP: event.SrcIP, NodeID: event.NodeID, Service: event.Service,
			Description: fmt.Sprintf("来源 %s:%d 访问目标端口 %d，%d 分钟窗口内命中 %d 次", event.SrcIP, event.SrcPort, event.DstPort, window, count),
		}
		if alert.Level == "" {
			alert.Level = "medium"
		}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&alert)
		if result.Error != nil {
			return nil, result.Error
		}
		if result.RowsAffected > 0 {
			var channelIDs []string
			if len(rule.ChannelIDs) > 0 {
				if err := json.Unmarshal(rule.ChannelIDs, &channelIDs); err != nil {
					return nil, err
				}
			}
			if err := a.alerts.EnqueueWithDB(tx, alert, channelIDs); err != nil {
				return nil, err
			}
			createdAlerts = append(createdAlerts, alert)
		}
	}
	return createdAlerts, nil
}

func wildcardSQL(pattern string) string {
	replacer := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_", "*", "%")
	return replacer.Replace(pattern)
}

package httpapi

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/cryptoenv"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func (a *API) listAlertChannels(c *gin.Context) {
	var items []store.AlertChannel
	a.db.Order("created_at DESC").Find(&items)
	views := make([]gin.H, 0, len(items))
	for _, item := range items {
		views = append(views, alertChannelView(item))
	}
	ok(c, views)
}

func (a *API) createAlertChannel(c *gin.Context) {
	var req struct {
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Enabled *bool           `json:"enabled"`
		Config  json.RawMessage `json:"config"`
	}
	if c.ShouldBindJSON(&req) != nil || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Type) == "" {
		fail(c, 400, "INVALID_ARGUMENT", "通道名称和类型不能为空")
		return
	}
	req.Type = strings.TrimSpace(req.Type)
	merged, err := alerting.MergeConfig(req.Type, nil, req.Config)
	if err != nil {
		fail(c, 400, "INVALID_CHANNEL_CONFIG", err.Error())
		return
	}
	enabled := req.Type != alerting.SOAR
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	item := store.AlertChannel{Base: store.NewBase(), Name: strings.TrimSpace(req.Name), Type: req.Type, Enabled: enabled, Config: datatypes.JSON(merged)}
	if err := alerting.ValidateChannel(item); err != nil {
		fail(c, 400, "INVALID_CHANNEL_CONFIG", err.Error())
		return
	}
	encryptedCfg, encErr := a.encryptAlertChannelConfig(item.Type, item.Config)
	if encErr != nil {
		fail(c, 500, "ENCRYPT_FAILED", "加密告警通道凭据失败")
		return
	}
	item.Config = datatypes.JSON(encryptedCfg)
	// Config contains secrets. Avoid logging INSERT/UPDATE parameters, even
	// on slow or failed queries. GORM substitutes default:true for a false
	// bool on insert, so persist the requested state before commit.
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&item).Error; err != nil {
			return err
		}
		if !enabled {
			return tx.Model(&item).Update("enabled", false).Error
		}
		return nil
	}); err != nil {
		fail(c, 500, "CREATE_FAILED", "创建告警通道失败")
		return
	}
	setAuditChange(c, "alert_channel", item.ID, nil, gin.H{"type": item.Type, "enabled": item.Enabled})
	created(c, alertChannelView(item))
}

func (a *API) updateAlertChannel(c *gin.Context) {
	var item store.AlertChannel
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "CHANNEL_NOT_FOUND", "通道不存在")
		return
	}
	var req struct {
		Name      *string         `json:"name"`
		Type      *string         `json:"type"`
		Enabled   *bool           `json:"enabled"`
		Config    json.RawMessage `json:"config"`
		UpdatedAt *time.Time      `json:"updated_at"`
	}
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请求格式错误")
		return
	}
	candidate := item
	if req.Name != nil {
		candidate.Name = strings.TrimSpace(*req.Name)
	}
	if req.Type != nil {
		candidate.Type = strings.TrimSpace(*req.Type)
	}
	if req.Enabled != nil {
		candidate.Enabled = *req.Enabled
	}
	if candidate.Name == "" || candidate.Type == "" {
		fail(c, 400, "INVALID_ARGUMENT", "通道名称和类型不能为空")
		return
	}
	if candidate.Type != item.Type && (candidate.Type == alerting.SOAR || item.Type == alerting.SOAR) {
		fail(c, 400, "INVALID_CHANNEL_CONFIG", "SOAR 通道需要单独新建并明确绑定规则")
		return
	}
	plainExisting, decErr := a.decryptAlertChannelConfig(item.Config)
	if decErr != nil {
		fail(c, 500, "DECRYPT_FAILED", "解密现有告警通道配置失败")
		return
	}
	candidate.Config = datatypes.JSON(plainExisting)
	if len(req.Config) > 0 {
		existing := json.RawMessage(plainExisting)
		if candidate.Type != item.Type {
			existing = nil
		}
		merged, err := alerting.MergeConfig(candidate.Type, existing, req.Config)
		if err != nil {
			fail(c, 400, "INVALID_CHANNEL_CONFIG", err.Error())
			return
		}
		candidate.Config = datatypes.JSON(merged)
	}
	if err := alerting.ValidateChannel(candidate); err != nil {
		fail(c, 400, "INVALID_CHANNEL_CONFIG", err.Error())
		return
	}
	encryptedCfg, encErr := a.encryptAlertChannelConfig(candidate.Type, candidate.Config)
	if encErr != nil {
		fail(c, 500, "ENCRYPT_FAILED", "加密告警通道凭据失败")
		return
	}
	candidate.Config = datatypes.JSON(encryptedCfg)
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	before := gin.H{"type": item.Type, "enabled": item.Enabled}
	changes := map[string]any{"name": candidate.Name, "type": candidate.Type, "enabled": candidate.Enabled, "config": candidate.Config}
	update := db.Model(&item)
	if item.Type == alerting.SOAR {
		// Fence both an old edit dialog and concurrent read/merge requests.
		// MySQL stores milliseconds; advance even on same-tick writes.
		if req.UpdatedAt != nil && !req.UpdatedAt.Equal(item.UpdatedAt) {
			fail(c, 409, "CHANNEL_CHANGED", "通道已更新，请重新打开后编辑")
			return
		}
		stamp := time.Now().UTC().Truncate(time.Millisecond)
		if !stamp.After(item.UpdatedAt) {
			stamp = item.UpdatedAt.Add(time.Millisecond)
		}
		changes["updated_at"] = stamp
		update = update.Where("updated_at = ?", item.UpdatedAt)
	}
	result := update.Updates(changes)
	if item.Type == alerting.SOAR && result.Error == nil && result.RowsAffected == 0 {
		fail(c, 409, "CHANNEL_CHANGED", "通道已更新，请重新打开后编辑")
		return
	}
	if result.Error != nil || db.First(&item, "id = ?", item.ID).Error != nil {
		fail(c, 500, "UPDATE_FAILED", "更新告警通道失败")
		return
	}
	setAuditChange(c, "alert_channel", item.ID, before, gin.H{"type": item.Type, "enabled": item.Enabled})
	ok(c, alertChannelView(item))
}

func (a *API) deleteAlertChannel(c *gin.Context) {
	result := a.db.Delete(&store.AlertChannel{}, "id = ?", c.Param("id"))
	if result.RowsAffected == 0 {
		fail(c, 404, "CHANNEL_NOT_FOUND", "通道不存在")
		return
	}
	okEmpty(c)
}

func (a *API) testAlertChannel(c *gin.Context) {
	var item store.AlertChannel
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "CHANNEL_NOT_FOUND", "通道不存在")
		return
	}
	if item.Type == alerting.SOAR && !item.Enabled {
		fail(c, 409, "CHANNEL_DISABLED", "请先启用 SOAR 通道再测试")
		return
	}
	if err := a.alerts.Test(c.Request.Context(), item); err != nil {
		fail(c, 502, "CHANNEL_TEST_FAILED", "告警投递失败："+err.Error())
		return
	}
	setAuditChange(c, "alert_channel", item.ID, nil, gin.H{"type": item.Type, "test": true})
	ok(c, gin.H{"success": true, "message": "测试告警已成功投递"})
}

func (a *API) listAlertDeliveries(c *gin.Context) {
	p, s := page(c)
	query := a.db.Model(&store.AlertDelivery{})
	if value := c.Query("alert_id"); value != "" {
		query = query.Where("alert_id = ?", value)
	}
	if value := c.Query("status"); value != "" {
		query = query.Where("status = ?", value)
	}
	var total int64
	query.Count(&total)
	var items []store.AlertDelivery
	query.Order("created_at DESC").Offset((p - 1) * s).Limit(s).Find(&items)
	ok(c, pageResult(items, total, p, s))
}

func (a *API) retryAlertDelivery(c *gin.Context) {
	if err := a.alerts.Retry(c.Param("id")); err != nil {
		fail(c, 404, "DELIVERY_NOT_FOUND", "投递记录不存在")
		return
	}
	okEmpty(c)
}

func alertChannelSecretFields(channelType string) []string {
	switch channelType {
	case "webhook", alerting.SOAR:
		return []string{"url", "secret"}
	case "wecom", "dingtalk", "feishu":
		return []string{"webhook_url", "secret"}
	case "email":
		return []string{"password"}
	default:
		return nil
	}
}

func (a *API) encryptAlertChannelConfig(channelType string, raw []byte) ([]byte, error) {
	key, hasKey := a.envelopeKey()
	if !hasKey || len(raw) == 0 {
		return raw, nil
	}
	fields := alertChannelSecretFields(channelType)
	out, err := cryptoenv.EncryptJSONFields(key, raw, fields...)
	if err != nil {
		return nil, err
	}
	if channelType == "webhook" || channelType == alerting.SOAR {
		out, err = cryptoenv.EncryptJSONStringMapField(key, out, "headers")
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (a *API) decryptAlertChannelConfig(raw []byte) ([]byte, error) {
	key, hasKey := a.envelopeKey()
	if !hasKey || len(raw) == 0 {
		return raw, nil
	}
	out, err := cryptoenv.DecryptJSONFields(key, raw, "url", "webhook_url", "secret", "password")
	if err != nil {
		return nil, err
	}
	return cryptoenv.DecryptJSONStringMapField(key, out, "headers")
}

func alertChannelView(item store.AlertChannel) gin.H {
	return gin.H{
		"id": item.ID, "name": item.Name, "type": item.Type, "enabled": item.Enabled,
		"config":     json.RawMessage(alerting.RedactedConfig(item.Type, json.RawMessage(item.Config))),
		"created_at": item.CreatedAt, "updated_at": item.UpdatedAt,
	}
}

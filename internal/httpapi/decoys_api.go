package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/decoyconfig"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

type decoyRequest struct {
	NodeID          string          `json:"node_id"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	Config          json.RawMessage `json:"config"`
	Status          string          `json:"status"`
	CanaryEnabled   bool            `json:"canary_enabled"`
	TargetPotID     string          `json:"target_pot_id"`
	CanaryTokenKind string          `json:"canary_token_kind"`
	CanaryUsername  string          `json:"canary_username"`
}

func validDecoyType(value string) bool {
	return decoyconfig.ValidKind(value)
}

func normalizeDecoyConfig(kind string, raw json.RawMessage) (datatypes.JSON, error) {
	spec, err := decoyconfig.Parse(kind, raw)
	if err != nil {
		return nil, err
	}
	return datatypes.JSON(decoyconfig.Canonical(spec)), nil
}

type decoyView struct {
	store.Decoy
	BreadcrumbID string `json:"breadcrumb_id,omitempty"`
	TargetPotID  string `json:"target_pot_id,omitempty"`
}

var redactedDecoySecretKeys = []string{"canary_secret", "canary_token", "canary_ssh_private_key"}

func redactDecoyConfigJSON(raw datatypes.JSON) datatypes.JSON {
	if len(raw) == 0 {
		return raw
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return raw
	}
	changed := false
	for _, k := range redactedDecoySecretKeys {
		if v, ok := m[k].(string); ok && v != "" {
			m[k] = "********"
			changed = true
		}
	}
	if !changed {
		return raw
	}
	redacted, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return datatypes.JSON(redacted)
}

func restoreRedactedDecoySecrets(incoming json.RawMessage, existing datatypes.JSON) json.RawMessage {
	if len(incoming) == 0 || len(existing) == 0 {
		return incoming
	}
	var inMap, oldMap map[string]any
	if json.Unmarshal(incoming, &inMap) != nil || json.Unmarshal(existing, &oldMap) != nil {
		return incoming
	}
	changed := false
	for _, k := range redactedDecoySecretKeys {
		if v, ok := inMap[k].(string); ok && v == "********" {
			if oldVal, exists := oldMap[k]; exists {
				inMap[k] = oldVal
			} else {
				delete(inMap, k)
			}
			changed = true
		}
	}
	if !changed {
		return incoming
	}
	merged, err := json.Marshal(inMap)
	if err != nil {
		return incoming
	}
	return merged
}

func enrichDecoyViews(db *gorm.DB, items []store.Decoy) []decoyView {
	views := make([]decoyView, len(items))
	if len(items) == 0 {
		return views
	}
	ids := make([]string, 0, len(items))
	for i, it := range items {
		it.Config = redactDecoyConfigJSON(it.Config)
		views[i] = decoyView{Decoy: it}
		if it.ID != "" {
			ids = append(ids, it.ID)
		}
	}
	if db == nil || len(ids) == 0 {
		return views
	}
	var breadcrumbs []store.CanaryBreadcrumb
	if err := db.Select("id", "decoy_id", "target_pot_id", "status", "created_at").
		Where("decoy_id IN ? AND status <> ?", ids, "revoked").
		Order("CASE WHEN status = 'triggered' THEN 0 ELSE 1 END ASC, created_at DESC").
		Find(&breadcrumbs).Error; err != nil {
		return views
	}
	byDecoy := make(map[string]store.CanaryBreadcrumb, len(breadcrumbs))
	for _, bc := range breadcrumbs {
		if _, exists := byDecoy[bc.DecoyID]; !exists {
			byDecoy[bc.DecoyID] = bc
		}
	}
	for i := range views {
		if bc, ok := byDecoy[views[i].ID]; ok {
			views[i].BreadcrumbID = bc.ID
			views[i].TargetPotID = bc.TargetPotID
		}
	}
	return views
}

func (a *API) listDecoyTemplates(c *gin.Context) {
	ok(c, gin.H{"items": decoyconfig.DecoyTemplateCatalog()})
}

func (a *API) listDecoys(c *gin.Context) {
	p, s := page(c)
	q := a.db.WithContext(c.Request.Context()).Model(&store.Decoy{})
	if nodeID := c.Query("node_id"); nodeID != "" {
		q = q.Where("node_id = ?", nodeID)
	}
	var items []store.Decoy
	total, err := loadAssetPage(q.Preload("Node"), &items, p, s)
	if err != nil {
		fail(c, 503, "ASSET_UNAVAILABLE", "蜜饵列表暂不可用")
		return
	}
	ok(c, pageResult(enrichDecoyViews(a.db.WithContext(c.Request.Context()), items), total, p, s))
}

func (a *API) createDecoy(c *gin.Context) {
	var req decoyRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, decoyconfig.MaxConfigBytes+4096)
	if c.ShouldBindJSON(&req) != nil || req.NodeID == "" || req.Name == "" || !validDecoyType(req.Type) {
		fail(c, 400, "INVALID_ARGUMENT", "节点、名称和有效蜜饵类型不能为空")
		return
	}
	var node store.Node
	if a.db.First(&node, "id = ?", req.NodeID).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	if len(req.Config) == 0 {
		req.Config = json.RawMessage("{}")
	}
	normalized, err := normalizeDecoyConfig(req.Type, req.Config)
	if err != nil {
		fail(c, 400, "INVALID_DECOY_CONFIG", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 128 {
		fail(c, 400, "INVALID_ARGUMENT", "蜜饵名称不能超过 128 个字符")
		return
	}
	if req.Status == "" {
		req.Status = "enabled"
	}
	if req.Status != "enabled" && req.Status != "disabled" {
		fail(c, 400, "INVALID_ARGUMENT", "蜜饵状态必须为 enabled 或 disabled")
		return
	}
	if req.CanaryEnabled && req.Type != "network" {
		var specMap map[string]any
		_ = json.Unmarshal(normalized, &specMap)
		if specMap == nil {
			specMap = map[string]any{}
		}
		pathVal, _ := specMap["path"].(string)
		db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
		var (
			bc          store.CanaryBreadcrumb
			plainSecret string
			item        store.Decoy
			errStatus   int
			errCode     string
			errMsg      string
		)
		txErr := db.Transaction(func(tx *gorm.DB) error {
			item = store.Decoy{Base: store.NewBase(), NodeID: req.NodeID, Name: req.Name, Type: req.Type, Config: normalized, Status: req.Status, ActualStatus: "pending"}
			if err := tx.Create(&item).Error; err != nil {
				errStatus, errCode, errMsg = 500, "CREATE_FAILED", "创建蜜饵失败"
				return err
			}
			var snippet string
			bc, plainSecret, snippet, _, errStatus, errCode, errMsg = a.mintCanaryBreadcrumb(tx, createCanaryInput{
				Name:           req.Name,
				TokenKind:      req.CanaryTokenKind,
				TemplateFormat: req.Type,
				Username:       req.CanaryUsername,
				SourceNodeID:   req.NodeID,
				DecoyID:        item.ID,
				DeployedPath:   pathVal,
				TargetPotID:    req.TargetPotID,
			})
			_ = snippet
			if errStatus != 0 {
				return errors.New(errCode)
			}
			specMap["canary_username"] = bc.Username
			if strings.Contains(plainSecret, "PRIVATE KEY-----") {
				specMap["canary_ssh_private_key"] = plainSecret
				delete(specMap, "canary_secret")
				delete(specMap, "canary_token")
			} else {
				specMap["canary_secret"] = plainSecret
				specMap["canary_token"] = plainSecret
			}
			if bc.TargetHost != "" {
				specMap["canary_host"] = bc.TargetHost
			}
			if bc.TargetPort > 0 {
				specMap["canary_port"] = fmt.Sprintf("%d", bc.TargetPort)
			}
			if req.Type == "credential" {
				specMap["username"] = bc.Username
				if strings.Contains(plainSecret, "PRIVATE KEY-----") {
					specMap["password"] = "Prod#" + item.ID[:8] + "!9xQv"
				} else {
					specMap["password"] = plainSecret
				}
			}
			rawUpdated, _ := json.Marshal(specMap)
			updatedCfg, cfgErr := normalizeDecoyConfig(req.Type, rawUpdated)
			if cfgErr != nil {
				errStatus, errCode, errMsg = 400, "INVALID_DECOY_CONFIG", cfgErr.Error()
				return cfgErr
			}
			if err := tx.Model(&item).Update("config", updatedCfg).Error; err != nil {
				errStatus, errCode, errMsg = 500, "CREATE_FAILED", "更新追踪令牌配置失败"
				return err
			}
			item.Config = updatedCfg
			return nil
		})
		if errStatus != 0 {
			fail(c, errStatus, errCode, errMsg)
			return
		}
		if txErr != nil {
			fail(c, 500, "CREATE_FAILED", "创建追踪令牌失败")
			return
		}
		a.invalidateCanaryCache()
		a.db.Preload("Node").First(&item, "id = ?", item.ID)
		_ = a.agents.SendDecoyApply(item.NodeID)
		presented := item
		presented.Config = redactDecoyConfigJSON(presented.Config)
		rawView, _ := json.Marshal(presented)
		view := gin.H{}
		_ = json.Unmarshal(rawView, &view)
		view["breadcrumb_id"] = bc.ID
		view["target_pot_id"] = bc.TargetPotID
		view["plaintext_token"] = plainSecret
		if strings.Contains(plainSecret, "PRIVATE KEY-----") {
			view["ssh_private_key"] = plainSecret
		}
		created(c, view)
		return
	}
	item := store.Decoy{Base: store.NewBase(), NodeID: req.NodeID, Name: req.Name, Type: req.Type, Config: normalized, Status: req.Status, ActualStatus: "pending"}
	if a.db.Create(&item).Error != nil {
		fail(c, 500, "CREATE_FAILED", "创建蜜饵失败")
		return
	}
	a.db.Preload("Node").First(&item, "id = ?", item.ID)
	_ = a.agents.SendDecoyApply(item.NodeID)
	created(c, item)
}

func (a *API) updateDecoy(c *gin.Context) {
	var item store.Decoy
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "DECOY_NOT_FOUND", "蜜饵不存在")
		return
	}
	var req struct {
		Name   string          `json:"name"`
		Config json.RawMessage `json:"config"`
		Status string          `json:"status"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, decoyconfig.MaxConfigBytes+4096)
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请求格式错误")
		return
	}
	updates := map[string]any{}
	if req.Name != "" {
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 128 {
			fail(c, 400, "INVALID_ARGUMENT", "蜜饵名称不能超过 128 个字符")
			return
		}
		updates["name"] = name
	}
	if len(req.Config) > 0 {
		mergedCfg := restoreRedactedDecoySecrets(req.Config, item.Config)
		normalized, err := normalizeDecoyConfig(item.Type, mergedCfg)
		if err != nil {
			fail(c, 400, "INVALID_DECOY_CONFIG", err.Error())
			return
		}
		updates["config"] = normalized
	}
	if req.Status != "" && req.Status != "enabled" && req.Status != "disabled" {
		fail(c, 400, "INVALID_ARGUMENT", "蜜饵状态必须为 enabled 或 disabled")
		return
	}
	if req.Status != "" {
		updates["status"] = req.Status
	}
	updates["actual_status"] = "pending"
	updates["last_error"] = ""
	a.db.Model(&item).Updates(updates)
	a.db.Preload("Node").First(&item, "id = ?", item.ID)
	_ = a.agents.SendDecoyApply(item.NodeID)
	ok(c, enrichDecoyViews(a.db.WithContext(c.Request.Context()), []store.Decoy{item})[0])
}

func (a *API) deleteDecoy(c *gin.Context) {
	var item store.Decoy
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "DECOY_NOT_FOUND", "蜜饵不存在")
		return
	}
	a.db.Delete(&item)
	_ = a.agents.SendDecoyApply(item.NodeID)
	okEmpty(c)
}

func recordDecoyHit(tx *gorm.DB, decoyID, nodeID string, hitAt time.Time) error {
	result := tx.Model(&store.Decoy{}).Where("id = ? AND node_id = ?", decoyID, nodeID).Updates(map[string]any{
		"hit_count": gorm.Expr("hit_count + 1"), "last_hit_at": hitAt,
	})
	if result.Error != nil {
		return result.Error
	}
	return nil
}

func (a *API) matchNetworkDecoys(ctx context.Context, tx *gorm.DB, source store.AttackEvent, laterAtSameTime []string) ([]store.AttackEvent, []store.Alert, error) {
	if strings.HasPrefix(source.EventType, "decoy.") || len(source.Payload) == 0 {
		return nil, nil, nil
	}
	var decoys []store.Decoy
	if err := tx.Where("node_id = ? AND type = ? AND status = ?", source.NodeID, "network", "enabled").Find(&decoys).Error; err != nil {
		return nil, nil, err
	}
	relatedEvents := []store.AttackEvent{}
	createdAlerts := []store.Alert{}
	for _, decoy := range decoys {
		spec, isMatch, err := networkDecoyMatch(decoy, source.Payload)
		if err != nil {
			return nil, nil, fmt.Errorf("parse network decoy %s: %w", decoy.ID, err)
		}
		if !isMatch {
			continue
		}
		payload, _ := json.Marshal(map[string]any{
			"decoy_id": decoy.ID, "decoy_name": decoy.Name, "decoy_type": decoy.Type,
			"description": spec.Description, "source_event_id": source.EventID, "source_event_type": source.EventType,
		})
		tags, _ := json.Marshal([]string{"decoy", "correlated"})
		matchedEvent := store.AttackEvent{
			EventID: stableUUID("network-decoy-event", source.EventID+"|"+decoy.ID), NodeID: source.NodeID, DecoyID: decoy.ID, Service: "decoy", EventType: "decoy.network",
			Timestamp: source.Timestamp, SrcIP: source.SrcIP, SrcPort: source.SrcPort, DstIP: source.DstIP, DstPort: source.DstPort,
			Geo: source.Geo, ASN: source.ASN,
			Payload: datatypes.JSON(payload), Tags: datatypes.JSON(tags), Detections: datatypes.JSON(`[]`), CreatedAt: time.Now(),
		}
		if a.analytics != nil {
			receipt := store.EventReceipt{EventID: matchedEvent.EventID, NodeID: matchedEvent.NodeID, ReceivedAt: time.Now()}
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt)
			if result.Error != nil {
				return nil, nil, result.Error
			}
			var existing store.EventReceipt
			if err := tx.First(&existing, "event_id = ?", matchedEvent.EventID).Error; err != nil {
				return nil, nil, err
			}
			if existing.NodeID != matchedEvent.NodeID {
				return nil, nil, errors.New("correlated event_id belongs to another node")
			}
			if existing.ProcessedAt != nil {
				continue
			}
			canonical, err := a.analytics.Get(ctx, matchedEvent.EventID)
			switch {
			case err == nil:
				matchedEvent = analytics.ToAttackEvent(canonical)
				if matchedEvent.NodeID != source.NodeID || matchedEvent.DecoyID != decoy.ID {
					return nil, nil, errors.New("correlated event_id canonical ownership mismatch")
				}
			case errors.Is(err, analytics.ErrNotFound):
				if err := a.analytics.InsertEvent(ctx, analytics.FromAttackEvent(matchedEvent)); err != nil {
					return nil, nil, fmt.Errorf("write correlated decoy event: %w", err)
				}
			default:
				return nil, nil, fmt.Errorf("read correlated decoy event: %w", err)
			}
		} else {
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&matchedEvent)
			if result.Error != nil {
				return nil, nil, result.Error
			}
			if result.RowsAffected == 0 {
				var existing store.AttackEvent
				if err := tx.First(&existing, "event_id = ?", matchedEvent.EventID).Error; err != nil {
					return nil, nil, err
				}
				if existing.NodeID != matchedEvent.NodeID {
					return nil, nil, errors.New("correlated event_id belongs to another node")
				}
				var receipt store.EventReceipt
				err := tx.First(&receipt, "event_id = ?", matchedEvent.EventID).Error
				if err == nil && receipt.ProcessedAt != nil {
					continue
				}
				if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
					return nil, nil, err
				}
			}
			receipt := store.EventReceipt{EventID: matchedEvent.EventID, NodeID: matchedEvent.NodeID, ReceivedAt: time.Now()}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt).Error; err != nil {
				return nil, nil, err
			}
		}
		if err := recordDecoyHit(tx, decoy.ID, source.NodeID, source.Timestamp); err != nil {
			return nil, nil, err
		}
		alerts, err := a.createAlertAndIOC(ctx, tx, matchedEvent, laterAtSameTime)
		if err != nil {
			return nil, nil, err
		}
		now := time.Now()
		result := tx.Model(&store.EventReceipt{}).Where("event_id = ? AND node_id = ? AND processed_at IS NULL", matchedEvent.EventID, matchedEvent.NodeID).Updates(map[string]any{"processed_at": now, "last_error": ""})
		if result.Error != nil {
			return nil, nil, fmt.Errorf("mark correlated event processed: %w", result.Error)
		}
		if result.RowsAffected != 1 {
			return nil, nil, errors.New("correlated event receipt already processed or missing")
		}
		relatedEvents = append(relatedEvents, matchedEvent)
		createdAlerts = append(createdAlerts, alerts...)
	}
	return relatedEvents, createdAlerts, nil
}

func networkDecoyMatch(decoy store.Decoy, payload []byte) (decoyconfig.Spec, bool, error) {
	spec, err := decoyconfig.Parse(decoy.Type, decoy.Config)
	if err != nil {
		return spec, false, err
	}
	return spec, bytes.Contains(payload, []byte(spec.Token)), nil
}

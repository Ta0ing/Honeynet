package httpapi

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func (a *API) listPotServices(c *gin.Context) {
	p, s := page(c)
	currentCodes := store.CurrentPotServiceCodes()
	includeRetired := c.Query("include_retired") == "1" || strings.EqualFold(c.Query("include_retired"), "true")
	q := a.db.Model(&store.PotService{})
	if !includeRetired {
		q = q.Where("code IN ?", currentCodes)
	}
	if category := c.Query("category"); category != "" {
		q = q.Where("category = ?", category)
	}
	if keyword := strings.TrimSpace(c.Query("q")); keyword != "" {
		like := store.LikePattern(keyword)
		q = q.Where("name LIKE ? OR code LIKE ?", like, like)
	}
	var total int64
	q.Count(&total)
	var items []store.PotService
	q.Order("category, default_port").Offset((p - 1) * s).Limit(s).Find(&items)
	var capabilityNode *store.Node
	if nodeID := strings.TrimSpace(c.Query("node_id")); nodeID != "" {
		var node store.Node
		if a.db.First(&node, "id = ?", nodeID).Error != nil {
			fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
			return
		}
		capabilityNode = &node
	}
	type serviceView struct {
		store.PotService
		Capability         string                    `json:"capability"`
		SupportStatus      string                    `json:"support_status"`
		EnterprisePersona  bool                      `json:"enterprise_persona,omitempty"`
		VulnerabilityNotes []string                  `json:"vulnerability_notes,omitempty"`
		EnvSchema          []pots.EnterpriseEnvParam `json:"env_schema,omitempty"`
	}
	views := make([]serviceView, 0, len(items))
	for _, item := range items {
		status := "not_evaluated"
		if capabilityNode != nil {
			known, supported := nodeSupportsService(*capabilityNode, item.Code)
			switch {
			case !known:
				status = "unknown"
			case supported:
				status = "supported"
			default:
				status = "unsupported"
			}
		}
		v := serviceView{PotService: item, Capability: "pot." + item.Code, SupportStatus: status}
		if meta, ok := pots.LookupEnterprisePersonaMeta(item.Code); ok {
			v.EnterprisePersona = true
			if notes := splitVulnerabilityNotes(meta.VulnerabilityNotes); len(notes) > 0 {
				v.VulnerabilityNotes = notes
			}
			if len(meta.EnvSchema) > 0 {
				v.EnvSchema = meta.EnvSchema
			}
		}
		views = append(views, v)
	}
	var categories []string
	categoryQuery := a.db.Model(&store.PotService{})
	if !includeRetired {
		categoryQuery = categoryQuery.Where("code IN ?", currentCodes)
	}
	categoryQuery.Distinct().Order("category").Pluck("category", &categories)
	ok(c, gin.H{"items": views, "total": total, "page": p, "page_size": s, "categories": categories})
}

func splitVulnerabilityNotes(raw string) []string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func requireNodeServiceCapability(c *gin.Context, node store.Node, serviceCode string) bool {
	known, supported := nodeSupportsService(node, serviceCode)
	if !known {
		fail(c, 409, "NODE_CAPABILITIES_UNKNOWN", "节点尚未上报服务能力，请先安装或升级 Agent 并等待其上线")
		return false
	}
	if !supported {
		fail(c, 409, "SERVICE_UNSUPPORTED", "当前节点 Agent 不支持该蜜罐服务")
		return false
	}
	return true
}

// Both the dashboard count and its drill-down must include a pending
// revision even if the previous configuration reported the desired state.
func (a *API) unsettledPots(q *gorm.DB) *gorm.DB {
	return q.Where("desired_status <> actual_status OR actual_status IS NULL OR actual_status = '' OR node_id IN (?)",
		a.db.Model(&store.Node{}).Select("id").Where("pot_sync_status <> ? OR pot_revision <> pot_applied_revision", "synced"))
}

func (a *API) listPots(c *gin.Context) {
	p, s := page(c)
	q := a.db.WithContext(c.Request.Context()).Model(&store.PotInstance{})
	if id := c.Query("node_id"); id != "" {
		q = q.Where("node_id = ?", id)
	}
	if status := c.Query("status"); status != "" {
		q = q.Where("desired_status = ?", status)
	}
	switch status := c.Query("actual_status"); status {
	case "running", "stopped", "pending", "error", "unsupported":
		q = q.Where("actual_status = ?", status)
	case "":
	default:
		fail(c, 400, "INVALID_ACTUAL_STATUS", "请选择有效的上报状态")
		return
	}
	switch c.Query("unsettled") {
	case "1":
		q = a.unsettledPots(q)
	case "", "0":
	default:
		fail(c, 400, "INVALID_UNSETTLED", "待核实筛选无效")
		return
	}
	var items []store.PotInstance
	total, err := loadAssetPage(q.Preload("Node").Preload("Service").Preload("Template"), &items, p, s)
	if err != nil {
		fail(c, 503, "ASSET_UNAVAILABLE", "蜜罐列表暂不可用")
		return
	}
	for i := range items {
		items[i].Config = redactDecoyConfigJSON(items[i].Config)
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) getPot(c *gin.Context) {
	var item store.PotInstance
	if err := a.db.Preload("Node").Preload("Service").Preload("Template").First(&item, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "POT_NOT_FOUND", "蜜罐不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "QUERY_FAILED", "查询蜜罐失败")
		return
	}
	item.Config = redactDecoyConfigJSON(item.Config)
	ok(c, item)
}

type potRequest struct {
	NodeID        string          `json:"node_id" binding:"required"`
	ServiceCode   string          `json:"service_code" binding:"required"`
	Name          string          `json:"name" binding:"required"`
	Port          int             `json:"port"`
	Config        json.RawMessage `json:"config"`
	TemplateID    string          `json:"template_id"`
	DesiredStatus string          `json:"desired_status"`
}

func (a *API) builtinReservedPorts() map[int]struct{} {
	ports := make(map[int]struct{}, 2)
	for _, raw := range []string{a.cfg.Addr, a.cfg.AgentAddr} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			continue
		}
		p, err := strconv.Atoi(strings.TrimSpace(portStr))
		if err == nil && p > 0 && p <= 65535 {
			ports[p] = struct{}{}
		}
	}
	return ports
}

func (a *API) rejectReservedBuiltinPort(c *gin.Context, nodeID string, port int) bool {
	if nodeID != store.BuiltinNodeID {
		return true
	}
	if _, reserved := a.builtinReservedPorts()[port]; reserved {
		fail(c, http.StatusConflict, "PORT_RESERVED", "管理端内置节点禁止占用控制台或 Agent 网关监听端口")
		return false
	}
	return true
}

func (a *API) createPot(c *gin.Context) {
	var req potRequest
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "节点、服务和名称不能为空")
		return
	}
	if !store.IsCurrentPotService(req.ServiceCode) {
		fail(c, 404, "SERVICE_NOT_FOUND", "蜜罐服务不存在")
		return
	}
	var svc store.PotService
	if a.db.First(&svc, "code = ?", req.ServiceCode).Error != nil {
		fail(c, 404, "SERVICE_NOT_FOUND", "蜜罐服务不存在")
		return
	}
	var node store.Node
	if a.db.First(&node, "id = ?", req.NodeID).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	if !requireNodeServiceCapability(c, node, svc.Code) {
		return
	}
	if req.Port == 0 {
		req.Port = svc.DefaultPort
	}
	if req.Port < 1 || req.Port > 65535 {
		fail(c, 400, "INVALID_PORT", "蜜罐端口必须在 1-65535 范围内")
		return
	}
	if !a.rejectReservedBuiltinPort(c, req.NodeID, req.Port) {
		return
	}
	normalizedConfig, valid := a.checkedPotConfig(c, node, svc.Code, req.Config)
	if !valid {
		return
	}
	req.Config = normalizedConfig
	var templateID *string
	if svc.Code == "web-template" {
		req.TemplateID = strings.TrimSpace(req.TemplateID)
		if req.TemplateID == "" {
			if !potConfigHasWebBundle(req.Config) {
				fail(c, 400, "TEMPLATE_REQUIRED", "自定义 Web 蜜罐必须选择模板或关联 Web 资产包")
				return
			}
		} else {
			templateID = &req.TemplateID
		}
	} else if strings.TrimSpace(req.TemplateID) != "" {
		fail(c, 400, "TEMPLATE_NOT_SUPPORTED", "只有自定义 Web 蜜罐可以绑定模板")
		return
	}
	desiredStatus := strings.ToLower(strings.TrimSpace(req.DesiredStatus))
	if desiredStatus == "" {
		desiredStatus = "stopped"
	}
	if desiredStatus != "running" && desiredStatus != "stopped" {
		fail(c, 400, "INVALID_STATUS", "蜜罐目标状态只能是 running 或 stopped")
		return
	}
	item := store.PotInstance{Base: store.NewBase(), NodeID: req.NodeID, ServiceCode: req.ServiceCode, TemplateID: templateID, Name: req.Name, Port: req.Port, Config: datatypes.JSON(req.Config), DesiredStatus: desiredStatus, ActualStatus: "pending"}
	if err := a.changePot(&item, templateID, &req.Port, func(tx *gorm.DB) *gorm.DB {
		return tx.Create(&item)
	}); err != nil {
		potChangeFailed(c, err, "CREATE_FAILED", "创建蜜罐失败")
		return
	}
	a.db.Preload("Node").Preload("Service").Preload("Template").First(&item, "id = ?", item.ID)
	_ = a.agents.SendPotApply(item.NodeID)
	item.Config = redactDecoyConfigJSON(item.Config)
	created(c, item)
}

func (a *API) updatePot(c *gin.Context) {
	var item store.PotInstance
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "POT_NOT_FOUND", "蜜罐不存在")
		return
	}
	var req struct {
		Name       *string         `json:"name"`
		Port       *int            `json:"port"`
		Config     json.RawMessage `json:"config"`
		TemplateID *string         `json:"template_id"`
	}
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请求格式错误")
		return
	}
	updates := map[string]any{}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			fail(c, 400, "INVALID_NAME", "蜜罐名称不能为空")
			return
		}
		updates["name"] = name
	}
	if req.Port != nil {
		if *req.Port < 1 || *req.Port > 65535 {
			fail(c, 400, "INVALID_PORT", "蜜罐端口必须在 1-65535 范围内")
			return
		}
		if !a.rejectReservedBuiltinPort(c, item.NodeID, *req.Port) {
			return
		}
		updates["port"] = *req.Port
	}
	candidateCfg := item.Config
	if len(req.Config) > 0 {
		mergedConfig := restoreRedactedDecoySecrets(req.Config, item.Config)
		normalizedConfig, valid := a.checkedPotConfig(c, store.Node{Base: store.Base{ID: item.NodeID}}, item.ServiceCode, mergedConfig)
		if !valid {
			return
		}
		updates["config"] = normalizedConfig
		candidateCfg = datatypes.JSON(normalizedConfig)
	}
	if req.TemplateID != nil {
		if item.ServiceCode != "web-template" {
			fail(c, 400, "TEMPLATE_NOT_SUPPORTED", "只有自定义 Web 蜜罐可以绑定模板")
			return
		}
		templateID := strings.TrimSpace(*req.TemplateID)
		if templateID == "" {
			if !potConfigHasWebBundle(json.RawMessage(candidateCfg)) {
				fail(c, 400, "TEMPLATE_REQUIRED", "自定义 Web 蜜罐必须选择模板或关联 Web 资产包")
				return
			}
			req.TemplateID = nil
			updates["template_id"] = nil
		} else {
			req.TemplateID = &templateID
			updates["template_id"] = templateID
		}
	}
	if len(updates) > 0 {
		updates["actual_status"] = "pending"
		updates["last_error"] = ""
		checkPort := req.Port
		if checkPort == nil && len(req.Config) > 0 {
			p := item.Port
			checkPort = &p
		}
		if err := a.changePotWithConfig(&item, req.TemplateID, checkPort, candidateCfg, func(tx *gorm.DB) *gorm.DB {
			return tx.Model(&item).Updates(updates)
		}); err != nil {
			potChangeFailed(c, err, "UPDATE_FAILED", "更新蜜罐失败")
			return
		}
		_ = a.agents.SendPotApply(item.NodeID)
	}
	if err := a.db.Preload("Node").Preload("Service").Preload("Template").First(&item, "id = ?", item.ID).Error; err != nil {
		fail(c, 500, "QUERY_FAILED", "查询蜜罐失败")
		return
	}
	item.Config = redactDecoyConfigJSON(item.Config)
	ok(c, item)
}

func potConfigHasWebBundle(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		return false
	}
	sha, ok := cfg["web_bundle_sha256"].(string)
	return ok && strings.TrimSpace(sha) != ""
}

func (a *API) deletePot(c *gin.Context) {
	var item store.PotInstance
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "POT_NOT_FOUND", "蜜罐不存在")
		return
	}
	if err := a.changePot(&item, nil, nil, func(tx *gorm.DB) *gorm.DB {
		return tx.Delete(&item)
	}); err != nil {
		fail(c, 500, "DELETE_FAILED", "删除蜜罐失败")
		return
	}
	_ = a.agents.SendPotApply(item.NodeID)
	okEmpty(c)
}

func (a *API) potAction(status string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var item store.PotInstance
		if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
			fail(c, 404, "POT_NOT_FOUND", "蜜罐不存在")
			return
		}
		if status == "running" {
			if !store.IsCurrentPotService(item.ServiceCode) {
				fail(c, 409, "SERVICE_RETIRED", "该蜜罐服务已退出当前版本，请删除旧实例后选择受支持服务")
				return
			}
			var node store.Node
			if a.db.First(&node, "id = ?", item.NodeID).Error != nil {
				fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
				return
			}
			if !requireNodeServiceCapability(c, node, item.ServiceCode) {
				return
			}
			if !a.rejectReservedBuiltinPort(c, item.NodeID, item.Port) {
				return
			}
			if !a.checkInteractionFeatures(c, node, item.ServiceCode, potProtocolTarget(item).Config) {
				return
			}
		}
		if err := a.changePot(&item, nil, nil, func(tx *gorm.DB) *gorm.DB {
			return tx.Model(&item).Updates(map[string]any{"desired_status": status, "actual_status": "pending", "last_error": ""})
		}); err != nil {
			fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "保存蜜罐目标状态失败")
			return
		}
		item.DesiredStatus = status
		item.ActualStatus = "pending"
		_ = a.agents.SendPotApply(item.NodeID)
		item.Config = redactDecoyConfigJSON(item.Config)
		a.hub.Broadcast("pot.desired", item)
		ok(c, item)
	}
}

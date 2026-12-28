package httpapi

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/webtemplate"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func validateTemplate(content string) error {
	_, err := webtemplate.Parse(content)
	return err
}

func (a *API) listPotTemplates(c *gin.Context) {
	p, s := page(c)
	q := a.db.Model(&store.PotTemplate{})
	var total int64
	q.Count(&total)
	var items []store.PotTemplate
	q.Select("pot_templates.*, (SELECT COUNT(*) FROM pot_instances WHERE pot_instances.template_id = pot_templates.id AND pot_instances.deleted_at IS NULL) AS instance_count").Order("updated_at DESC").Offset((p - 1) * s).Limit(s).Find(&items)
	ok(c, pageResult(items, total, p, s))
}

type potTemplateRequest struct {
	Name string `json:"name"`
	YAML string `json:"yaml"`
}

func bindPotTemplate(c *gin.Context) (potTemplateRequest, bool) {
	var req potTemplateRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2<<20)
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_TEMPLATE", "模板请求格式无效")
		return req, false
	}
	req.Name = strings.TrimSpace(req.Name)
	templateErr := validateTemplate(req.YAML)
	if errors.Is(templateErr, webtemplate.ErrReservedEventType) {
		fail(c, 400, "INVALID_TEMPLATE", "AI 防御、业务交互、对话和模拟终端使用系统保留事件，请更换 capture.event_type")
		return req, false
	}
	if req.Name == "" || len(req.Name) > 128 || templateErr != nil {
		fail(c, 400, "INVALID_TEMPLATE", "模板必须包含 name、有效 listen.port 及至少一个 pages 路由")
		return req, false
	}
	return req, true
}

func (a *API) createPotTemplate(c *gin.Context) {
	req, valid := bindPotTemplate(c)
	if !valid {
		return
	}
	item := store.PotTemplate{Base: store.NewBase(), Name: req.Name, YAML: req.YAML, Version: 1, CreatedBy: currentUser(c).ID}
	if a.db.Create(&item).Error != nil {
		fail(c, 409, "TEMPLATE_EXISTS", "模板名称已存在")
		return
	}
	created(c, item)
}

func (a *API) updatePotTemplate(c *gin.Context) {
	req, valid := bindPotTemplate(c)
	if !valid {
		return
	}
	id := c.Param("id")
	var item store.PotTemplate
	var nodeIDs []string
	err := a.db.Transaction(func(tx *gorm.DB) error {
		update := tx.Model(&store.PotTemplate{}).Where("id = ?", id).
			Updates(map[string]any{"name": req.Name, "yaml": req.YAML, "version": gorm.Expr("version + 1")})
		if update.Error != nil {
			return update.Error
		}
		if update.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		if err := tx.Model(&store.PotInstance{}).Where("template_id = ?", id).
			Distinct().Order("node_id").Pluck("node_id", &nodeIDs).Error; err != nil {
			return err
		}
		for _, nodeID := range nodeIDs {
			if err := store.AdvancePotRevision(tx, nodeID); err != nil {
				return err
			}
		}
		if err := tx.Model(&store.PotInstance{}).Where("template_id = ?", id).
			Updates(map[string]any{"actual_status": "pending", "last_error": ""}).Error; err != nil {
			return err
		}
		return tx.First(&item, "id = ?", id).Error
	})
	if err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			fail(c, 404, "TEMPLATE_NOT_FOUND", "模板不存在")
		case errors.Is(err, gorm.ErrDuplicatedKey), strings.Contains(err.Error(), "Duplicate entry"), strings.Contains(err.Error(), "UNIQUE constraint"):
			fail(c, 409, "TEMPLATE_EXISTS", "模板名称已存在")
		default:
			fail(c, 500, "UPDATE_FAILED", "更新蜜罐模板失败")
		}
		return
	}
	for _, nodeID := range nodeIDs {
		_ = a.agents.SendPotApply(nodeID)
	}
	ok(c, item)
}

func (a *API) deletePotTemplate(c *gin.Context) {
	id := c.Param("id")
	err := a.db.Transaction(func(tx *gorm.DB) error {
		if err := lockPotTemplate(tx, id); err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&store.PotInstance{}).Where("template_id = ?", id).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return errTemplateInUse
		}
		return tx.Delete(&store.PotTemplate{}, "id = ?", id).Error
	})
	switch {
	case errors.Is(err, errTemplateInUse):
		fail(c, http.StatusConflict, "TEMPLATE_IN_USE", "模板仍被蜜罐实例引用，请先删除相关实例")
	case errors.Is(err, gorm.ErrRecordNotFound):
		fail(c, 404, "TEMPLATE_NOT_FOUND", "模板不存在")
	case err != nil:
		fail(c, 500, "DELETE_FAILED", "删除蜜罐模板失败")
	default:
		okEmpty(c)
	}
}

func (a *API) listIntelFeeds(c *gin.Context) {
	var items []store.IntelFeed
	a.db.Order("created_at DESC").Find(&items)
	ok(c, items)
}

func validateFeed(rawURL, feedType string) bool {
	if feedType != "csv" && feedType != "stix" && feedType != "taxii" {
		return false
	}
	parsed, err := url.Parse(rawURL)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func (a *API) createIntelFeed(c *gin.Context) {
	var req struct {
		Name     string          `json:"name"`
		Type     string          `json:"type"`
		URL      string          `json:"url"`
		Schedule string          `json:"schedule"`
		Auth     json.RawMessage `json:"auth"`
		Enabled  *bool           `json:"enabled"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Name == "" || !validateFeed(req.URL, req.Type) {
		fail(c, 400, "INVALID_ARGUMENT", "Feed 名称、类型和 HTTP(S) 地址无效")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if len(req.Auth) == 0 {
		req.Auth = json.RawMessage("{}")
	}
	item := store.IntelFeed{Base: store.NewBase(), Name: req.Name, Type: req.Type, URL: req.URL, Schedule: req.Schedule, Auth: datatypes.JSON(req.Auth), Enabled: enabled}
	if a.db.Create(&item).Error != nil {
		fail(c, 500, "CREATE_FAILED", "创建订阅源失败")
		return
	}
	created(c, item)
}

func (a *API) updateIntelFeed(c *gin.Context) {
	var item store.IntelFeed
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "FEED_NOT_FOUND", "订阅源不存在")
		return
	}
	var req struct {
		Name     string          `json:"name"`
		Type     string          `json:"type"`
		URL      string          `json:"url"`
		Schedule string          `json:"schedule"`
		Auth     json.RawMessage `json:"auth"`
		Enabled  *bool           `json:"enabled"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Name == "" || !validateFeed(req.URL, req.Type) {
		fail(c, 400, "INVALID_ARGUMENT", "订阅源配置无效")
		return
	}
	updates := map[string]any{"name": req.Name, "type": req.Type, "url": req.URL, "schedule": req.Schedule}
	if len(req.Auth) > 0 {
		updates["auth"] = req.Auth
	}
	if req.Enabled != nil {
		updates["enabled"] = *req.Enabled
	}
	a.db.Model(&item).Updates(updates)
	a.db.First(&item, "id = ?", item.ID)
	ok(c, item)
}

func (a *API) deleteIntelFeed(c *gin.Context) {
	result := a.db.Delete(&store.IntelFeed{}, "id = ?", c.Param("id"))
	if result.RowsAffected == 0 {
		fail(c, 404, "FEED_NOT_FOUND", "订阅源不存在")
		return
	}
	okEmpty(c)
}

func (a *API) listIOCs(c *gin.Context) {
	p, s := page(c)
	q := a.db.Model(&store.IOC{})
	if t := c.Query("type"); t != "" {
		q = q.Where("type = ?", t)
	}
	var total int64
	q.Count(&total)
	var items []store.IOC
	q.Order("last_seen DESC").Offset((p - 1) * s).Limit(s).Find(&items)
	ok(c, pageResult(items, total, p, s))
}

func (a *API) listAssets(c *gin.Context) {
	type row struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		IP         string `json:"ip"`
		OS         string `json:"os"`
		Arch       string `json:"arch"`
		Status     string `json:"status"`
		PotCount   int64  `json:"pot_count"`
		OpenPorts  string `json:"open_ports"`
		EventCount int64  `json:"event_count"`
	}
	db := a.db.WithContext(c.Request.Context())
	var rows []row
	if err := db.Model(&store.Node{}).
		Select("id, name, ip, os, arch, status").
		Order("created_at DESC").
		Scan(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, "ASSET_QUERY_FAILED", "查询节点资产失败")
		return
	}
	if len(rows) == 0 {
		ok(c, rows)
		return
	}
	ids := make([]string, len(rows))
	idxByID := make(map[string]int, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
		idxByID[rows[i].ID] = i
	}
	var pots []struct {
		NodeID       string
		Port         int
		ActualStatus string
	}
	if err := db.Model(&store.PotInstance{}).
		Select("node_id, port, actual_status").
		Where("node_id IN ?", ids).
		Scan(&pots).Error; err != nil {
		fail(c, http.StatusInternalServerError, "ASSET_QUERY_FAILED", "查询节点蜜罐失败")
		return
	}
	openPortSets := make(map[string]map[int]struct{}, len(rows))
	for _, p := range pots {
		idx, ok := idxByID[p.NodeID]
		if !ok {
			continue
		}
		rows[idx].PotCount++
		if p.ActualStatus == "running" && p.Port > 0 {
			set := openPortSets[p.NodeID]
			if set == nil {
				set = make(map[int]struct{})
				openPortSets[p.NodeID] = set
			}
			set[p.Port] = struct{}{}
		}
	}
	for id, set := range openPortSets {
		ports := make([]int, 0, len(set))
		for port := range set {
			ports = append(ports, port)
		}
		slices.Sort(ports)
		parts := make([]string, len(ports))
		for i, port := range ports {
			parts[i] = strconv.Itoa(port)
		}
		rows[idxByID[id]].OpenPorts = strings.Join(parts, ",")
	}
	if a.analytics != nil {
		if counts, err := a.analytics.CountByNodes(c.Request.Context(), ids); err != nil {
			log.Printf("listAssets analytics count failed: %v", err)
		} else {
			for index := range rows {
				rows[index].EventCount = int64(counts[rows[index].ID])
			}
		}
	} else {
		var eventCounts []struct {
			NodeID string
			Total  int64
		}
		if err := db.Model(&store.AttackEvent{}).
			Select("node_id, COUNT(*) AS total").
			Where("node_id IN ?", ids).
			Group("node_id").
			Scan(&eventCounts).Error; err != nil {
			fail(c, http.StatusInternalServerError, "ASSET_QUERY_FAILED", "查询节点事件统计失败")
			return
		}
		for _, ec := range eventCounts {
			if idx, ok := idxByID[ec.NodeID]; ok {
				rows[idx].EventCount = ec.Total
			}
		}
	}
	ok(c, rows)
}

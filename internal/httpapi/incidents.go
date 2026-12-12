package httpapi

import (
	"errors"
	"net/netip"
	"regexp"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	incidentWindow = 15 * time.Minute
	incidentLimit  = 50
)

var (
	incidentID         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,35}$`)
	incidentService    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	errIncidentChanged = errors.New("incident selection changed")
)

func (a *API) incidentRoutes(authed *gin.RouterGroup) {
	read := authed.Group("", requireRoles("admin", "operator", "viewer"), func(c *gin.Context) {
		c.Header("Cache-Control", "private, no-store")
	})
	read.GET("/incidents", a.listIncidents)
	read.GET("/incidents/:id", a.getIncident)
	staff := read.Group("", requireRoles("admin", "operator"), limitRequestBody(4096))
	staff.GET("/alerts/:id/related", a.relatedAlerts)
	staff.POST("/incidents", a.createIncident)
	staff.PUT("/incidents/:id/archive", a.archiveIncident)
}

func incidentError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		fail(c, 404, "INCIDENT_NOT_FOUND", "档案或告警不存在")
	case errors.Is(err, errIncidentChanged):
		fail(c, 409, "INCIDENT_CHANGED", "告警或档案状态已变化，请重新核对")
	default:
		fail(c, 503, "INCIDENT_UNAVAILABLE", "事件档案暂不可用，请稍后重试")
	}
}

// Use the same projection for discovery and for the locked recheck on save.
// In particular, never select titles, descriptions, payloads or credentials.
func incidentAlerts(db *gorm.DB) *gorm.DB {
	return db.Model(&store.Alert{}).Select("id, event_id, rule_id, level, source_ip, service, created_at")
}

func incidentEntry(row store.Alert) store.IncidentAlert {
	entry := store.IncidentAlert{AlertID: row.ID, EventID: row.EventID, TriggeredAt: row.CreatedAt}
	if incidentID.MatchString(row.RuleID) {
		entry.RuleID = row.RuleID
	}
	switch row.Level {
	case "info", "low", "medium", "high", "critical":
		entry.Level = row.Level
	}
	return entry
}

func eligibleAlert(row store.Alert) bool {
	ip, err := netip.ParseAddr(row.SourceIP)
	return err == nil && ip.Zone() == "" && !ip.IsUnspecified() && !row.CreatedAt.IsZero() &&
		incidentID.MatchString(row.ID) && incidentID.MatchString(row.EventID) && incidentService.MatchString(row.Service)
}

func relatedTo(anchor, row store.Alert) bool {
	return eligibleAlert(row) && row.EventID != anchor.EventID &&
		row.SourceIP == anchor.SourceIP && row.Service == anchor.Service &&
		!row.CreatedAt.Before(anchor.CreatedAt.Add(-incidentWindow)) && !row.CreatedAt.After(anchor.CreatedAt.Add(incidentWindow))
}

func (a *API) relatedAlerts(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	var anchor store.Alert
	if err := incidentAlerts(db).Take(&anchor, "id = ?", c.Param("id")).Error; err != nil {
		incidentError(c, err)
		return
	}
	if !eligibleAlert(anchor) {
		fail(c, 400, "INCIDENT_INCOMPLETE", "需要有效的来源 IP、服务和关联事件")
		return
	}
	var link store.IncidentAlert
	err := db.Where("alert_id = ?", anchor.ID).Find(&link).Error
	if err != nil {
		incidentError(c, err)
		return
	}
	if link.IncidentID != "" {
		ok(c, gin.H{"incident_id": link.IncidentID})
		return
	}
	clock, bound := sqlClock(db, "alerts.created_at")
	unavailable := db.Model(&store.IncidentAlert{}).Select("1").Where("alert_id = alerts.id")
	q := db.Model(&store.Alert{}).Where("source_ip = ? AND service = ?", anchor.SourceIP, anchor.Service).
		Where("event_id <> '' AND event_id <> ?", anchor.EventID).Where("NOT EXISTS (?)", unavailable).
		Where(clock+" BETWEEN "+bound+" AND "+bound, anchor.CreatedAt.Add(-incidentWindow), anchor.CreatedAt.Add(incidentWindow))
	if db.Dialector.Name() == "mysql" {
		// The default MySQL collation also matches case and accent variants.
		q = q.Where("CAST(source_ip AS BINARY) = ? AND CAST(service AS BINARY) = ?", anchor.SourceIP, anchor.Service)
	}
	p, size := page(c)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		incidentError(c, err)
		return
	}
	var rows []store.Alert
	if int64(p-1) <= total/int64(size) {
		err = incidentAlerts(q).Order(clock + " DESC, id DESC").Limit(size).Offset((p - 1) * size).Find(&rows).Error
		if err != nil {
			incidentError(c, err)
			return
		}
	}
	items := make([]store.IncidentAlert, 0, len(rows))
	for _, row := range rows {
		// The database collation may be case insensitive.
		if relatedTo(anchor, row) {
			items = append(items, incidentEntry(row))
		}
	}
	out := pageResult(items, total, p, size)
	out["source_ip"], out["service"], out["anchor"] = anchor.SourceIP, anchor.Service, incidentEntry(anchor)
	ok(c, out)
}

func (a *API) createIncident(c *gin.Context) {
	var req struct {
		AnchorID string   `json:"anchor_id"`
		AlertIDs []string `json:"alert_ids"`
	}
	if !strictPiJSON(c.Request.Body, &req) || len(req.AlertIDs) < 1 || len(req.AlertIDs) >= incidentLimit {
		fail(c, 400, "INVALID_INCIDENT", "请选择 1 至 49 条关联告警")
		return
	}
	ids := append(req.AlertIDs, req.AnchorID)
	requested := make(map[string]bool, len(ids))
	for _, id := range ids {
		if requested[id] || !incidentID.MatchString(id) {
			fail(c, 400, "INVALID_INCIDENT", "告警标识无效或重复")
			return
		}
		requested[id] = true
	}
	row := store.Incident{Base: store.NewBase(), AnchorID: req.AnchorID, CreatedBy: currentUser(c).ID}
	err := a.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		// Lock all source rows in a consistent order, including the anchor.
		var alerts []store.Alert
		if err := incidentAlerts(tx).Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id IN ?", ids).Order("id").Find(&alerts).Error; err != nil {
			return err
		}
		var anchor store.Alert
		for _, alert := range alerts {
			if alert.ID == req.AnchorID {
				anchor = alert
			}
		}
		if !eligibleAlert(anchor) || len(alerts) != len(ids) {
			return errIncidentChanged
		}
		row.SourceIP, row.Service = anchor.SourceIP, anchor.Service
		row.FirstAt, row.LastAt = anchor.CreatedAt, anchor.CreatedAt
		events := make(map[string]bool)
		entries := make([]store.IncidentAlert, 0, len(alerts))
		for _, alert := range alerts {
			if !requested[alert.ID] || alert.ID != req.AnchorID && !relatedTo(anchor, alert) {
				return errIncidentChanged
			}
			if alert.CreatedAt.Before(row.FirstAt) {
				row.FirstAt = alert.CreatedAt
			}
			if alert.CreatedAt.After(row.LastAt) {
				row.LastAt = alert.CreatedAt
			}
			events[alert.EventID] = true
			entry := incidentEntry(alert)
			entry.IncidentID = row.ID
			entries = append(entries, entry)
		}
		row.AlertCount, row.EventCount = len(entries), len(events)
		var existing int64
		if err := tx.Model(&store.IncidentAlert{}).Where("alert_id IN ?", ids).Count(&existing).Error; err != nil {
			return err
		}
		if existing > 0 {
			return errIncidentChanged
		}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
		return tx.Create(&entries).Error
	})
	if err != nil {
		incidentError(c, err)
		return
	}
	setAuditChange(c, "incident", row.ID, nil, gin.H{"anchor_id": row.AnchorID, "alerts": row.AlertCount, "events": row.EventCount})
	created(c, row)
}

func (a *API) listIncidents(c *gin.Context) {
	p, size := page(c)
	q := a.db.WithContext(c.Request.Context()).Model(&store.Incident{})
	switch c.Query("status") {
	case "":
	case "open":
		q = q.Where("archived_at IS NULL")
	case "archived":
		q = q.Where("archived_at IS NOT NULL")
	default:
		fail(c, 400, "INVALID_INCIDENT_STATUS", "请选择待核查或已归档")
		return
	}
	var items []store.Incident
	total, err := loadAssetPage(q, &items, p, size)
	if err != nil {
		incidentError(c, err)
		return
	}
	ok(c, pageResult(items, total, p, size))
}

func (a *API) getIncident(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	var row store.Incident
	if err := db.Take(&row, "id = ?", c.Param("id")).Error; err != nil {
		incidentError(c, err)
		return
	}
	var items []store.IncidentAlert
	err := db.Where("incident_id = ?", row.ID).Order("triggered_at ASC, alert_id ASC").Find(&items).Error
	if err != nil || len(items) != row.AlertCount {
		incidentError(c, err)
		return
	}
	ok(c, gin.H{"incident": row, "items": items})
}

func (a *API) archiveIncident(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	id := c.Param("id")
	now := time.Now().UTC()
	result := db.Model(&store.Incident{}).Where("id = ? AND archived_at IS NULL", id).
		Updates(map[string]any{"archived_at": now, "archived_by": currentUser(c).ID})
	if result.Error != nil {
		incidentError(c, result.Error)
		return
	}
	if result.RowsAffected != 1 {
		var row store.Incident
		err := db.Select("id").Take(&row, "id = ?", id).Error
		if err == nil {
			err = errIncidentChanged
		}
		incidentError(c, err)
		return
	}
	setAuditChange(c, "incident", id, gin.H{"archived": false}, gin.H{"archived_at": now})
	ok(c, gin.H{"id": id, "archived_at": now})
}

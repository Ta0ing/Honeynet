package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/reports"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const (
	reportSchedulerInterval = 30 * time.Second
	reportSchedulerBatch    = 10
	reportRetentionMaxAge   = 365 * 24 * time.Hour
	reportRetentionMaxCount = 500
	reportPruneBatch        = 200
	reportRetryPrefix       = "[重试中] "
	reportRetryDelay        = 2 * time.Minute
)

type createReportRequest struct {
	Title           string `json:"title"`
	PeriodType      string `json:"period_type"`
	PeriodStart     string `json:"period_start"`
	PeriodEnd       string `json:"period_end"`
	Timezone        string `json:"timezone"`
	NetworkDomainID string `json:"network_domain_id"`
}

// reportScheduleRequest uses pointer fields so PUT /api/v1/report-schedules/:id
// supports partial updates (e.g. toggling enabled without resetting run_hour or
// clearing network_domain_id/channel_ids). IncludeSensitive is kept solely for
// backwards request compatibility and is always forced false server-side.
type reportScheduleRequest struct {
	Name             *string   `json:"name"`
	PeriodType       *string   `json:"period_type"`
	Timezone         *string   `json:"timezone"`
	RunHour          *int      `json:"run_hour"`
	RunMinute        *int      `json:"run_minute"`
	RunWeekday       *int      `json:"run_weekday"`
	RunDay           *int      `json:"run_day"`
	RunMonth         *int      `json:"run_month"`
	NetworkDomainID  *string   `json:"network_domain_id"`
	Enabled          *bool     `json:"enabled"`
	IncludeSensitive *bool     `json:"include_sensitive"`
	ChannelIDs       *[]string `json:"channel_ids"`
	Revision         *int64    `json:"revision"`
}

type reportScheduleView struct {
	store.ReportSchedule
	ChannelIDs []string `json:"channel_ids"`
}

func toReportScheduleView(row store.ReportSchedule) reportScheduleView {
	return reportScheduleView{
		ReportSchedule: row,
		ChannelIDs:     decodeChannelIDs(row.ChannelIDs),
	}
}

type reportListItemView struct {
	ID              string                 `json:"id"`
	Title           string                 `json:"title"`
	PeriodType      string                 `json:"period_type"`
	PeriodStart     time.Time              `json:"period_start"`
	PeriodEnd       time.Time              `json:"period_end"`
	Timezone        string                 `json:"timezone"`
	NetworkDomainID string                 `json:"network_domain_id"`
	ScheduleID      string                 `json:"schedule_id"`
	Status          string                 `json:"status"`
	PartialData     bool                   `json:"partial_data"`
	DataWarnings    []string               `json:"data_warnings"`
	Summary         reports.CompactSummary `json:"summary"`
	CreatedBy       string                 `json:"created_by"`
	CreatedByName   string                 `json:"created_by_name"`
	GeneratedAt     time.Time              `json:"generated_at"`
	CreatedAt       time.Time              `json:"created_at"`
}

type reportDetailView struct {
	reportListItemView
	Snapshot reports.ReportData `json:"snapshot"`
}

func (a *API) reportBranding(ctx context.Context) reports.Branding {
	version := strings.TrimSpace(a.cfg.Version)
	if version == "" {
		version = "dev"
	}
	b := reports.Branding{
		SystemName:    "Honeynet",
		SystemVersion: version,
		Copyright:     "© Honeynet",
		AccentColor:   "#b91c1c",
	}
	if a.db == nil || !dbHasTable(a.db, &store.PlatformOEMSetting{}) {
		return b
	}
	var oem store.PlatformOEMSetting
	if err := a.db.WithContext(ctx).Select(platformOEMMetadataColumns).
		First(&oem, "id = ?", store.PlatformOEMSettingID).Error; err == nil {
		if strings.TrimSpace(oem.SystemName) != "" {
			b.SystemName = oem.SystemName
		}
		if strings.TrimSpace(oem.SystemVersion) != "" && !isUnsetVersionText(oem.SystemVersion) {
			b.SystemVersion = oem.SystemVersion
		}
		if strings.TrimSpace(oem.Copyright) != "" {
			b.Copyright = oem.Copyright
		}
		b.CompanyWebsite = oem.OfficialWebsiteURL
		if strings.TrimSpace(oem.SystemLogoSHA256) != "" {
			b.SystemLogoURL = "/api/v1/platform/assets/system?v=" + oem.SystemLogoSHA256
		}
	}
	return b
}

func isUnsetVersionText(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "" || s == "dev"
}

func decodeChannelIDs(raw datatypes.JSON) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || len(ids) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func encodeChannelIDs(ids []string) datatypes.JSON {
	if len(ids) == 0 {
		return datatypes.JSON("[]")
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return datatypes.JSON("[]")
	}
	return datatypes.JSON(raw)
}

func (a *API) validateReportNetworkDomain(ctx context.Context, domainID string) (int, string, string) {
	id := strings.TrimSpace(domainID)
	if id == "" || a.db == nil || !dbHasTable(a.db, &store.NetworkDomain{}) {
		return 0, "", ""
	}
	var dom store.NetworkDomain
	if err := a.db.WithContext(ctx).Select("id").First(&dom, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在"
		}
		return http.StatusInternalServerError, "DOMAIN_QUERY_FAILED", "校验网络域失败"
	}
	return 0, "", ""
}

func (a *API) validateReportChannelIDs(ctx context.Context, rawIDs []string) ([]string, int, string, string) {
	seen := make(map[string]struct{}, len(rawIDs))
	cleaned := make([]string, 0, len(rawIDs))
	for _, raw := range rawIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			return nil, http.StatusBadRequest, "INVALID_ALERT_CHANNEL", "告警通道 ID 不能为空"
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleaned = append(cleaned, id)
	}
	if len(cleaned) == 0 {
		return []string{}, 0, "", ""
	}
	if a.db == nil || !dbHasTable(a.db, &store.AlertChannel{}) {
		return nil, http.StatusBadRequest, "INVALID_ALERT_CHANNEL", "告警通道表尚未就绪"
	}
	var channels []store.AlertChannel
	if err := a.db.WithContext(ctx).Select("id", "type").Where("id IN ?", cleaned).Find(&channels).Error; err != nil {
		return nil, http.StatusInternalServerError, "CHANNEL_QUERY_FAILED", "校验告警通道失败"
	}
	found := make(map[string]string, len(channels))
	for _, ch := range channels {
		found[ch.ID] = ch.Type
	}
	for _, id := range cleaned {
		chType, exists := found[id]
		if !exists {
			return nil, http.StatusBadRequest, "INVALID_ALERT_CHANNEL", fmt.Sprintf("指定的告警通道不存在: %s", id)
		}
		if chType == alerting.SOAR {
			return nil, http.StatusBadRequest, "INVALID_ALERT_CHANNEL", "报告定时推送不支持 SOAR 处置通道"
		}
	}
	return cleaned, 0, "", ""
}

func decodeReportWarnings(raw datatypes.JSON) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return []string{}
	}
	return out
}

func decodeReportSummary(raw datatypes.JSON, periodType string, partial bool, warnCount int) reports.CompactSummary {
	var s reports.CompactSummary
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &s)
	}
	if s.PeriodType == "" {
		s.PeriodType = periodType
	}
	s.PartialData = partial
	if s.WarningCount == 0 && warnCount > 0 {
		s.WarningCount = warnCount
	}
	return s
}

func toReportListItemView(r store.SecurityReport) reportListItemView {
	warns := decodeReportWarnings(r.DataWarnings)
	return reportListItemView{
		ID:              r.ID,
		Title:           r.Title,
		PeriodType:      r.PeriodType,
		PeriodStart:     r.PeriodStart,
		PeriodEnd:       r.PeriodEnd,
		Timezone:        r.Timezone,
		NetworkDomainID: r.NetworkDomainID,
		ScheduleID:      r.ScheduleID,
		Status:          r.Status,
		PartialData:     r.PartialData,
		DataWarnings:    warns,
		Summary:         decodeReportSummary(r.Summary, r.PeriodType, r.PartialData, len(warns)),
		CreatedBy:       r.CreatedBy,
		CreatedByName:   r.CreatedByName,
		GeneratedAt:     r.GeneratedAt,
		CreatedAt:       r.CreatedAt,
	}
}

func (a *API) generateAndPersistReport(
	ctx context.Context,
	title string,
	period reports.PeriodWindow,
	domainID string,
	scheduleID string,
	userID, username string,
) (store.SecurityReport, reports.ReportData, error) {
	now := time.Now().UTC()
	data, err := reports.Collect(ctx, a.db, a.analytics, reports.CollectOptions{
		Title:           title,
		Period:          period,
		NetworkDomainID: domainID,
		Branding:        a.reportBranding(ctx),
		Now:             now,
	})
	if err != nil {
		return store.SecurityReport{}, reports.ReportData{}, err
	}
	// Guarantee snapshots stored in SQL never contain plaintext passwords/auth_responses.
	data = reports.ScrubSensitive(data)
	status := reports.StatusReady
	if data.PartialData {
		status = reports.StatusPartial
	}
	warnJSON, _ := json.Marshal(data.DataWarnings)
	summaryJSON, _ := json.Marshal(data.Summary())
	snapJSON, _ := json.Marshal(data)

	row := store.SecurityReport{
		Base:            store.Base{ID: uuid.NewString()},
		Title:           clampVARCHAR(data.Title, 191),
		PeriodType:      period.PeriodType,
		PeriodStart:     period.Start,
		PeriodEnd:       period.End,
		Timezone:        period.Timezone,
		NetworkDomainID: strings.TrimSpace(domainID),
		ScheduleID:      strings.TrimSpace(scheduleID),
		Status:          status,
		PartialData:     data.PartialData,
		DataWarnings:    datatypes.JSON(warnJSON),
		Summary:         datatypes.JSON(summaryJSON),
		Snapshot:        datatypes.JSON(snapJSON),
		CreatedBy:       userID,
		CreatedByName:   username,
		GeneratedAt:     data.GeneratedAt,
	}
	if err := a.db.WithContext(ctx).Create(&row).Error; err != nil {
		return store.SecurityReport{}, reports.ReportData{}, err
	}
	return row, data, nil
}

func (a *API) reportOverview(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	period, err := reports.ResolvePeriod(
		c.Query("period_type"),
		c.Query("period_start"),
		c.Query("period_end"),
		c.Query("timezone"),
		time.Now().UTC(),
	)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_REPORT_PERIOD", err.Error())
		return
	}
	domainID := strings.TrimSpace(c.Query("network_domain_id"))
	if status, code, msg := a.validateReportNetworkDomain(c.Request.Context(), domainID); status != 0 {
		fail(c, status, code, msg)
		return
	}
	data, err := reports.Collect(c.Request.Context(), a.db, a.analytics, reports.CollectOptions{
		Period:          period,
		NetworkDomainID: domainID,
		Branding:        a.reportBranding(c.Request.Context()),
		Now:             time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, reports.ErrNetworkDomainNotFound) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "REPORT_COLLECT_FAILED", "汇总报告素材失败")
		return
	}
	ok(c, reports.ScrubSensitive(data))
}

func (a *API) listReports(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.SecurityReport{}) {
		ok(c, pageResult([]reportListItemView{}, 0, p, s))
		return
	}
	q := db.Model(&store.SecurityReport{})
	if pt := strings.TrimSpace(c.Query("period_type")); pt != "" {
		q = q.Where("period_type = ?", pt)
	}
	if dom := strings.TrimSpace(c.Query("network_domain_id")); dom != "" {
		q = q.Where("network_domain_id = ?", dom)
	}
	if kw := strings.TrimSpace(c.Query("q")); kw != "" {
		like := store.LikePattern(kw)
		q = q.Where("title LIKE ? OR created_by_name LIKE ?", like, like)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusInternalServerError, "REPORT_QUERY_FAILED", "查询报告列表失败")
		return
	}
	var rows []store.SecurityReport
	if int64(p-1) <= total/int64(s) {
		if err := q.Select("id", "created_at", "updated_at", "title", "period_type", "period_start", "period_end", "timezone", "network_domain_id", "schedule_id", "status", "partial_data", "data_warnings", "summary", "created_by", "created_by_name", "generated_at").
			Order("generated_at DESC, id DESC").
			Offset((p - 1) * s).Limit(s).Find(&rows).Error; err != nil {
			fail(c, http.StatusInternalServerError, "REPORT_QUERY_FAILED", "查询报告列表失败")
			return
		}
	}
	items := make([]reportListItemView, 0, len(rows))
	for _, r := range rows {
		items = append(items, toReportListItemView(r))
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) createReport(c *gin.Context) {
	var req createReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "报告参数格式错误")
		return
	}
	if !dbHasTable(a.db, &store.SecurityReport{}) {
		fail(c, http.StatusServiceUnavailable, "REPORTS_UNAVAILABLE", "报告存储表尚未就绪")
		return
	}
	period, err := reports.ResolvePeriod(req.PeriodType, req.PeriodStart, req.PeriodEnd, req.Timezone, time.Now().UTC())
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_REPORT_PERIOD", err.Error())
		return
	}
	domainID := strings.TrimSpace(req.NetworkDomainID)
	if status, code, msg := a.validateReportNetworkDomain(c.Request.Context(), domainID); status != 0 {
		fail(c, status, code, msg)
		return
	}
	user := currentUser(c)
	row, data, err := a.generateAndPersistReport(
		c.Request.Context(),
		strings.TrimSpace(req.Title),
		period,
		domainID,
		"",
		user.ID,
		user.Username,
	)
	if err != nil {
		if errors.Is(err, reports.ErrNetworkDomainNotFound) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "REPORT_CREATE_FAILED", "生成报告失败")
		return
	}
	setAuditChange(c, "security_report", row.ID, nil, gin.H{"period_type": row.PeriodType, "network_domain_id": row.NetworkDomainID, "status": row.Status, "partial_data": row.PartialData})
	created(c, reportDetailView{reportListItemView: toReportListItemView(row), Snapshot: data})
}

func (a *API) getReport(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.SecurityReport{}) {
		fail(c, http.StatusNotFound, "REPORT_NOT_FOUND", "报告不存在")
		return
	}
	var row store.SecurityReport
	if err := db.First(&row, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "REPORT_NOT_FOUND", "报告不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "REPORT_QUERY_FAILED", "读取报告失败")
		return
	}
	var snap reports.ReportData
	if len(row.Snapshot) > 0 {
		if err := json.Unmarshal(row.Snapshot, &snap); err != nil {
			fail(c, http.StatusInternalServerError, "REPORT_CORRUPTED", "报告快照解析失败")
			return
		}
	}
	snap = reports.ScrubSensitive(snap)
	ok(c, reportDetailView{reportListItemView: toReportListItemView(row), Snapshot: snap})
}

func (a *API) exportReport(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "html")))
	switch format {
	case "html", "docx", "pdf", "xlsx":
	default:
		fail(c, http.StatusBadRequest, "INVALID_REPORT_FORMAT", "导出格式仅支持 html、docx、pdf 或 xlsx")
		return
	}

	wantsSensitive := c.Query("include_sensitive") == "1" || strings.EqualFold(c.Query("include_sensitive"), "true")
	user := currentUser(c)
	isPrivileged := user.Role == "admin" || user.Role == "operator"
	if wantsSensitive && !isPrivileged {
		fail(c, http.StatusForbidden, "SENSITIVE_CREDENTIALS_FORBIDDEN", "当前账号无权导出敏感凭据明文")
		return
	}

	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.SecurityReport{}) {
		fail(c, http.StatusNotFound, "REPORT_NOT_FOUND", "报告不存在")
		return
	}
	var row store.SecurityReport
	if err := db.First(&row, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "REPORT_NOT_FOUND", "报告不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "REPORT_QUERY_FAILED", "读取报告失败")
		return
	}
	var snap reports.ReportData
	if len(row.Snapshot) == 0 || json.Unmarshal(row.Snapshot, &snap) != nil {
		fail(c, http.StatusInternalServerError, "REPORT_CORRUPTED", "报告快照解析失败")
		return
	}
	snap = reports.ScrubSensitive(snap)
	if wantsSensitive {
		hydrated, err := reports.HydrateSensitiveCredentials(c.Request.Context(), a.db, a.analytics, snap)
		if err != nil {
			fail(c, http.StatusInternalServerError, "SENSITIVE_HYDRATION_FAILED", "读取敏感凭据明细失败")
			return
		}
		snap = hydrated
	}

	var (
		payload     []byte
		contentType string
		err         error
	)
	switch format {
	case "html":
		payload, err = reports.RenderHTML(snap)
		contentType = "text/html; charset=utf-8"
	case "docx":
		payload, err = reports.RenderDOCX(snap)
		contentType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case "xlsx":
		payload, err = reports.RenderXLSX(snap)
		contentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	case "pdf":
		payload, err = reports.RenderPDF(snap)
		contentType = "application/pdf"
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, "REPORT_EXPORT_FAILED", "渲染报告导出文件失败")
		return
	}

	disposition := "attachment"
	if strings.EqualFold(strings.TrimSpace(c.Query("disposition")), "inline") && (format == "html" || format == "pdf") {
		disposition = "inline"
	}
	asciiName, utf8Name := reports.SafeExportFilenameWithBrand(snap.Branding.SystemName, row.Title, row.PeriodType, row.ID, format)
	c.Header("X-Content-Type-Options", "nosniff")
	// Keep strict CSP sandbox on HTML exports and attachments; omit on inline
	// PDF so built-in browser PDF viewers render without being blocked.
	if !(format == "pdf" && disposition == "inline") {
		c.Header("Content-Security-Policy", "sandbox")
	} else {
		c.Writer.Header().Del("Content-Security-Policy")
	}
	c.Header("Content-Disposition", fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, disposition, asciiName, url.PathEscape(utf8Name)))

	if user.ID != "" && dbHasTable(db, &store.AuditLog{}) {
		detail, _ := json.Marshal(map[string]any{
			"request_id":        c.GetString("request_id"),
			"report_id":         row.ID,
			"period_type":       row.PeriodType,
			"format":            format,
			"disposition":       disposition,
			"include_sensitive": wantsSensitive,
			"bytes":             len(payload),
		})
		if auditErr := db.Create(&store.AuditLog{
			Base: store.NewBase(), UserID: user.ID, Username: user.Username,
			Action: "EXPORT", Object: "/api/v1/reports/:id/export", IP: c.ClientIP(),
			Detail: datatypes.JSON(detail),
		}).Error; auditErr != nil {
			log.Printf("report export audit log failed (report_id=%s sensitive=%t): %v", row.ID, wantsSensitive, auditErr)
			if wantsSensitive {
				fail(c, http.StatusInternalServerError, "AUDIT_LOG_FAILED", "记录敏感导出审计日志失败，已拒绝导出明文")
				return
			}
		}
	}
	c.Data(http.StatusOK, contentType, payload)
}

func (a *API) deleteReport(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.SecurityReport{}) {
		fail(c, http.StatusNotFound, "REPORT_NOT_FOUND", "报告不存在")
		return
	}
	res := db.Delete(&store.SecurityReport{}, "id = ?", c.Param("id"))
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "REPORT_DELETE_FAILED", "删除报告失败")
		return
	}
	if res.RowsAffected == 0 {
		fail(c, http.StatusNotFound, "REPORT_NOT_FOUND", "报告不存在")
		return
	}
	setAuditChange(c, "security_report", c.Param("id"), nil, gin.H{"deleted": true})
	okEmpty(c)
}

func (a *API) listReportSchedules(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ReportSchedule{}) {
		ok(c, pageResult([]reportScheduleView{}, 0, p, s))
		return
	}
	q := db.Model(&store.ReportSchedule{})
	if dom := strings.TrimSpace(c.Query("network_domain_id")); dom != "" {
		q = q.Where("network_domain_id = ?", dom)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusInternalServerError, "SCHEDULE_QUERY_FAILED", "查询报告计划失败")
		return
	}
	items := []store.ReportSchedule{}
	if int64(p-1) <= total/int64(s) {
		if err := q.Order("created_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
			fail(c, http.StatusInternalServerError, "SCHEDULE_QUERY_FAILED", "查询报告计划失败")
			return
		}
	}
	views := make([]reportScheduleView, 0, len(items))
	for _, it := range items {
		views = append(views, toReportScheduleView(it))
	}
	ok(c, pageResult(views, total, p, s))
}

func (a *API) createReportSchedule(c *gin.Context) {
	var req reportScheduleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "计划任务参数格式错误")
		return
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" || len([]rune(name)) > 128 {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "计划名称不能为空且长度不超过 128")
		return
	}
	periodType := reports.PeriodDaily
	if req.PeriodType != nil && strings.TrimSpace(*req.PeriodType) != "" {
		periodType = *req.PeriodType
	}
	tz := reports.DefaultTimezone
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		tz = *req.Timezone
	}
	runHour, runMinute := 8, 0
	if req.RunHour != nil {
		runHour = *req.RunHour
	}
	if req.RunMinute != nil {
		runMinute = *req.RunMinute
	}
	runWeekday, runDay, runMonth := 1, 1, 1
	if req.RunWeekday != nil {
		runWeekday = *req.RunWeekday
	}
	if req.RunDay != nil {
		runDay = *req.RunDay
	}
	if req.RunMonth != nil {
		runMonth = *req.RunMonth
	}
	spec, err := reports.NormalizeScheduleSpec(reports.ScheduleSpec{
		PeriodType: periodType,
		Timezone:   tz,
		RunHour:    runHour,
		RunMinute:  runMinute,
		RunWeekday: runWeekday,
		RunDay:     runDay,
		RunMonth:   runMonth,
	})
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_SCHEDULE", err.Error())
		return
	}
	domainID := ""
	if req.NetworkDomainID != nil {
		domainID = strings.TrimSpace(*req.NetworkDomainID)
	}
	if status, code, msg := a.validateReportNetworkDomain(c.Request.Context(), domainID); status != 0 {
		fail(c, status, code, msg)
		return
	}
	var channelIDs []string
	if req.ChannelIDs != nil {
		validated, status, code, msg := a.validateReportChannelIDs(c.Request.Context(), *req.ChannelIDs)
		if status != 0 {
			fail(c, status, code, msg)
			return
		}
		channelIDs = validated
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var nextRun *time.Time
	if enabled {
		t, err := reports.NextScheduleRun(spec, time.Now().UTC())
		if err != nil {
			fail(c, http.StatusBadRequest, "INVALID_SCHEDULE", err.Error())
			return
		}
		nextRun = &t
	}
	row := store.ReportSchedule{
		Base:             store.Base{ID: uuid.NewString()},
		Name:             name,
		PeriodType:       spec.PeriodType,
		Timezone:         spec.Timezone,
		RunHour:          spec.RunHour,
		RunMinute:        spec.RunMinute,
		RunWeekday:       spec.RunWeekday,
		RunDay:           spec.RunDay,
		RunMonth:         spec.RunMonth,
		NetworkDomainID:  domainID,
		Enabled:          enabled,
		IncludeSensitive: false, // Never push plaintext creds via scheduled outbound jobs.
		ChannelIDs:       encodeChannelIDs(channelIDs),
		NextRunAt:        nextRun,
		CreatedBy:        currentUser(c).ID,
		Revision:         1,
	}
	if err := a.db.WithContext(c.Request.Context()).Create(&row).Error; err != nil {
		fail(c, http.StatusInternalServerError, "SCHEDULE_CREATE_FAILED", "创建报告计划失败")
		return
	}
	view := toReportScheduleView(row)
	setAuditChange(c, "report_schedule", row.ID, nil, view)
	created(c, view)
}

func (a *API) updateReportSchedule(c *gin.Context) {
	var req reportScheduleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "计划任务参数格式错误")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	var existing store.ReportSchedule
	if err := db.First(&existing, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "SCHEDULE_NOT_FOUND", "报告计划不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "SCHEDULE_QUERY_FAILED", "读取报告计划失败")
		return
	}
	if req.Revision != nil && *req.Revision != existing.Revision {
		fail(c, http.StatusConflict, "SCHEDULE_CHANGED", "报告计划已被其他操作修改，请刷新后重试")
		return
	}
	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
		if name == "" {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "计划名称不能为空")
			return
		}
	}
	if len([]rune(name)) > 128 {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "计划名称长度不能超过 128")
		return
	}
	periodType := existing.PeriodType
	if req.PeriodType != nil && strings.TrimSpace(*req.PeriodType) != "" {
		periodType = *req.PeriodType
	}
	tz := existing.Timezone
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		tz = *req.Timezone
	}
	runHour := existing.RunHour
	if req.RunHour != nil {
		runHour = *req.RunHour
	}
	runMinute := existing.RunMinute
	if req.RunMinute != nil {
		runMinute = *req.RunMinute
	}
	runWeekday := existing.RunWeekday
	if req.RunWeekday != nil {
		runWeekday = *req.RunWeekday
	}
	runDay := existing.RunDay
	if req.RunDay != nil {
		runDay = *req.RunDay
	}
	runMonth := existing.RunMonth
	if req.RunMonth != nil {
		runMonth = *req.RunMonth
	}
	spec, err := reports.NormalizeScheduleSpec(reports.ScheduleSpec{
		PeriodType: periodType,
		Timezone:   tz,
		RunHour:    runHour,
		RunMinute:  runMinute,
		RunWeekday: runWeekday,
		RunDay:     runDay,
		RunMonth:   runMonth,
	})
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_SCHEDULE", err.Error())
		return
	}
	domainID := existing.NetworkDomainID
	if req.NetworkDomainID != nil {
		domainID = strings.TrimSpace(*req.NetworkDomainID)
		if status, code, msg := a.validateReportNetworkDomain(c.Request.Context(), domainID); status != 0 {
			fail(c, status, code, msg)
			return
		}
	}
	channelIDs := decodeChannelIDs(existing.ChannelIDs)
	if req.ChannelIDs != nil {
		validated, status, code, msg := a.validateReportChannelIDs(c.Request.Context(), *req.ChannelIDs)
		if status != 0 {
			fail(c, status, code, msg)
			return
		}
		channelIDs = validated
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var nextRun *time.Time
	if enabled {
		t, err := reports.NextScheduleRun(spec, time.Now().UTC())
		if err != nil {
			fail(c, http.StatusBadRequest, "INVALID_SCHEDULE", err.Error())
			return
		}
		nextRun = &t
	}
	encodedChannels := encodeChannelIDs(channelIDs)
	updates := map[string]any{
		"name":              name,
		"period_type":       spec.PeriodType,
		"timezone":          spec.Timezone,
		"run_hour":          spec.RunHour,
		"run_minute":        spec.RunMinute,
		"run_weekday":       spec.RunWeekday,
		"run_day":           spec.RunDay,
		"run_month":         spec.RunMonth,
		"network_domain_id": domainID,
		"enabled":           enabled,
		"include_sensitive": false,
		"channel_ids":       encodedChannels,
		"next_run_at":       nextRun,
		"revision":          gorm.Expr("revision + 1"),
		"updated_at":        time.Now().UTC(),
	}
	res := db.Model(&store.ReportSchedule{}).
		Where("id = ? AND revision = ?", existing.ID, existing.Revision).
		Updates(updates)
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "SCHEDULE_UPDATE_FAILED", "更新报告计划失败")
		return
	}
	if res.RowsAffected != 1 {
		fail(c, http.StatusConflict, "SCHEDULE_CHANGED", "报告计划已被其他操作修改，请刷新后重试")
		return
	}
	after := existing
	after.Name = name
	after.PeriodType = spec.PeriodType
	after.Timezone = spec.Timezone
	after.RunHour = spec.RunHour
	after.RunMinute = spec.RunMinute
	after.RunWeekday = spec.RunWeekday
	after.RunDay = spec.RunDay
	after.RunMonth = spec.RunMonth
	after.NetworkDomainID = domainID
	after.Enabled = enabled
	after.IncludeSensitive = false
	after.ChannelIDs = encodedChannels
	after.NextRunAt = nextRun
	after.Revision++
	setAuditChange(c, "report_schedule", after.ID, toReportScheduleView(existing), toReportScheduleView(after))
	ok(c, toReportScheduleView(after))
}

func (a *API) dispatchReportNotification(ctx context.Context, sched store.ReportSchedule, row store.SecurityReport, data reports.ReportData) (int, []string) {
	ids := decodeChannelIDs(sched.ChannelIDs)
	if len(ids) == 0 || a.db == nil || !dbHasTable(a.db, &store.AlertChannel{}) {
		return 0, nil
	}
	scrubbed := reports.ScrubSensitive(data)
	var channels []store.AlertChannel
	if err := a.db.WithContext(ctx).Where("id IN ? AND enabled = ? AND type <> ?", ids, true, alerting.SOAR).Find(&channels).Error; err != nil {
		return 0, []string{"查询推送告警通道失败: " + err.Error()}
	}
	if len(channels) == 0 {
		return 0, []string{"配置的告警通道均已禁用或不存在"}
	}

	branding := scrubbed.Branding
	sysName := strings.TrimSpace(branding.SystemName)
	if sysName == "" {
		sysName = "Honeynet"
	}
	scope := "全平台"
	if scrubbed.NetworkDomainName != "" {
		scope = "网络域 " + scrubbed.NetworkDomainName
	} else if scrubbed.NetworkDomainID != "" {
		scope = "网络域 " + scrubbed.NetworkDomainID
	}
	descLines := []string{
		fmt.Sprintf("范围: %s | 周期: %s ~ %s (%s)", scope, scrubbed.Period.DisplayStart, scrubbed.Period.DisplayEnd, scrubbed.Period.Timezone),
		fmt.Sprintf("核心指标: 事件 %d | 告警 %d (待处置 %d, 紧急 %d) | 事件链 %d (高风险 %d) | 凭据尝试 %d | 蜜饵累计命中 %d | 节点在线 %d/%d",
			scrubbed.KPIs.TotalEvents, scrubbed.KPIs.TotalAlerts, scrubbed.KPIs.PendingAlerts, scrubbed.KPIs.UrgentAlerts,
			scrubbed.KPIs.EpisodeCount, scrubbed.KPIs.HighRiskEpisodes, scrubbed.KPIs.CredentialCount,
			scrubbed.KPIs.CanaryHits, scrubbed.KPIs.OnlineNodes, scrubbed.KPIs.TotalNodes),
	}
	if scrubbed.Deltas != nil {
		descLines = append(descLines, fmt.Sprintf("%s: 事件 %+d, 告警 %+d, 事件链 %+d",
			scrubbed.Deltas.Label, scrubbed.Deltas.TotalEvents.Delta, scrubbed.Deltas.TotalAlerts.Delta, scrubbed.Deltas.EpisodeCount.Delta))
	}
	if scrubbed.PartialData {
		descLines = append(descLines, fmt.Sprintf("提示: 部分子查询受限（%d 项告警），请在报告中心查看详情。", len(scrubbed.DataWarnings)))
	}
	descLines = append(descLines, "说明: 推送消息仅含脱敏汇总指标，不包含任何明文凭据。")

	level := "info"
	if scrubbed.KPIs.UrgentAlerts > 0 || scrubbed.KPIs.CanaryHits > 0 && scrubbed.KPIs.CanaryPeriodTriggered > 0 {
		level = "high"
	}
	msg := alerting.Message{
		ConsoleURL:  strings.TrimRight(a.cfg.PublicURL, "/"),
		SystemName:  sysName,
		LinkPath:    "/reports",
		LinkLabel:   fmt.Sprintf("打开 %s 报告中心", sysName),
		MessageType: "honeynet.report",
		Alert: store.Alert{
			Base:        store.Base{ID: row.ID, CreatedAt: row.GeneratedAt, UpdatedAt: row.GeneratedAt},
			EventID:     row.ID,
			Title:       row.Title,
			Level:       level,
			Status:      "new",
			Service:     "reports",
			Description: strings.Join(descLines, "\n"),
		},
	}

	sender := alerting.NewSender()
	sent := 0
	var errs []string
	for _, ch := range channels {
		plainCfg, decErr := a.decryptAlertChannelConfig(ch.Config)
		if decErr != nil {
			errs = append(errs, fmt.Sprintf("%s: 通道密钥解密失败", ch.Name))
			continue
		}
		ch.Config = plainCfg
		sendCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		err := sender.Send(sendCtx, ch, msg)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", ch.Name, err.Error()))
			continue
		}
		sent++
	}
	return sent, errs
}

func (a *API) runReportScheduleNow(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ReportSchedule{}) || !dbHasTable(db, &store.SecurityReport{}) {
		fail(c, http.StatusNotFound, "SCHEDULE_NOT_FOUND", "报告计划不存在")
		return
	}
	var sched store.ReportSchedule
	if err := db.First(&sched, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "SCHEDULE_NOT_FOUND", "报告计划不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "SCHEDULE_QUERY_FAILED", "读取报告计划失败")
		return
	}
	now := time.Now().UTC()
	user := currentUser(c)
	// Manual "Run Now" uses the current period so operators immediately see live data.
	period, err := reports.ResolvePeriod(sched.PeriodType, "", "", sched.Timezone, now)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_REPORT_PERIOD", err.Error())
		return
	}
	title := fmt.Sprintf("%s（%s）", sched.Name, period.Label)
	row, data, err := a.generateAndPersistReport(c.Request.Context(), title, period, sched.NetworkDomainID, sched.ID, user.ID, user.Username)
	if err != nil {
		if errors.Is(err, reports.ErrNetworkDomainNotFound) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
		_ = db.Model(&store.ReportSchedule{}).Where("id = ?", sched.ID).Updates(map[string]any{
			"last_run_at": now, "last_status": reports.StatusFailed, "last_error": clampVARCHAR(err.Error(), 1024),
			"revision": gorm.Expr("revision + 1"),
		}).Error
		fail(c, http.StatusInternalServerError, "REPORT_CREATE_FAILED", "执行报告计划失败")
		return
	}
	sent, notifyErrs := a.dispatchReportNotification(c.Request.Context(), sched, row, data)
	lastErr := ""
	if len(notifyErrs) > 0 {
		lastErr = clampVARCHAR("推送部分失败: "+strings.Join(notifyErrs, "; "), 1024)
	}
	_ = db.Model(&store.ReportSchedule{}).Where("id = ?", sched.ID).Updates(map[string]any{
		"last_run_at": now, "last_report_id": row.ID, "last_status": row.Status, "last_error": lastErr,
		"include_sensitive": false,
		"revision":          gorm.Expr("revision + 1"),
	}).Error
	sched.LastRunAt = &now
	sched.LastReportID = row.ID
	sched.LastStatus = row.Status
	sched.LastError = lastErr
	sched.IncludeSensitive = false
	sched.Revision++
	setAuditChange(c, "report_schedule_run", sched.ID, nil, gin.H{"report_id": row.ID, "status": row.Status, "notifications_sent": sent, "notification_errors": len(notifyErrs)})
	ok(c, gin.H{
		"schedule":            toReportScheduleView(sched),
		"report":              reportDetailView{reportListItemView: toReportListItemView(row), Snapshot: data},
		"notifications_sent":  sent,
		"notification_errors": notifyErrs,
	})
}

func (a *API) deleteReportSchedule(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ReportSchedule{}) {
		fail(c, http.StatusNotFound, "SCHEDULE_NOT_FOUND", "报告计划不存在")
		return
	}
	res := db.Delete(&store.ReportSchedule{}, "id = ?", c.Param("id"))
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "SCHEDULE_DELETE_FAILED", "删除报告计划失败")
		return
	}
	if res.RowsAffected == 0 {
		fail(c, http.StatusNotFound, "SCHEDULE_NOT_FOUND", "报告计划不存在")
		return
	}
	setAuditChange(c, "report_schedule", c.Param("id"), nil, gin.H{"deleted": true})
	okEmpty(c)
}

func (a *API) runReportScheduler(ctx context.Context) {
	ticker := time.NewTicker(reportSchedulerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if a.ha != nil && !a.ha.IsLeader(haLeaseKeySweeper) {
				continue
			}
			a.tickReportSchedules(ctx, now.UTC())
		}
	}
}

// pruneSecurityReports enforces bounded retention (max age 365d, max count 500)
// while always preserving the latest report for each schedule.
func (a *API) pruneSecurityReports(ctx context.Context, now time.Time) int {
	if a.db == nil || !dbHasTable(a.db, &store.SecurityReport{}) {
		return 0
	}
	db := a.db.WithContext(ctx)
	protected := map[string]struct{}{}
	if dbHasTable(a.db, &store.ReportSchedule{}) {
		var schedIDs []string
		if err := db.Model(&store.ReportSchedule{}).
			Where("last_report_id <> ''").
			Pluck("last_report_id", &schedIDs).Error; err == nil {
			for _, id := range schedIDs {
				if id != "" {
					protected[id] = struct{}{}
				}
			}
		}
	}
	var latestBySched []struct {
		ID         string
		ScheduleID string
	}
	if err := db.Model(&store.SecurityReport{}).
		Select("id", "schedule_id").
		Where("schedule_id <> ''").
		Order("generated_at DESC, id DESC").
		Scan(&latestBySched).Error; err == nil {
		seenSched := map[string]struct{}{}
		for _, r := range latestBySched {
			if _, ok := seenSched[r.ScheduleID]; !ok {
				seenSched[r.ScheduleID] = struct{}{}
				protected[r.ID] = struct{}{}
			}
		}
	}
	protectedSlice := make([]string, 0, len(protected))
	for id := range protected {
		protectedSlice = append(protectedSlice, id)
	}

	deleted := 0
	cutoff := now.Add(-reportRetentionMaxAge)
	genCol, bound := sqlClock(db, "generated_at")
	ageQ := db.Model(&store.SecurityReport{}).Select("id").Where(genCol+" < "+bound, cutoff)
	if len(protectedSlice) > 0 {
		ageQ = ageQ.Where("id NOT IN ?", protectedSlice)
	}
	var expiredIDs []string
	if err := ageQ.Order(genCol + " ASC").Limit(reportPruneBatch).Pluck("id", &expiredIDs).Error; err == nil && len(expiredIDs) > 0 {
		res := db.Where("id IN ?", expiredIDs).Delete(&store.SecurityReport{})
		if res.Error == nil {
			deleted += int(res.RowsAffected)
		}
	}

	var total int64
	if err := db.Model(&store.SecurityReport{}).Count(&total).Error; err != nil || total <= reportRetentionMaxCount {
		return deleted
	}
	excess := int(total - reportRetentionMaxCount)
	if excess > reportPruneBatch {
		excess = reportPruneBatch
	}
	cntQ := db.Model(&store.SecurityReport{}).Select("id")
	if len(protectedSlice) > 0 {
		cntQ = cntQ.Where("id NOT IN ?", protectedSlice)
	}
	var oldestIDs []string
	if err := cntQ.Order(genCol + " ASC, id ASC").Limit(excess).Pluck("id", &oldestIDs).Error; err == nil && len(oldestIDs) > 0 {
		res := db.Where("id IN ?", oldestIDs).Delete(&store.SecurityReport{})
		if res.Error == nil {
			deleted += int(res.RowsAffected)
		}
	}
	return deleted
}

// tickReportSchedules claims due schedules via CAS revision update so multiple
// HA replicas never emit duplicate scheduled reports, performs bounded 1-shot
// retry on generation failure, dispatches desensitized alert summaries, and
// enforces security_reports retention.
func (a *API) tickReportSchedules(ctx context.Context, now time.Time) int {
	if a.db == nil || !dbHasTable(a.db, &store.ReportSchedule{}) || !dbHasTable(a.db, &store.SecurityReport{}) {
		return 0
	}
	defer func() {
		if n := a.pruneSecurityReports(ctx, now); n > 0 {
			log.Printf("pruned %d expired security reports", n)
		}
	}()
	db := a.db.WithContext(ctx)
	col, bound := sqlClock(db, "next_run_at")
	var due []store.ReportSchedule
	if err := db.Where("enabled = ? AND next_run_at IS NOT NULL AND "+col+" <= "+bound, true, now).
		Order(col + " ASC").Limit(reportSchedulerBatch).Find(&due).Error; err != nil {
		return 0
	}
	executed := 0
	for _, sched := range due {
		nextRun, err := reports.NextScheduleRun(reports.ScheduleSpec{
			PeriodType: sched.PeriodType,
			Timezone:   sched.Timezone,
			RunHour:    sched.RunHour,
			RunMinute:  sched.RunMinute,
			RunWeekday: sched.RunWeekday,
			RunDay:     sched.RunDay,
			RunMonth:   sched.RunMonth,
		}, now)
		if err != nil {
			_ = db.Model(&store.ReportSchedule{}).Where("id = ? AND revision = ?", sched.ID, sched.Revision).Updates(map[string]any{
				"last_run_at": now, "last_status": reports.StatusFailed, "last_error": clampVARCHAR(err.Error(), 1024),
				"revision": gorm.Expr("revision + 1"),
			}).Error
			continue
		}
		claim := db.Model(&store.ReportSchedule{}).
			Where("id = ? AND revision = ? AND enabled = ?", sched.ID, sched.Revision, true).
			Updates(map[string]any{
				"next_run_at": nextRun,
				"revision":    gorm.Expr("revision + 1"),
				"updated_at":  now,
			})
		if claim.Error != nil || claim.RowsAffected != 1 {
			continue
		}
		period, pErr := reports.ResolveCompletedPeriod(sched.PeriodType, sched.Timezone, now)
		if pErr != nil {
			_ = db.Model(&store.ReportSchedule{}).Where("id = ?", sched.ID).Updates(map[string]any{
				"last_run_at": now, "last_status": reports.StatusFailed, "last_error": clampVARCHAR(pErr.Error(), 1024),
			}).Error
			continue
		}
		title := fmt.Sprintf("%s（%s）", sched.Name, period.Label)
		row, data, gErr := a.generateAndPersistReport(ctx, title, period, sched.NetworkDomainID, sched.ID, "", "system-scheduler")
		if gErr != nil {
			alreadyRetried := strings.HasPrefix(sched.LastError, reportRetryPrefix)
			updates := map[string]any{
				"last_run_at": now,
				"last_status": reports.StatusFailed,
			}
			if !alreadyRetried && !errors.Is(gErr, reports.ErrNetworkDomainNotFound) {
				updates["last_error"] = clampVARCHAR(reportRetryPrefix+gErr.Error(), 1024)
				updates["next_run_at"] = now.Add(reportRetryDelay)
			} else {
				updates["last_error"] = clampVARCHAR("自动重试后仍失败: "+gErr.Error(), 1024)
			}
			_ = db.Model(&store.ReportSchedule{}).Where("id = ?", sched.ID).Updates(updates).Error
			continue
		}
		_, notifyErrs := a.dispatchReportNotification(ctx, sched, row, data)
		lastErr := ""
		if len(notifyErrs) > 0 {
			lastErr = clampVARCHAR("推送部分失败: "+strings.Join(notifyErrs, "; "), 1024)
		}
		_ = db.Model(&store.ReportSchedule{}).Where("id = ?", sched.ID).Updates(map[string]any{
			"last_run_at": now, "last_report_id": row.ID, "last_status": row.Status, "last_error": lastErr,
			"include_sensitive": false,
		}).Error
		executed++
	}
	return executed
}

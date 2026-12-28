package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/reports"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type reportFailingAnalyticsStub struct {
	analytics.Store
}

func (reportFailingAnalyticsStub) Dashboard(context.Context, time.Time, time.Time) (analytics.DashboardStats, error) {
	return analytics.DashboardStats{}, errors.New("clickhouse down")
}
func (reportFailingAnalyticsStub) Trends(context.Context, time.Time, time.Time) ([]analytics.DayCount, error) {
	return nil, errors.New("clickhouse down")
}
func (reportFailingAnalyticsStub) TopAttackers(context.Context, time.Time, time.Time, string) ([]analytics.AttackerCount, error) {
	return nil, errors.New("clickhouse down")
}
func (reportFailingAnalyticsStub) ListCredentials(context.Context, analytics.CredentialFilter) (analytics.CredentialPage, error) {
	return analytics.CredentialPage{}, errors.New("clickhouse down")
}
func (reportFailingAnalyticsStub) List(context.Context, analytics.EventFilter) (analytics.EventPage, error) {
	return analytics.EventPage{}, errors.New("clickhouse down")
}

func newReportsTestEnv(t *testing.T) (*gin.Engine, *gorm.DB, *API, string, string, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	cfg := config.Config{Version: "1.1.0", PublicURL: "https://console.example.test", AdminUsername: "admin", AdminPassword: "TestPassword!123"}
	if err := db.AutoMigrate(
		&store.User{}, &store.AuditLog{}, &store.PlatformOEMSetting{}, &store.NetworkDomain{}, &store.NodeDomainBinding{},
		&store.Node{}, &store.PotService{}, &store.PotInstance{}, &store.Decoy{},
		&store.CanaryBreadcrumb{}, &store.AttackEvent{}, &store.Alert{}, &store.Incident{}, &store.IncidentAlert{},
		&store.AlertChannel{}, &store.DetectionRule{}, &store.AttackEpisode{}, &store.AttackerDossier{},
		&store.DarkIPLease{}, &store.BGPPeer{}, &store.ResponseLease{},
		&store.SecurityReport{}, &store.ReportSchedule{},
	); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&store.PlatformOEMSetting{
		Base: store.Base{ID: store.PlatformOEMSettingID}, SystemName: "Honeynet", SystemVersion: "0.25.0-ops.20261212", Revision: 2,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateAndSeed(db, cfg); err != nil {
		t.Fatal(err)
	}
	var synced store.PlatformOEMSetting
	if err := db.First(&synced, "id = ?", store.PlatformOEMSettingID).Error; err != nil {
		t.Fatal(err)
	}
	if synced.SystemVersion != "1.1.0" {
		t.Fatalf("expected stale OEM version auto-synced to 1.1.0, got %q", synced.SystemVersion)
	}

	admin := store.User{Base: store.NewBase(), Username: "rpt-admin", PasswordHash: "x", Role: "admin", Enabled: true, TokenVersion: 1}
	op := store.User{Base: store.NewBase(), Username: "rpt-op", PasswordHash: "x", Role: "operator", Enabled: true, TokenVersion: 1}
	vw := store.User{Base: store.NewBase(), Username: "rpt-viewer", PasswordHash: "x", Role: "viewer", Enabled: true, TokenVersion: 1}
	for _, u := range []*store.User{&admin, &op, &vw} {
		if err := db.Create(u).Error; err != nil {
			t.Fatal(err)
		}
	}
	tm := NewTokenManager("reports-api-test-secret-0123456789abcdef", time.Hour).WithUserStore(db)
	adminTok, _, _ := tm.Issue(AuthUser{ID: admin.ID, Username: admin.Username, Role: admin.Role, TokenVersion: 1})
	opTok, _, _ := tm.Issue(AuthUser{ID: op.ID, Username: op.Username, Role: op.Role, TokenVersion: 1})
	vwTok, _, _ := tm.Issue(AuthUser{ID: vw.ID, Username: vw.Username, Role: vw.Role, TokenVersion: 1})

	api := &API{cfg: cfg, db: db, tokens: tm}
	r := gin.New()
	r.Use(requestID())
	authed := r.Group("/api/v1")
	authed.Use(tm.Middleware(), api.audit())
	authed.GET("/credential-resources", api.listCredentialResources)
	authed.GET("/reports/overview", api.reportOverview)
	authed.GET("/reports", api.listReports)
	authed.POST("/reports", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.createReport)
	authed.GET("/reports/:id", api.getReport)
	authed.GET("/reports/:id/export", api.exportReport)
	authed.DELETE("/reports/:id", requireRoles("admin", "operator"), api.deleteReport)
	authed.GET("/report-schedules", api.listReportSchedules)
	authed.POST("/report-schedules", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.createReportSchedule)
	authed.PUT("/report-schedules/:id", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.updateReportSchedule)
	authed.POST("/report-schedules/:id/run", requireRoles("admin", "operator"), api.runReportScheduleNow)
	authed.DELETE("/report-schedules/:id", requireRoles("admin", "operator"), api.deleteReportSchedule)
	return r, db, api, adminTok, opTok, vwTok
}

func seedRichReportData(t *testing.T, db *gorm.DB) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	node := store.Node{Base: store.NewBase(), Name: "北京核心诱捕节点", GroupName: "核心区", Status: "online", IP: "10.10.1.5", Version: "1.1.0", PublicIPs: datatypes.JSON(`[]`), PrivateIPs: datatypes.JSON(`[]`)}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "ssh", Name: "核心 SSH", Port: 2222, DesiredStatus: "running", ActualStatus: "running", Config: datatypes.JSON(`{}`)}
	if err := db.Create(&pot).Error; err != nil {
		t.Fatal(err)
	}
	ev := store.AttackEvent{
		EventID: uuid.NewString(), NodeID: node.ID, PotID: pot.ID, Service: "ssh", EventType: "ssh.credential",
		Timestamp: now.Add(-15 * time.Minute), SrcIP: "203.0.113.77", DstIP: "10.10.1.5", DstPort: 2222, Geo: "示例区域",
		Payload: datatypes.JSON(`{"username":"=CMD|' /C calc'!A0","password":"MyPlainPassword!99","mechanism":"SSH Password"}`),
		Tags:    datatypes.JSON(`["credential"]`),
	}
	if err := db.Create(&ev).Error; err != nil {
		t.Fatal(err)
	}
	oldEv := store.AttackEvent{
		EventID: uuid.NewString(), NodeID: node.ID, PotID: pot.ID, Service: "http", EventType: "web.request",
		Timestamp: now.AddDate(0, 0, -60), SrcIP: "198.51.100.88", DstIP: "10.10.1.5", DstPort: 80,
		Payload: datatypes.JSON(`{"path":"/login"}`), Tags: datatypes.JSON(`[]`),
	}
	if err := db.Create(&oldEv).Error; err != nil {
		t.Fatal(err)
	}
	httpCred := store.AttackEvent{
		EventID: uuid.NewString(), NodeID: node.ID, PotID: pot.ID, Service: "http", EventType: "web.credential",
		Timestamp: now.Add(-10 * time.Minute), SrcIP: "198.51.100.88", DstIP: "10.10.1.5", DstPort: 80,
		Payload: datatypes.JSON(`{"username":"webuser","password":"WebPassword!1"}`), Tags: datatypes.JSON(`["credential"]`),
	}
	if err := db.Create(&httpCred).Error; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 45; i++ {
		al := store.Alert{
			Base: store.Base{ID: uuid.NewString(), CreatedAt: now.Add(-time.Duration(i) * time.Minute)}, EventID: ev.EventID, RuleID: "rule-ssh", Fingerprint: uuid.NewString(),
			Title: "高危 SSH 爆破与凭据探测 <script>alert(1)</script>", Level: "high", Status: "new",
			SourceIP: "203.0.113.77", NodeID: node.ID, Service: "ssh",
		}
		if err := db.Create(&al).Error; err != nil {
			t.Fatal(err)
		}
	}
	ep := store.AttackEpisode{
		Base: store.NewBase(), NetworkDomainID: store.DefaultNetworkDomainID, DossierID: "dos-1",
		SourceIP: "203.0.113.77", ActiveSlot: boolPtr(true), Stage: "credential_access", Status: "active",
		RiskScore: 86, ActorClass: "interactive_human", RawEventCount: 15, AlertCount: 4, DistinctServices: 2, DistinctTargets: 1,
		MITRETechniques: datatypes.JSON(`["T1110","T1021"]`), FirstSeenAt: now.Add(-2 * time.Hour), LastSeenAt: now.Add(-10 * time.Minute),
	}
	if err := db.Create(&ep).Error; err != nil {
		t.Fatal(err)
	}
	canary := store.CanaryBreadcrumb{
		Base: store.NewBase(), Name: "财务库诱饵凭据", DomainID: store.DefaultNetworkDomainID,
		TokenKind: "mysql_cred", Username: "svc_fin_ro", SecretHash: strings.Repeat("a", 64),
		SourceNodeName: "北京核心诱捕节点", TargetService: "mysql", Status: "triggered", HitCount: 3,
		LastAttackerIP: "203.0.113.77", LastTriggeredAt: &now,
	}
	if err := db.Create(&canary).Error; err != nil {
		t.Fatal(err)
	}
}

func TestReportsFullLifecycleAllFourExportersAndSecurity(t *testing.T) {
	r, db, _, adminTok, opTok, vwTok := newReportsTestEnv(t)
	seedRichReportData(t, db)

	// Invalid timezone and unknown domain return 400 / 404.
	if st, _ := doAuthedJSON(t, r, vwTok, http.MethodGet, "/api/v1/reports/overview?period_type=daily&timezone=Invalid/TZ", nil); st != http.StatusBadRequest {
		t.Fatalf("invalid timezone expected 400, got %d", st)
	}
	if st, _ := doAuthedJSON(t, r, vwTok, http.MethodGet, "/api/v1/reports/overview?period_type=daily&network_domain_id=missing-dom", nil); st != http.StatusNotFound {
		t.Fatalf("unknown domain expected 404, got %d", st)
	}

	// Credential resources ?service= filtering on SQLite fallback.
	st, credBody := doAuthedJSON(t, r, vwTok, http.MethodGet, "/api/v1/credential-resources?service=ssh", nil)
	if st != http.StatusOK || responseData(t, credBody)["total"].(float64) != 1 {
		t.Fatalf("expected 1 ssh credential, got st=%d body=%#v", st, credBody)
	}

	// 1. Overview (yearly proves zero 30-day cap).
	st, body := doAuthedJSON(t, r, vwTok, http.MethodGet, "/api/v1/reports/overview?period_type=yearly", nil)
	if st != http.StatusOK {
		t.Fatalf("overview status=%d body=%#v", st, body)
	}
	ov := responseData(t, body)
	kpis := ov["kpis"].(map[string]any)
	if kpis["total_events"].(float64) < 2 {
		t.Fatalf("expected >=2 events in yearly window (beyond 30d), got %#v", kpis)
	}
	if kpis["canary_hits"].(float64) != 3 {
		t.Fatalf("expected canary_hits=3, got %#v", kpis)
	}
	if ov["previous_period"] == nil || ov["deltas"] == nil || ov["posture_snapshot_at"] == nil {
		t.Fatalf("expected previous_period, deltas, and posture_snapshot_at in overview")
	}

	// 2. Viewer cannot create report.
	st, _ = doAuthedJSON(t, r, vwTok, http.MethodPost, "/api/v1/reports", map[string]any{"period_type": "daily"})
	if st != http.StatusForbidden {
		t.Fatalf("viewer create report expected 403, got %d", st)
	}

	// 3. Operator creates daily report; password must be masked inside persisted snapshot.
	st, createdResp := doAuthedJSON(t, r, opTok, http.MethodPost, "/api/v1/reports", map[string]any{"title": "2026 运营测试日报", "period_type": "daily"})
	if st != http.StatusCreated {
		t.Fatalf("create report status=%d body=%#v", st, createdResp)
	}
	createdData := responseData(t, createdResp)
	reportID := createdData["id"].(string)
	rawCreate, _ := json.Marshal(createdData)
	if strings.Contains(string(rawCreate), "MyPlainPassword!99") {
		t.Fatal("plaintext password leaked inside persisted report snapshot")
	}

	// 4. HTML export (inline preview) escapes XSS and keeps CSP sandbox.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/"+reportID+"/export?format=html&disposition=inline", nil)
	req.Header.Set("Authorization", "Bearer "+vwTok)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("html export status=%d body=%s", rec.Code, rec.Body.String())
	}
	htmlStr := rec.Body.String()
	if !strings.Contains(htmlStr, "<svg") || !strings.Contains(htmlStr, `href="#sec-overview"`) || !strings.Contains(htmlStr, reports.MaskedValue) {
		t.Fatalf("html missing svg/toc/masked password")
	}
	if strings.Contains(htmlStr, "<script>alert(1)</script>") || strings.Contains(htmlStr, "MyPlainPassword!99") {
		t.Fatal("html export failed XSS escaping or credential masking")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "inline;") ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on html export: %#v", rec.Header())
	}

	// 5. Viewer cannot export include_sensitive=true.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/reports/"+reportID+"/export?format=xlsx&include_sensitive=true", nil)
	req.Header.Set("Authorization", "Bearer "+vwTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer sensitive export expected 403, got %d", rec.Code)
	}

	// 6. DOCX export: valid zip + valid XML + SimSun font + fontTable + tables.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/reports/"+reportID+"/export?format=docx", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("docx export status=%d", rec.Code)
	}
	docxFiles := validateZipXML(t, rec.Body.Bytes())
	if !strings.Contains(string(docxFiles["word/styles.xml"]), "SimSun") || !strings.Contains(string(docxFiles["word/fontTable.xml"]), "Noto Sans CJK SC") || !strings.Contains(string(docxFiles["word/document.xml"]), "<w:tbl>") {
		t.Fatal("docx missing SimSun style, fontTable fallback, or w:tbl")
	}

	// 7. XLSX export with include_sensitive=true: 10 sheets, formula injection neutralized, plaintext hydrated.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/reports/"+reportID+"/export?format=xlsx&include_sensitive=true", nil)
	req.Header.Set("Authorization", "Bearer "+opTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("xlsx export status=%d", rec.Code)
	}
	xlsxFiles := validateZipXML(t, rec.Body.Bytes())
	wbXML := string(xlsxFiles["xl/workbook.xml"])
	for _, sheet := range []string{"概览汇总", "告警明细", "攻击事件", "攻击源排行", "捕获凭据", "ATT&amp;CK 覆盖", "攻击者画像", "凭据统计", "蜜饵追踪", "节点健康"} {
		if !strings.Contains(wbXML, sheet) {
			t.Fatalf("xlsx missing sheet %q in %s", sheet, wbXML)
		}
	}
	credSheet := string(xlsxFiles["xl/worksheets/sheet5.xml"])
	if !strings.Contains(credSheet, `&#39;=CMD|`) {
		t.Fatalf("xlsx formula injection not neutralized: %s", credSheet)
	}
	if !strings.Contains(credSheet, "MyPlainPassword!99") {
		t.Fatalf("authorized sensitive export did not hydrate plaintext password")
	}

	// 8. PDF export (inline): omits CSP sandbox, keeps nosniff, uses proportional widths + UTF-16BE metadata.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/reports/"+reportID+"/export?format=pdf&disposition=inline", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pdf export status=%d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "sandbox") {
		t.Fatalf("inline PDF must omit CSP sandbox, got %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("inline PDF must keep X-Content-Type-Options: nosniff")
	}
	pdfBytes := rec.Body.Bytes()
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4")) ||
		!bytes.Contains(pdfBytes, []byte("/STSong-Light")) ||
		!bytes.Contains(pdfBytes, []byte("/UniGB-UTF16-H")) ||
		!bytes.Contains(pdfBytes, []byte("/W [1 [")) ||
		!bytes.Contains(pdfBytes, []byte("/Producer <FEFF")) {
		t.Fatal("pdf missing required Type0 CJK font headers or proportional widths")
	}
	if exec.Command("python3", "-c", "import pypdf").Run() == nil {
		tmpPDF := filepath.Join(t.TempDir(), "report.pdf")
		if err := os.WriteFile(tmpPDF, pdfBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		pyCmd := exec.Command("python3", "-c", `
import sys
from pypdf import PdfReader
r = PdfReader(sys.argv[1])
assert len(r.pages) >= 2, f"expected >=2 pages, got {len(r.pages)}"
txt = "\n".join((p.extract_text() or "") for p in r.pages)
assert len(txt.strip()) > 20 and any("\u4e00" <= ch <= "\u9fff" for ch in txt), "extracted CJK text missing"
assert "MyPlainPassword!99" not in txt, "plaintext password leaked into default PDF"
`, tmpPDF)
		if out, err := pyCmd.CombinedOutput(); err != nil {
			t.Fatalf("pypdf validation failed: %v (%s)", err, string(out))
		}
	}

	var exportAudits int64
	if err := db.Model(&store.AuditLog{}).Where("action = ?", "EXPORT").Count(&exportAudits).Error; err != nil || exportAudits < 4 {
		t.Fatalf("expected >=4 EXPORT audits, got %d err=%v", exportAudits, err)
	}

	// 9. List, Get, Delete report.
	st, listResp := doAuthedJSON(t, r, vwTok, http.MethodGet, "/api/v1/reports?period_type=daily", nil)
	if st != http.StatusOK || responseData(t, listResp)["total"].(float64) != 1 {
		t.Fatalf("list reports status=%d body=%#v", st, listResp)
	}
	st, _ = doAuthedJSON(t, r, adminTok, http.MethodDelete, "/api/v1/reports/"+reportID, nil)
	if st != http.StatusOK {
		t.Fatalf("delete report status=%d", st)
	}
}

func TestReportsPartialDataOnAnalyticsFailure(t *testing.T) {
	r, _, api, _, opTok, _ := newReportsTestEnv(t)
	api.analytics = reportFailingAnalyticsStub{}

	st, resp := doAuthedJSON(t, r, opTok, http.MethodPost, "/api/v1/reports", map[string]any{"period_type": "quarterly"})
	if st != http.StatusCreated {
		t.Fatalf("expected partial report created, got %d %#v", st, resp)
	}
	data := responseData(t, resp)
	if data["partial_data"] != true || data["status"] != "partial" {
		t.Fatalf("expected partial_data=true status=partial, got %#v", data)
	}
	warns := data["data_warnings"].([]any)
	if len(warns) < 2 {
		t.Fatalf("expected explicit warnings for failed analytics sub-queries, got %#v", warns)
	}
}

func TestReportSchedulesPartialUpdateChannelsDeliveryAndRetry(t *testing.T) {
	r, db, api, _, opTok, _ := newReportsTestEnv(t)

	var mu sync.Mutex
	var received []string
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		mu.Lock()
		received = append(received, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	chCfg, _ := json.Marshal(map[string]any{"url": webhook.URL})
	ch := store.AlertChannel{Base: store.NewBase(), Name: "报告推送", Type: "webhook", Enabled: true, Config: datatypes.JSON(chCfg)}
	if err := db.Create(&ch).Error; err != nil {
		t.Fatal(err)
	}
	soarCh := store.AlertChannel{Base: store.NewBase(), Name: "SOAR", Type: "soar", Enabled: true, Config: datatypes.JSON(`{}`)}
	_ = db.Create(&soarCh).Error

	dom := store.NetworkDomain{
		Base: store.NewBase(), Name: "办公网", Slug: "office", Kind: "vlan",
		CIDRs: datatypes.JSON(`[]`), ProtectedAddrs: datatypes.JSON(`[]`),
		KnownActiveAddrs: datatypes.JSON(`[]`), RelayMeta: datatypes.JSON(`{}`), Revision: 1,
	}
	if err := db.Create(&dom).Error; err != nil {
		t.Fatal(err)
	}

	// Reject unknown and SOAR channels.
	if st, _ := doAuthedJSON(t, r, opTok, http.MethodPost, "/api/v1/report-schedules", map[string]any{
		"name": "Bad", "period_type": "daily", "channel_ids": []string{"nonexistent"},
	}); st != http.StatusBadRequest {
		t.Fatalf("unknown channel expected 400, got %d", st)
	}
	if st, _ := doAuthedJSON(t, r, opTok, http.MethodPost, "/api/v1/report-schedules", map[string]any{
		"name": "BadSOAR", "period_type": "daily", "channel_ids": []string{soarCh.ID},
	}); st != http.StatusBadRequest {
		t.Fatalf("SOAR channel expected 400, got %d", st)
	}

	// Create schedule with domain + channel_ids + include_sensitive=true (must be forced false).
	st, resp := doAuthedJSON(t, r, opTok, http.MethodPost, "/api/v1/report-schedules", map[string]any{
		"name": "每日安全简报", "period_type": "daily", "timezone": "Asia/Shanghai",
		"run_hour": 8, "run_minute": 30, "network_domain_id": dom.ID,
		"include_sensitive": true, "channel_ids": []string{ch.ID}, "enabled": true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create schedule status=%d body=%#v", st, resp)
	}
	sched := responseData(t, resp)
	id := sched["id"].(string)
	if sched["include_sensitive"] != false {
		t.Fatalf("include_sensitive must be forced false, got %v", sched["include_sensitive"])
	}

	// Partial PUT toggling ONLY enabled must preserve run_hour, run_minute, network_domain_id, channel_ids!
	st, pResp := doAuthedJSON(t, r, opTok, http.MethodPut, "/api/v1/report-schedules/"+id, map[string]any{
		"enabled": false, "revision": 1,
	})
	if st != http.StatusOK {
		t.Fatalf("partial PUT status=%d body=%#v", st, pResp)
	}
	pSched := responseData(t, pResp)
	if pSched["run_hour"].(float64) != 8 || pSched["run_minute"].(float64) != 30 || pSched["network_domain_id"].(string) != dom.ID || len(pSched["channel_ids"].([]any)) != 1 {
		t.Fatalf("partial PUT wiped omitted fields: %#v", pSched)
	}

	// Re-enable via partial PUT.
	st, _ = doAuthedJSON(t, r, opTok, http.MethodPut, "/api/v1/report-schedules/"+id, map[string]any{"enabled": true, "revision": 2})
	if st != http.StatusOK {
		t.Fatalf("re-enable status=%d", st)
	}

	// Filter GET /report-schedules?network_domain_id=.
	st, listResp := doAuthedJSON(t, r, opTok, http.MethodGet, "/api/v1/report-schedules?network_domain_id="+dom.ID, nil)
	if st != http.StatusOK || responseData(t, listResp)["total"].(float64) != 1 {
		t.Fatalf("domain-filtered schedule list failed: st=%d body=%#v", st, listResp)
	}
	st, emptyResp := doAuthedJSON(t, r, opTok, http.MethodGet, "/api/v1/report-schedules?network_domain_id=other", nil)
	if st != http.StatusOK || responseData(t, emptyResp)["total"].(float64) != 0 {
		t.Fatalf("expected 0 schedules for other domain, got st=%d body=%#v", st, emptyResp)
	}

	// Stale revision -> 409.
	if st, _ := doAuthedJSON(t, r, opTok, http.MethodPut, "/api/v1/report-schedules/"+id, map[string]any{"enabled": false, "revision": 99}); st != http.StatusConflict {
		t.Fatalf("stale schedule update expected 409, got %d", st)
	}

	// Run now sends desensitized webhook notification with /reports link.
	st, runResp := doAuthedJSON(t, r, opTok, http.MethodPost, "/api/v1/report-schedules/"+id+"/run", nil)
	if st != http.StatusOK || responseData(t, runResp)["notifications_sent"].(float64) != 1 {
		t.Fatalf("run schedule now failed notification: st=%d body=%#v", st, runResp)
	}

	// Tick execution triggers 1 run + 1 webhook notification, zero duplicates.
	past := time.Now().UTC().Add(-5 * time.Minute)
	_ = db.Model(&store.ReportSchedule{}).Where("id = ?", id).Update("next_run_at", past).Error
	if n := api.tickReportSchedules(context.Background(), time.Now().UTC()); n != 1 {
		t.Fatalf("expected 1 scheduled run, got %d", n)
	}
	if n := api.tickReportSchedules(context.Background(), time.Now().UTC()); n != 0 {
		t.Fatalf("expected 0 duplicate runs, got %d", n)
	}

	mu.Lock()
	gotCount := len(received)
	lastBody := ""
	if gotCount > 0 {
		lastBody = received[gotCount-1]
	}
	mu.Unlock()
	if gotCount != 2 || !strings.Contains(lastBody, `"type":"honeynet.report"`) || !strings.Contains(lastBody, `"/reports"`) {
		t.Fatalf("expected 2 webhook report notifications with /reports link, got count=%d body=%s", gotCount, lastBody)
	}

	// Verify retention pruning deletes expired reports (>365d) and excess >500 while keeping latest per schedule.
	var latestID string
	_ = db.Model(&store.ReportSchedule{}).Select("last_report_id").Where("id = ?", id).Scan(&latestID).Error
	oldTime := time.Now().UTC().Add(-400 * 24 * time.Hour)
	_ = db.Model(&store.SecurityReport{}).Where("id = ?", latestID).Update("generated_at", oldTime).Error
	for i := 0; i < 5; i++ {
		_ = db.Create(&store.SecurityReport{
			Base: store.Base{ID: uuid.NewString()}, Title: fmt.Sprintf("old-%d", i),
			PeriodType: "daily", PeriodStart: oldTime, PeriodEnd: oldTime, Timezone: "Asia/Shanghai",
			Status: "ready", GeneratedAt: oldTime,
		}).Error
	}
	pruned := api.pruneSecurityReports(context.Background(), time.Now().UTC())
	if pruned != 5 {
		t.Fatalf("expected 5 expired unpinned reports pruned, got %d", pruned)
	}
	var kept int64
	_ = db.Model(&store.SecurityReport{}).Where("id = ?", latestID).Count(&kept).Error
	if kept != 1 {
		t.Fatalf("retention pruning deleted latest report for schedule!")
	}

	// Verify bounded 1-shot retry and last_error recording via a real SQLite insert failure trigger.
	if err := db.Exec(`CREATE TRIGGER fail_report_insert BEFORE INSERT ON security_reports BEGIN SELECT RAISE(ABORT, 'disk full'); END;`).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_ = db.Model(&store.ReportSchedule{}).Where("id = ?", id).Updates(map[string]any{"next_run_at": now.Add(-time.Minute), "last_error": "", "last_status": ""}).Error
	if n := api.tickReportSchedules(context.Background(), now); n != 0 {
		t.Fatalf("expected 0 succeeded runs when insert fails, got %d", n)
	}
	var afterFail1 store.ReportSchedule
	_ = db.First(&afterFail1, "id = ?", id).Error
	if afterFail1.LastStatus != reports.StatusFailed || !strings.HasPrefix(afterFail1.LastError, reportRetryPrefix) || afterFail1.NextRunAt == nil || afterFail1.NextRunAt.Sub(now) > 5*time.Minute {
		t.Fatalf("expected 1-shot retry scheduled in ~2m, got %+v", afterFail1)
	}
	// Second consecutive failure must NOT loop retry forever — it advances to the regular future slot.
	_ = db.Model(&store.ReportSchedule{}).Where("id = ?", id).Update("next_run_at", now.Add(-time.Second)).Error
	retryNow := now.Add(time.Second)
	_ = api.tickReportSchedules(context.Background(), retryNow)
	var afterFail2 store.ReportSchedule
	_ = db.First(&afterFail2, "id = ?", id).Error
	wantNext, err := reports.NextScheduleRun(reports.ScheduleSpec{
		PeriodType: afterFail2.PeriodType, Timezone: afterFail2.Timezone,
		RunHour: afterFail2.RunHour, RunMinute: afterFail2.RunMinute,
		RunWeekday: afterFail2.RunWeekday, RunDay: afterFail2.RunDay, RunMonth: afterFail2.RunMonth,
	}, retryNow)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(afterFail2.LastError, "自动重试后仍失败") || afterFail2.NextRunAt == nil || !afterFail2.NextRunAt.Equal(wantNext) {
		t.Fatalf("expected retry exhaustion to advance normal schedule to %s, got %+v", wantNext, afterFail2)
	}
	_ = db.Exec(`DROP TRIGGER fail_report_insert`).Error
}

func validateZipXML(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("invalid zip archive: %v", err)
	}
	files := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		if strings.HasSuffix(f.Name, ".xml") || strings.HasSuffix(f.Name, ".rels") {
			dec := xml.NewDecoder(bytes.NewReader(raw))
			for {
				_, err := dec.Token()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("invalid XML in %s: %v\n%s", f.Name, err, string(raw))
				}
			}
		}
		files[f.Name] = raw
	}
	return files
}

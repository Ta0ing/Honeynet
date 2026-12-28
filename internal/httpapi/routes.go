package httpapi

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func (api *API) consoleRouter() *gin.Engine {
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.Recovery(), requestID(), securityHeaders(api.cfg.TLSEnabled))
	consoleCORS := cors.New(cors.Config{AllowOrigins: api.cfg.CORSOrigins, AllowMethods: []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, AllowHeaders: []string{"Authorization", "Content-Type", "X-Request-ID"}, ExposeHeaders: []string{"X-Request-ID"}, MaxAge: 12 * time.Hour})
	r.Use(func(c *gin.Context) {
		// Sandboxed preview iframes have an opaque origin and send
		// "Origin: null" on XHR, fetch, and font requests. Those ticket-scoped,
		// credential-free routes answer CORS themselves (see
		// applyPreviewSiteHeaders and servePotServicePreviewPreflight).
		if isPotServicePreviewSitePath(c.Request.URL.Path) || isWebBundlePreviewPath(c.Request.URL.Path) {
			return
		}
		consoleCORS(c)
	})
	r.GET("/healthz", api.health)
	r.GET("/readyz", api.ready)
	r.GET("/metrics", api.metricsGinHandler())
	r.GET("/download/install.sh", api.installShell)
	r.GET("/download/install.ps1", api.installPowerShell)
	r.GET("/download/install-agent.sh", api.installShell)
	r.GET("/download/install-agent.ps1", api.installPowerShell)
	r.GET("/download/templates/:format/sha256", api.downloadTemplateBundleChecksum)
	r.GET("/download/templates/:format", api.downloadTemplateBundle)
	r.GET("/download/agent/:os/:arch/sha256", api.downloadAgentChecksum)
	r.GET("/download/agent/:os/:arch", api.downloadAgent)
	r.GET("/download/agent-guard/:os/:arch/sha256", api.downloadAgentGuardChecksum)
	r.GET("/download/agent-guard/:os/:arch", api.downloadAgentGuard)
	r.GET("/api/v1/ws", func(c *gin.Context) { api.hub.Serve(c, api.tokens) })

	v1 := r.Group("/api/v1")
	v1.POST("/auth/login", api.login)
	v1.POST("/mcp", limitRequestBody(64<<10), api.handleMCP)
	v1.POST("/proposals/:id/execute", api.rejectDelegationTokens(), api.authMiddleware(), api.audit(), requireRoles("admin", "operator"), limitRequestBody(16<<10), api.executeActionProposal)
	v1.POST("/proposals/:id/reject", api.rejectDelegationTokens(), api.authMiddleware(), api.audit(), requireRoles("admin", "operator"), limitRequestBody(8<<10), api.rejectActionProposal)
	api.wafIntegrationRoutes(v1)
	// Branding and image assets are deliberately public so the login page can
	// render its identity before a bearer token exists.
	v1.GET("/platform/branding", api.platformOEM)
	v1.GET("/platform/oem", api.platformOEM)
	v1.GET("/platform/assets/:kind", api.servePlatformOEMLogo)
	v1.GET("/platform/oem/logos/:kind", api.servePlatformOEMLogo)
	// Sandboxed multi-asset Web service preview routes use a short-lived,
	// service-scoped HMAC capability ticket in the URL path so opaque-origin
	// iframes can load relative CSS/JS/font/image sub-assets without cookies or
	// exposing the operator Bearer JWT.
	v1.GET("/pot-services/:code/preview-site/:ticket/*filepath", api.servePotServicePreviewSite)
	v1.HEAD("/pot-services/:code/preview-site/:ticket/*filepath", api.servePotServicePreviewSite)
	v1.POST("/pot-services/:code/preview-site/:ticket/*filepath", limitRequestBody(64<<10), api.servePotServicePreviewSite)
	v1.OPTIONS("/pot-services/:code/preview-site/:ticket/*filepath", api.servePotServicePreviewPreflight)
	v1.GET("/web-bundles/preview/:ticket/*filepath", api.serveWebBundlePreview)
	v1.HEAD("/web-bundles/preview/:ticket/*filepath", api.serveWebBundlePreview)
	v1.POST("/web-bundles/preview/:ticket/*filepath", limitRequestBody(64<<10), api.serveWebBundlePreview)
	v1.OPTIONS("/web-bundles/preview/:ticket/*filepath", api.serveWebBundlePreviewPreflight)
	authed := v1.Group("")
	authed.Use(api.authMiddleware(), api.audit())
	authed.GET("/auth/profile", api.profile)
	authed.POST("/auth/logout", api.logout)
	authed.GET("/dashboard/summary", api.dashboardSummary)
	authed.GET("/dashboard/insights", api.dashboardInsights)
	authed.GET("/dashboard/recent-events", api.dashboardRecentEvents)
	api.operationsRoutes(authed)
	api.coverageScopeRoutes(authed)
	api.networkDomainRoutes(authed)
	api.steeringRoutes(authed)
	api.canaryRoutes(authed)
	api.personaRoutes(authed)
	api.scenarioRoutes(authed)
	api.incidentRoutes(authed)
	api.assetMarkerRoutes(authed)
	authed.GET("/dashboard/trends", api.dashboardTrends)
	authed.GET("/dashboard/top-attackers", api.dashboardTopSources)
	authed.GET("/intel/sources", api.sourceActivity)
	authed.GET("/analytics/status", api.analyticsStatus)
	authed.GET("/platform/settings", requireRoles("admin"), api.platformOEM)
	authed.PUT("/platform/settings", requireRoles("admin"), limitRequestBody(32<<10), api.updatePlatformOEM)
	authed.POST("/platform/assets/:kind", requireRoles("admin"), limitRequestBody(3<<20), api.uploadPlatformOEMLogo)
	authed.DELETE("/platform/assets/:kind", requireRoles("admin"), api.deletePlatformOEMLogo)
	// Compatibility aliases keep early Console clients functional while the
	// canonical settings/assets routes above remain the documented contract.
	authed.GET("/platform/config", requireRoles("admin"), api.platformOEM)
	authed.PUT("/platform/config", requireRoles("admin"), limitRequestBody(32<<10), api.updatePlatformOEM)
	authed.POST("/platform/config/logos/:kind", requireRoles("admin"), limitRequestBody(3<<20), api.uploadPlatformOEMLogo)
	authed.DELETE("/platform/config/logos/:kind", requireRoles("admin"), api.deletePlatformOEMLogo)
	authed.GET("/nodes", api.listNodes)
	authed.GET("/nodes/:id", api.getNode)
	authed.POST("/nodes", requireRoles("admin", "operator"), api.createNode)
	authed.PUT("/nodes/:id", requireRoles("admin", "operator"), api.updateNode)
	authed.DELETE("/nodes/:id", requireRoles("admin"), api.deleteNode)
	authed.GET("/nodes/:id/sense", api.getNodeSense)
	authed.PUT("/nodes/:id/sense", requireRoles("admin", "operator"), api.updateNodeSense)
	authed.POST("/nodes/:id/token", requireRoles("admin", "operator"), api.rotateNodeToken)
	authed.POST("/nodes/:id/install", requireRoles("admin", "operator"), api.nodeInstall)
	authed.GET("/nodes/:id/install-command", requireRoles("admin", "operator"), api.nodeInstallCommand)
	authed.POST("/nodes/:id/quarantine", requireRoles("admin", "operator"), limitRequestBody(8<<10), api.quarantineNode)
	authed.DELETE("/nodes/:id/quarantine", requireRoles("admin", "operator"), limitRequestBody(8<<10), api.unquarantineNode)
	authed.GET("/pot-services", api.listPotServices)
	authed.GET("/pot-services/:code/preview", api.previewPotService)
	authed.POST("/pot-services/:code/clone-template", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.clonePotServiceTemplate)
	authed.GET("/pots", api.listPots)
	authed.GET("/pots/:id", api.getPot)
	authed.POST("/pots", requireRoles("admin", "operator"), api.createPot)
	authed.PUT("/pots/:id", requireRoles("admin", "operator"), api.updatePot)
	authed.DELETE("/pots/:id", requireRoles("admin", "operator"), api.deletePot)
	authed.POST("/pots/:id/start", requireRoles("admin", "operator"), api.potAction("running"))
	authed.POST("/pots/:id/stop", requireRoles("admin", "operator"), api.potAction("stopped"))
	authed.GET("/pot-templates", api.listPotTemplates)
	authed.POST("/pot-templates", requireRoles("admin", "operator"), api.createPotTemplate)
	authed.PUT("/pot-templates/:id", requireRoles("admin", "operator"), api.updatePotTemplate)
	authed.DELETE("/pot-templates/:id", requireRoles("admin", "operator"), api.deletePotTemplate)
	authed.GET("/decoys/templates", api.listDecoyTemplates)
	authed.GET("/decoys", api.listDecoys)
	authed.POST("/decoys", requireRoles("admin", "operator"), api.createDecoy)
	authed.PUT("/decoys/:id", requireRoles("admin", "operator"), api.updateDecoy)
	authed.DELETE("/decoys/:id", requireRoles("admin", "operator"), api.deleteDecoy)
	authed.GET("/canary-breadcrumbs/:id/docx", requireRoles("admin", "operator"), api.downloadCanaryBreadcrumbDOCX)
	authed.GET("/events", api.listEvents)
	authed.GET("/events/artifacts", api.listEventArtifacts)
	authed.GET("/artifacts/:sha256/download", requireRoles("admin"), api.downloadArtifact)
	authed.GET("/episodes", api.listEpisodes)
	authed.GET("/episodes/:id", api.getEpisode)
	authed.POST("/episodes/:id/promote-incident", requireRoles("admin", "operator"), api.promoteEpisodeIncident)
	authed.GET("/dossiers", api.listDossiers)
	authed.GET("/dossiers/:id", api.getDossier)
	authed.GET("/web-bundles", api.listWebBundles)
	// Gin v1.10 radix trees treat ":suffix" mid-segment as a wildcard param, so
	// both :clone-url and :import-archive share one route and dispatch strictly
	// with per-action RBAC and body limits inside dispatchWebBundleAction.
	authed.POST("/web-bundles:action", api.dispatchWebBundleAction)
	authed.PATCH("/web-bundles/:id", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.updateWebBundle)
	authed.POST("/web-bundles/:id/preview-ticket", api.createWebBundlePreviewTicket)
	authed.DELETE("/web-bundles/:id", requireRoles("admin"), api.deleteWebBundle)
	authed.GET("/response/leases", api.listResponseLeases)
	authed.POST("/response/leases", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.createResponseLease)
	authed.POST("/response/leases/:id/revoke", requireRoles("admin", "operator"), api.revokeResponseLease)
	authed.POST("/response/kill-switch", requireRoles("admin", "operator"), limitRequestBody(8<<10), api.triggerResponseKillSwitch)
	authed.GET("/response/policies", api.listResponsePolicies)
	authed.POST("/response/policies", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.createResponsePolicy)
	authed.PUT("/response/policies/:id", requireRoles("admin", "operator"), limitRequestBody(16<<10), api.updateResponsePolicy)
	authed.DELETE("/response/policies/:id", requireRoles("admin", "operator"), api.deleteResponsePolicy)
	authed.POST("/nodes/:id/edge-routes", requireRoles("admin", "operator"), limitRequestBody(64<<10), api.configureNodeEdgeRoutes)
	authed.GET("/mcp/status", requireRoles("admin", "operator"), api.mcpStatus)
	authed.GET("/auth/delegation-tokens", requireRoles("admin", "operator"), api.listDelegationTokens)
	authed.POST("/auth/delegation-tokens", requireRoles("admin", "operator"), limitRequestBody(8<<10), api.createDelegationToken)
	authed.DELETE("/auth/delegation-tokens/:id", requireRoles("admin", "operator"), api.revokeDelegationToken)
	authed.GET("/proposals", api.listProposals)
	authed.GET("/events/:id", api.getEvent)
	authed.GET("/events/:id/interaction", api.getInteraction)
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
	authed.GET("/alerts", api.listAlerts)
	authed.GET("/alerts/:id/context", api.alertContext)
	authed.PUT("/alerts/:id/ack", requireRoles("admin", "operator"), api.ackAlert)
	authed.GET("/alert-rules", api.listAlertRules)
	authed.POST("/alert-rules", requireRoles("admin"), api.createAlertRule)
	authed.PUT("/alert-rules/:id", requireRoles("admin"), api.updateAlertRule)
	authed.GET("/detection-rules", api.listDetectionRules)
	authed.POST("/detection-rules", requireRoles("admin"), api.createDetectionRule)
	authed.PUT("/detection-rules/:id", requireRoles("admin"), api.updateDetectionRule)
	authed.DELETE("/detection-rules/:id", requireRoles("admin"), api.deleteDetectionRule)
	authed.POST("/detection-rules/:id/test", requireRoles("admin", "operator"), api.testDetectionRule)
	authed.POST("/detection-rules/import-builtin", requireRoles("admin"), api.importDetectionRules)
	authed.GET("/detection/pipeline/status", api.detectionPipelineStatus)
	authed.GET("/mitre/matrix", api.getMITREMatrix)
	authed.GET("/ai/status", api.aiStatus)
	authed.GET("/ai/agent/capabilities", api.aiAgentCapabilities)
	authed.GET("/ai/config", requireRoles("admin"), api.getAIConfig)
	authed.PUT("/ai/config", requireRoles("admin"), api.updateAIConfig)
	authed.POST("/ai/config/test", requireRoles("admin"), api.testAIConfig)
	authed.POST("/ai/agent/runs", requireRoles("admin", "operator"), api.runAIAgent)
	authed.GET("/ai/harness/runs", requireRoles("admin", "operator"), api.listAIHarnessRuns)
	authed.POST("/ai/harness/runs", requireRoles("admin", "operator"), api.createAIHarnessRun)
	authed.GET("/ai/rule-proposals", requireRoles("admin", "operator"), api.listDetectionRuleProposals)
	authed.POST("/ai/rule-proposals/:id/review", requireRoles("admin"), api.reviewDetectionRuleProposal)
	authed.POST("/ai/rule-proposals/:id/publish", requireRoles("admin"), api.publishDetectionRuleProposal)
	authed.POST("/ai/rule-proposals/:id/rollback", requireRoles("admin"), api.rollbackDetectionRuleProposal)
	authed.GET("/ai/rule-feedback", requireRoles("admin", "operator"), api.listDetectionRuleFeedback)
	authed.POST("/ai/rule-feedback", requireRoles("admin", "operator"), api.createDetectionRuleFeedback)
	authed.GET("/ai/analyses", requireRoles("admin", "operator"), api.listAIAnalyses)
	authed.POST("/events/:id/ai-analysis", requireRoles("admin", "operator"), api.analyzeEvent)
	authed.POST("/attackers/:ip/ai-profile", requireRoles("admin", "operator"), api.analyzeAttacker)
	authed.GET("/alert-channels", api.listAlertChannels)
	authed.POST("/alert-channels", requireRoles("admin"), api.createAlertChannel)
	authed.PUT("/alert-channels/:id", requireRoles("admin"), api.updateAlertChannel)
	authed.DELETE("/alert-channels/:id", requireRoles("admin"), api.deleteAlertChannel)
	authed.POST("/alert-channels/:id/test", requireRoles("admin"), api.testAlertChannel)
	authed.GET("/alert-deliveries", api.listAlertDeliveries)
	authed.POST("/alert-deliveries/:id/retry", requireRoles("admin", "operator"), api.retryAlertDelivery)
	authed.GET("/intel/iocs", api.listIOCs)
	authed.GET("/intel/feeds", api.listIntelFeeds)
	authed.POST("/intel/feeds", requireRoles("admin"), api.createIntelFeed)
	authed.PUT("/intel/feeds/:id", requireRoles("admin"), api.updateIntelFeed)
	authed.DELETE("/intel/feeds/:id", requireRoles("admin"), api.deleteIntelFeed)
	authed.GET("/intel/database/status", api.threatIntelStatus)
	authed.GET("/intel/database/query", api.queryThreatIntel)
	authed.POST("/intel/database/update", requireRoles("admin"), api.updateThreatIntel)
	authed.GET("/intel/export/edl", api.exportThreatIntelEDL)
	authed.GET("/intel/export/stix", api.exportThreatIntelSTIX)
	authed.GET("/assets", api.listAssets)
	authed.GET("/users", requireRoles("admin"), api.listUsers)
	authed.POST("/users", requireRoles("admin"), api.createUser)
	authed.PUT("/users/:id", requireRoles("admin"), api.updateUser)
	authed.DELETE("/users/:id", requireRoles("admin"), api.deleteUser)
	authed.GET("/audit-logs", requireRoles("admin"), api.listAuditLogs)
	authed.GET("/agent-releases", api.listAgentReleases)
	authed.POST("/agent-releases/scan", requireRoles("admin"), api.scanAgentRelease)
	authed.GET("/upgrade-rollouts", api.listUpgradeRollouts)
	authed.POST("/upgrade-rollouts", requireRoles("admin"), api.createUpgradeRollout)
	authed.POST("/upgrade-rollouts/:id/resume", requireRoles("admin"), api.updateUpgradeRolloutStatus("running"))
	authed.POST("/upgrade-rollouts/:id/pause", requireRoles("admin"), api.updateUpgradeRolloutStatus("paused"))
	authed.POST("/upgrade-rollouts/:id/cancel", requireRoles("admin"), api.updateUpgradeRolloutStatus("cancelled"))

	api.serveFrontend(r)
	return r
}

func (api *API) agentRouter() *gin.Engine {
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.Recovery(), requestID(), securityHeaders(api.cfg.TLSEnabled), api.tunnelUpgradeMiddleware())
	r.GET("/healthz", api.health)
	agent := r.Group("/agent/v1")
	agent.POST("/register", limitRequestBody(64<<10), api.registerAgent)
	agent.POST("/certificates/renew", api.mtlsAuth(), limitRequestBody(4<<10), api.renewAgentCertificate)
	agent.POST("/certificates/activate", api.mtlsAuth(), okEmpty)
	agent.POST("/events:batch", api.mtlsAuth(), api.ingestEvents)
	agent.POST("/events", api.mtlsAuth(), api.ingestEvents)
	agent.HEAD("/artifacts/:sha256", api.mtlsAuth(), api.headAgentArtifact)
	agent.PUT("/artifacts/:sha256", api.mtlsAuth(), api.putAgentArtifact)
	agent.GET("/web-bundles/:sha256", api.mtlsAuth(), api.getAgentWebBundle)
	agent.GET("/tunnel", api.handleTunnelUpgrade)
	agent.POST("/heartbeat", api.mtlsAuth(), api.guardQuarantinedAgentHeartbeat(), limitRequestBody(1<<20), api.agentHeartbeat)
	agent.GET("/ws", api.mtlsAuth(), api.agents.Serve)
	agent.GET("/updates/:id", api.mtlsAuth(), api.downloadAgentUpdate)
	return r
}

func limitRequestBody(bytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, bytes)
		c.Next()
	}
}

func sanitizeRequestID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 128 {
		return uuid.NewString()
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return uuid.NewString()
		}
	}
	return raw
}

func requestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := sanitizeRequestID(c.GetHeader("X-Request-ID"))
		c.Set("request_id", id)
		c.Header("X-Request-ID", id)
		c.Next()
	}
}

const consoleCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self' blob: data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

func securityHeaders(tlsEnabled bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "same-origin")
		c.Header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		c.Header("Content-Security-Policy", consoleCSP)
		if tlsEnabled || c.Request.TLS != nil {
			c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		c.Next()
	}
}

func (a *API) ready(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if a.db == nil {
		fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "数据库连接未就绪")
		return
	}
	sqlDB, err := a.db.DB()
	if err != nil || sqlDB.PingContext(c.Request.Context()) != nil {
		fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "数据库连接异常")
		return
	}
	ok(c, gin.H{"status": "ready"})
}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		enc, params, hasParams := strings.Cut(strings.ToLower(strings.TrimSpace(part)), ";")
		if strings.TrimSpace(enc) != "gzip" {
			continue
		}
		if hasParams && strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0") &&
			!strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0.") {
			return false
		}
		return true
	}
	return false
}

func serveStaticAsset(c *gin.Context, assetsDir, rel string) {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') {
		c.Status(http.StatusNotFound)
		return
	}
	absAssets, err := filepath.Abs(assetsDir)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	cleaned := filepath.Clean(filepath.FromSlash("/" + rel))
	if cleaned == string(filepath.Separator) {
		c.Status(http.StatusNotFound)
		return
	}
	target := filepath.Join(absAssets, strings.TrimPrefix(cleaned, string(filepath.Separator)))
	relCheck, err := filepath.Rel(absAssets, target)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		c.Status(http.StatusNotFound)
		return
	}
	info, err := os.Stat(target)
	if err != nil || !info.Mode().IsRegular() {
		c.Status(http.StatusNotFound)
		return
	}
	if realAssets, err1 := filepath.EvalSymlinks(absAssets); err1 == nil {
		if realTarget, err2 := filepath.EvalSymlinks(target); err2 == nil {
			realRel, err3 := filepath.Rel(realAssets, realTarget)
			if err3 != nil || realRel == "." || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) {
				c.Status(http.StatusNotFound)
				return
			}
		}
	}
	c.Header("Cache-Control", "public, max-age=31536000, immutable")
	ext := strings.ToLower(filepath.Ext(target))
	if (ext == ".js" || ext == ".css" || ext == ".svg") && acceptsGzip(c.GetHeader("Accept-Encoding")) {
		f, err := os.Open(target)
		if err != nil {
			c.Status(http.StatusNotFound)
			return
		}
		defer f.Close()
		contentType := mime.TypeByExtension(ext)
		switch ext {
		case ".js":
			contentType = "text/javascript; charset=utf-8"
		case ".css":
			contentType = "text/css; charset=utf-8"
		case ".svg":
			contentType = "image/svg+xml"
		}
		if contentType != "" {
			c.Header("Content-Type", contentType)
		}
		c.Header("Vary", "Accept-Encoding")
		c.Header("Content-Encoding", "gzip")
		c.Status(http.StatusOK)
		if c.Request.Method == http.MethodHead {
			return
		}
		gz, err := gzip.NewWriterLevel(c.Writer, gzip.DefaultCompression)
		if err != nil {
			return
		}
		defer gz.Close()
		_, _ = io.Copy(gz, f)
		return
	}
	http.ServeFile(c.Writer, c.Request, target)
}

func (a *API) serveFrontend(r *gin.Engine) {
	dist, err := filepath.Abs(a.cfg.WebDist)
	if err != nil {
		return
	}
	if info, err := os.Stat(dist); err != nil || !info.IsDir() {
		return
	}
	assets := filepath.Join(dist, "assets")
	indexFile := filepath.Join(dist, "index.html")
	r.NoRoute(func(c *gin.Context) {
		p := c.Request.URL.Path
		if strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/agent/") {
			fail(c, 404, "NOT_FOUND", "接口不存在")
			return
		}
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			if p == "/assets" || p == "/assets/" {
				c.Header("Cache-Control", "no-cache")
				c.File(indexFile)
				return
			}
			if strings.HasPrefix(p, "/assets/") {
				serveStaticAsset(c, assets, strings.TrimPrefix(p, "/assets/"))
				return
			}
		}
		c.Header("Cache-Control", "no-cache")
		c.File(indexFile)
	})
}

func (a *API) audit() gin.HandlerFunc {
	return func(c *gin.Context) {
		reqID := c.GetString("request_id")
		if reqID == "" {
			reqID = sanitizeRequestID(c.GetHeader("X-Request-ID"))
		}
		c.Set("request_id", reqID)
		c.Header("X-Request-ID", reqID)
		c.Next()
		status := c.Writer.Status()
		user := currentUser(c)
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			a.recordAudit(c, user.ID, user.Username, "AUTH_DENIED", auditRouteObject(c), map[string]any{
				"method": c.Request.Method, "status": status,
			}, true)
			return
		}
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodOptions || status >= 400 {
			return
		}
		if user.ID == "" {
			return
		}
		detail := map[string]any{"request_id": reqID, "status": status}
		if value, exists := c.Get("audit_detail"); exists {
			detail["change"] = value
		}
		encoded, _ := json.Marshal(detail)
		log := store.AuditLog{Base: store.NewBase(), UserID: user.ID, Username: user.Username, Action: c.Request.Method, Object: c.FullPath(), IP: c.ClientIP(), Detail: datatypes.JSON(encoded)}
		_ = a.db.Create(&log).Error
	}
}

func setAuditChange(c *gin.Context, objectType, objectID string, before, after any) {
	c.Set("audit_detail", map[string]any{"object_type": objectType, "object_id": objectID, "before": before, "after": after})
}

package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type captureSQLLogger struct {
	mu   sync.Mutex
	sqls []string
}

func (l *captureSQLLogger) LogMode(logger.LogLevel) logger.Interface { return l }
func (l *captureSQLLogger) Info(context.Context, string, ...any)     {}
func (l *captureSQLLogger) Warn(context.Context, string, ...any)     {}
func (l *captureSQLLogger) Error(context.Context, string, ...any)    {}
func (l *captureSQLLogger) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sqlStr, _ := fc()
	l.mu.Lock()
	l.sqls = append(l.sqls, sqlStr)
	l.mu.Unlock()
}

func TestCountDomainNodesMySQL8SQLShapeAndNormalization(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	if err := api.db.AutoMigrate(&store.NodeDomainBinding{}); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureDefaultNetworkDomain(api.db); err != nil {
		t.Fatal(err)
	}
	customDomain := store.NetworkDomain{
		Base:             store.NewBase(),
		Slug:             "dmz-a",
		Name:             "DMZ A",
		Kind:             "dmz",
		CIDRs:            datatypes.JSON(`[]`),
		ProtectedAddrs:   datatypes.JSON(`[]`),
		KnownActiveAddrs: datatypes.JSON(`[]`),
		RelayMeta:        datatypes.JSON(`{}`),
	}
	if err := api.db.Create(&customDomain).Error; err != nil {
		t.Fatal(err)
	}
	for _, n := range []store.Node{
		{Base: store.NewBase(), Name: "empty-dom", Status: "online", PrimaryDomainID: ""},
		{Base: store.NewBase(), Name: "default-dom", Status: "degraded", PrimaryDomainID: store.DefaultNetworkDomainID},
		{Base: store.NewBase(), Name: "custom-dom", Status: "online", PrimaryDomainID: customDomain.ID},
		{Base: store.NewBase(), Name: "revoked-dom", Status: "revoked", PrimaryDomainID: customDomain.ID},
	} {
		if err := api.db.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
	}

	capLog := &captureSQLLogger{}
	loggedDB := api.db.Session(&gorm.Session{Logger: capLog})
	counts := api.countDomainNodes(loggedDB)
	if counts[store.DefaultNetworkDomainID] != 2 {
		t.Fatalf("default domain count = %d, want 2 (%#v)", counts[store.DefaultNetworkDomainID], counts)
	}
	if counts[customDomain.ID] != 1 {
		t.Fatalf("custom domain count = %d, want 1 (%#v)", counts[customDomain.ID], counts)
	}
	capLog.mu.Lock()
	sqls := append([]string(nil), capLog.sqls...)
	capLog.mu.Unlock()
	foundPrimaryGroup := false
	for _, s := range sqls {
		if strings.Contains(s, "primary_domain_id AS domain_id") {
			foundPrimaryGroup = true
			if strings.Contains(strings.ToUpper(s), "GROUP BY CASE") {
				t.Fatalf("countDomainNodes must not use GROUP BY CASE (MySQL 8 Error 1055): %s", s)
			}
			if !strings.Contains(s, "GROUP BY `primary_domain_id`") && !strings.Contains(s, "GROUP BY primary_domain_id") {
				t.Fatalf("expected GROUP BY primary_domain_id, got: %s", s)
			}
		}
	}
	if !foundPrimaryGroup {
		t.Fatalf("did not capture expected primary_domain_id query in %v", sqls)
	}
}

func TestProposalExecuteCASPreventsDoubleExecutionAndHandlesFailure(t *testing.T) {
	api, adminToken, _, _ := newServerWireTestEnv(t)
	node := store.Node{Base: store.NewBase(), Name: "node-cas", Status: "online", IP: "192.0.2.50", PrimaryDomainID: store.DefaultNetworkDomainID}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	console := api.consoleRouter()
	params := map[string]any{
		"node_id":     node.ID,
		"attacker_ip": "198.51.100.77",
		"action":      protocol.ResponseActionBlock,
		"ttl_seconds": 300,
	}
	paramsJSON, digest := canonicalProposalDigest(actionKindResponseLease, store.DefaultNetworkDomainID, params)
	prop := store.ActionProposal{
		Base:            store.NewBase(),
		ProposerUserID:  "u-admin",
		ActionKind:      actionKindResponseLease,
		NetworkDomainID: store.DefaultNetworkDomainID,
		CanonicalParams: datatypes.JSON(paramsJSON),
		ProposalSHA256:  digest,
		ProtectedCheck:  "clear",
		Status:          store.ProposalStatusPendingConfirm,
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	}
	if err := api.db.Create(&prop).Error; err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := api.db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}

	const workers = 6
	codes := make([]int, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			st, _ := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/proposals/"+prop.ID+"/execute", map[string]any{
				"confirm":         true,
				"proposal_sha256": digest,
			})
			codes[idx] = st
		}(i)
	}
	close(start)
	wg.Wait()

	okCount, conflictCount := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected execute status %d in %v", code, codes)
		}
	}
	if okCount != 1 || conflictCount != workers-1 {
		t.Fatalf("expected exactly 1 success and %d conflicts, got %v", workers-1, codes)
	}
	var leaseCount int64
	if err := api.db.Model(&store.ResponseLease{}).Where("attacker_ip = ?", "198.51.100.77").Count(&leaseCount).Error; err != nil {
		t.Fatal(err)
	}
	if leaseCount != 1 {
		t.Fatalf("expected 1 ResponseLease created, got %d", leaseCount)
	}

	// Unsupported action kind transitions proposal to 'failed' and blocks replay.
	badParams, badDigest := canonicalProposalDigest("unknown.action", store.DefaultNetworkDomainID, map[string]any{"x": 1})
	badProp := store.ActionProposal{
		Base:            store.NewBase(),
		ProposerUserID:  "u-admin",
		ActionKind:      "unknown.action",
		NetworkDomainID: store.DefaultNetworkDomainID,
		CanonicalParams: datatypes.JSON(badParams),
		ProposalSHA256:  badDigest,
		ProtectedCheck:  "clear",
		Status:          store.ProposalStatusPendingConfirm,
		ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
	}
	if err := api.db.Create(&badProp).Error; err != nil {
		t.Fatal(err)
	}
	st, _ := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/proposals/"+badProp.ID+"/execute", map[string]any{
		"confirm":         true,
		"proposal_sha256": badDigest,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("bad proposal execute = %d, want 400", st)
	}
	var storedBad store.ActionProposal
	if err := api.db.First(&storedBad, "id = ?", badProp.ID).Error; err != nil {
		t.Fatal(err)
	}
	if storedBad.Status != store.ProposalStatusFailed {
		t.Fatalf("bad proposal status = %q, want %q", storedBad.Status, store.ProposalStatusFailed)
	}
}

func TestMCPRejectsDisabledAndDemotedUserAndEnforcesRBACAndRateLimit(t *testing.T) {
	api, _, opToken, viewerToken := newServerWireTestEnv(t)
	api.cfg.AIMcpEnabled = true
	api.mcpLimiter = newMCPRateLimiter()
	console := api.consoleRouter()

	// Viewer cannot list delegation tokens.
	st, _ := doAuthedJSON(t, console, viewerToken, http.MethodGet, "/api/v1/auth/delegation-tokens", nil)
	if st != http.StatusForbidden {
		t.Fatalf("viewer GET delegation-tokens = %d, want 403", st)
	}

	// Operator creates delegation token.
	st, tokResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/auth/delegation-tokens", map[string]any{
		"ttl_seconds": 600, "scopes": []string{scopeInvestigationRead},
	})
	if st != http.StatusCreated {
		t.Fatalf("create delegation token = %d %#v", st, tokResp)
	}
	delegToken := tokResp["data"].(map[string]any)["token"].(string)
	delegID := tokResp["data"].(map[string]any)["id"].(string)
	var tok store.DelegationToken
	if err := api.db.First(&tok, "id = ?", delegID).Error; err != nil {
		t.Fatal(err)
	}

	// Active operator succeeds.
	st, _ = doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if st != http.StatusOK {
		t.Fatalf("active MCP ping = %d, want 200", st)
	}

	// Demoted user rejected.
	if err := api.db.Model(&store.User{}).Where("id = ?", tok.UserID).Update("role", "viewer").Error; err != nil {
		t.Fatal(err)
	}
	st, resp := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"})
	if st != http.StatusUnauthorized || resp["code"] != "TOKEN_REVOKED" {
		t.Fatalf("demoted user MCP ping = %d %#v, want 401 TOKEN_REVOKED", st, resp)
	}

	// Restored role + disabled user rejected.
	if err := api.db.Model(&store.User{}).Where("id = ?", tok.UserID).Updates(map[string]any{"role": "operator", "enabled": false}).Error; err != nil {
		t.Fatal(err)
	}
	st, resp = doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "ping"})
	if st != http.StatusUnauthorized || resp["code"] != "TOKEN_REVOKED" {
		t.Fatalf("disabled user MCP ping = %d %#v, want 401 TOKEN_REVOKED", st, resp)
	}

	// Rate limit kicks in after mcpRateLimitMax requests.
	if err := api.db.Model(&store.User{}).Where("id = ?", tok.UserID).Update("enabled", true).Error; err != nil {
		t.Fatal(err)
	}
	api.mcpLimiter = newMCPRateLimiter()
	var lastStatus int
	var lastRetryAfter string
	for range mcpRateLimitMax + 1 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+delegToken)
		console.ServeHTTP(rec, req)
		lastStatus = rec.Code
		lastRetryAfter = rec.Header().Get("Retry-After")
	}
	if lastStatus != http.StatusTooManyRequests || lastRetryAfter != "60" {
		t.Fatalf("MCP rate limit = %d retry-after=%q, want 429 / 60", lastStatus, lastRetryAfter)
	}
}

func TestPositiveOnlySchemaCapabilityCache(t *testing.T) {
	db := authTestDB(t)
	if dbHasTable(db, &store.CoverageScope{}) {
		t.Fatal("expected CoverageScope absent before AutoMigrate")
	}
	// Negative result must not prevent discovering the table after AutoMigrate.
	if err := db.AutoMigrate(&store.CoverageScope{}); err != nil {
		t.Fatal(err)
	}
	if !dbHasTable(db, &store.CoverageScope{}) {
		t.Fatal("expected CoverageScope present after AutoMigrate")
	}
	if !dbHasColumn(db, &store.CoverageScope{}, "addresses") {
		t.Fatal("expected addresses column present after AutoMigrate")
	}
}

func TestDashboardSummaryDegradedNodesAndNoStoreHeaders(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.Node{}, &store.PotInstance{}, &store.Alert{}, &store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []store.Node{
		{Base: store.NewBase(), Name: "n-on", Status: "online"},
		{Base: store.NewBase(), Name: "n-deg", Status: "degraded"},
		{Base: store.NewBase(), Name: "n-off", Status: "offline"},
	} {
		if err := db.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
	}
	api := &API{db: db}
	r := gin.New()
	r.GET("/dashboard/summary", api.dashboardSummary)
	r.GET("/dashboard/trends", api.dashboardTrends)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dashboard/summary", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("summary status=%d cache-control=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	avail := body.Data["metrics_available"].(map[string]any)
	if body.Data["online_nodes"] != float64(2) || body.Data["degraded_nodes"] != float64(1) || avail["degraded_nodes"] != true || body.Data["server_healthy"] != true {
		t.Fatalf("unexpected summary payload: %s", rec.Body.String())
	}

	trendRec := httptest.NewRecorder()
	r.ServeHTTP(trendRec, httptest.NewRequest(http.MethodGet, "/dashboard/trends", nil))
	if trendRec.Code != http.StatusOK || trendRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("trends status=%d cache-control=%q", trendRec.Code, trendRec.Header().Get("Cache-Control"))
	}
}

func TestAssetsSPARouteStaticGzipImmutableAndReadyzAndSecurityHeaders(t *testing.T) {
	dist := t.TempDir()
	assetsDir := filepath.Join(dist, "assets")
	if err := os.MkdirAll(filepath.Join(assetsDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	indexHTML := "<!doctype html><html><body>SPA</body></html>"
	jsBody := "console.log('honeynet asset');"
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte(indexHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "app-123.js"), []byte(jsBody), 0o644); err != nil {
		t.Fatal(err)
	}
	db := authTestDB(t)
	api := &API{cfg: config.Config{WebDist: dist, TLSEnabled: false, CORSOrigins: []string{"https://console.example"}}, db: db}
	r := api.consoleRouter()

	// Exact /assets and /assets/ serve index.html 200 with no 301 redirect.
	for _, path := range []string{"/assets", "/assets/"} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SPA") || rec.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("GET %s = %d cc=%q body=%q", path, rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
		}
		if rec.Header().Get("Strict-Transport-Security") != "" {
			t.Fatalf("HTTP response must not send HSTS")
		}
		if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "object-src 'none'") || !strings.Contains(got, "frame-ancestors 'none'") {
			t.Fatalf("unexpected console CSP: %q", got)
		}
		if rec.Header().Get("Permissions-Policy") == "" {
			t.Fatalf("missing Permissions-Policy header")
		}
	}

	// Real JS asset with gzip returns immutable + gzip + proper MIME.
	gzReq := httptest.NewRequest(http.MethodGet, "/assets/app-123.js", nil)
	gzReq.Header.Set("Accept-Encoding", "gzip, deflate")
	gzRec := httptest.NewRecorder()
	r.ServeHTTP(gzRec, gzReq)
	if gzRec.Code != http.StatusOK || gzRec.Header().Get("Content-Encoding") != "gzip" ||
		gzRec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		gzRec.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("gzip asset = %d headers=%v", gzRec.Code, gzRec.Header())
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzRec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || string(decoded) != jsBody {
		t.Fatalf("decoded gzip asset = %q err=%v", decoded, err)
	}

	// Missing asset, directory, and traversal return real 404 (not SPA HTML).
	for _, bad := range []string{"/assets/missing.js", "/assets/nested", "/assets/%2e%2e/index.html", "/assets/../index.html"} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, bad, nil))
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "SPA") {
			t.Fatalf("GET %s = %d body=%q, want real 404", bad, rec.Code, rec.Body.String())
		}
	}

	// HEAD gzip asset returns 200 with empty body.
	headReq := httptest.NewRequest(http.MethodHead, "/assets/app-123.js", nil)
	headReq.Header.Set("Accept-Encoding", "gzip")
	headRec := httptest.NewRecorder()
	r.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 || headRec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("HEAD asset = %d len=%d ce=%q", headRec.Code, headRec.Body.Len(), headRec.Header().Get("Content-Encoding"))
	}

	// HSTS sent when TLS active.
	tlsReq := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRec := httptest.NewRecorder()
	r.ServeHTTP(tlsRec, tlsReq)
	if tlsRec.Code != http.StatusOK || tlsRec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("TLS /readyz = %d hsts=%q", tlsRec.Code, tlsRec.Header().Get("Strict-Transport-Security"))
	}

	// /readyz returns 503 when DB is closed.
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close()
	downRec := httptest.NewRecorder()
	r.ServeHTTP(downRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if downRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed DB /readyz = %d, want 503", downRec.Code)
	}

	// Preview iframe header override still replaces console CSP.
	h := http.Header{}
	h.Set("Content-Security-Policy", consoleCSP)
	applyPreviewSiteHeaders(h)
	if got := h.Get("Content-Security-Policy"); got != studioPreviewSiteCSP {
		t.Fatalf("applyPreviewSiteHeaders did not override CSP: %q", got)
	}
}

func TestRequestIDSanitization(t *testing.T) {
	r := gin.New()
	r.Use(requestID())
	r.GET("/ping", func(c *gin.Context) { c.String(200, c.GetString("request_id")) })

	good := "req-abc_123.XYZ"
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req.Header.Set("X-Request-ID", good)
	r.ServeHTTP(rec, req)
	if rec.Body.String() != good || rec.Header().Get("X-Request-ID") != good {
		t.Fatalf("clean request ID modified: body=%q hdr=%q", rec.Body.String(), rec.Header().Get("X-Request-ID"))
	}

	for _, bad := range []string{"bad\r\nid", "has space", "uni-é", strings.Repeat("a", 129)} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.Header.Set("X-Request-ID", bad)
		r.ServeHTTP(rec, req)
		got := rec.Header().Get("X-Request-ID")
		if _, err := uuid.Parse(got); err != nil {
			t.Fatalf("bad request ID %q was not replaced with UUID: got %q", bad, got)
		}
	}
}

func TestBuiltinNodePortReservedOnCreateUpdateStart(t *testing.T) {
	api, adminToken, _, _ := newServerWireTestEnv(t)
	api.cfg.Addr = "0.0.0.0:443"
	api.cfg.AgentAddr = "127.0.0.1:8443"
	if err := api.db.AutoMigrate(&store.PotService{}, &store.PotInstance{}); err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&store.PotService{Code: "http", Name: "HTTP", Category: "web", DefaultPort: 80}).Error; err != nil {
		t.Fatal(err)
	}
	caps, _ := json.Marshal([]string{"pot.http"})
	builtin := store.Node{Base: store.Base{ID: store.BuiltinNodeID}, Name: "builtin", Status: "online", Capabilities: datatypes.JSON(caps)}
	remote := store.Node{Base: store.NewBase(), Name: "remote", Status: "online", Capabilities: datatypes.JSON(caps)}
	if err := api.db.Create(&builtin).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&remote).Error; err != nil {
		t.Fatal(err)
	}
	console := api.consoleRouter()

	// Built-in node create on 443 -> 409 PORT_RESERVED.
	st, resp := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id": builtin.ID, "service_code": "http", "name": "bad-443", "port": 443,
	})
	if st != http.StatusConflict || resp["code"] != "PORT_RESERVED" {
		t.Fatalf("builtin create 443 = %d %#v", st, resp)
	}

	// Non-builtin node create on 443 -> allowed.
	st, _ = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id": remote.ID, "service_code": "http", "name": "remote-443", "port": 443,
	})
	if st != http.StatusCreated {
		t.Fatalf("remote create 443 = %d, want 201", st)
	}

	// Built-in node create on 20443 -> ok, then update to 8443 -> 409 PORT_RESERVED.
	st, okResp := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id": builtin.ID, "service_code": "http", "name": "ok-20443", "port": 20443,
	})
	if st != http.StatusCreated {
		t.Fatalf("builtin create 20443 = %d %#v", st, okResp)
	}
	potID := okResp["data"].(map[string]any)["id"].(string)
	st, resp = doAuthedJSON(t, console, adminToken, http.MethodPut, "/api/v1/pots/"+potID, map[string]any{"port": 8443})
	if st != http.StatusConflict || resp["code"] != "PORT_RESERVED" {
		t.Fatalf("builtin update 8443 = %d %#v", st, resp)
	}

	// Existing legacy pot on port 443 cannot be started -> 409 PORT_RESERVED.
	legacy := store.PotInstance{Base: store.NewBase(), NodeID: builtin.ID, ServiceCode: "http", Name: "legacy-443", Port: 443, Config: datatypes.JSON(`{}`), DesiredStatus: "stopped", ActualStatus: "error"}
	if err := api.db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	st, resp = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/pots/"+legacy.ID+"/start", map[string]any{})
	if st != http.StatusConflict || resp["code"] != "PORT_RESERVED" {
		t.Fatalf("builtin start legacy 443 = %d %#v", st, resp)
	}
}

func TestListAssetsFiltersRunningPortsAndGroupsEvents(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.Node{}, &store.PotInstance{}, &store.AttackEvent{}); err != nil {
		t.Fatal(err)
	}
	node := store.Node{Base: store.NewBase(), Name: "asset-node", IP: "10.0.0.1", OS: "linux", Arch: "amd64", Status: "degraded"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	for _, p := range []store.PotInstance{
		{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http", Name: "p80", Port: 80, ActualStatus: "running"},
		{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "ssh", Name: "p22", Port: 22, ActualStatus: "running"},
		{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http", Name: "p80-dup", Port: 80, ActualStatus: "running"},
		{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "https", Name: "p443-err", Port: 443, ActualStatus: "error"},
	} {
		if err := db.Create(&p).Error; err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := db.Create(&store.AttackEvent{EventID: uuid.NewString(), NodeID: node.ID, Service: "ssh", EventType: "connect", Timestamp: time.Now().UTC()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	api := &API{db: db}
	r := gin.New()
	r.GET("/assets", api.listAssets)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("listAssets = %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Data) != 1 {
		t.Fatalf("listAssets body=%s err=%v", rec.Body.String(), err)
	}
	row := body.Data[0]
	if row["pot_count"] != float64(4) || row["open_ports"] != "22,80" || row["event_count"] != float64(3) {
		t.Fatalf("unexpected asset row: %#v", row)
	}
}

func TestSteeringWAFGatewayFailsClosedOnEmptyRemoteIP(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.TractionConnector{}); err != nil {
		t.Fatal(err)
	}
	conn := store.TractionConnector{
		Base:              store.NewBase(),
		Name:              "waf-closed",
		Enabled:           true,
		TrustedProxyCIDRs: datatypes.JSON(`["10.0.0.0/8"]`),
		Config:            datatypes.JSON(`{}`),
	}
	if err := db.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	api := &API{db: db}
	r := gin.New()
	api.wafIntegrationRoutes(r.Group("/api/v1"))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/waf/"+conn.ID+"/trigger", strings.NewReader(`{}`))
	req.RemoteAddr = ""
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "UNTRUSTED_WAF_SOURCE") {
		t.Fatalf("empty remoteIP with trusted CIDRs = %d %s, want 403 UNTRUSTED_WAF_SOURCE", rec.Code, rec.Body.String())
	}
}

func TestLeaseSweeperExpiresAllDueLeases(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	if err := api.db.AutoMigrate(&store.CanaryBreadcrumb{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	slot := true
	if err := api.db.Create(&store.ResponseLease{Base: store.NewBase(), NodeID: "n1", NetworkDomainID: store.DefaultNetworkDomainID, AttackerIP: "203.0.113.10", Action: "block", Status: "active", ActiveSlot: &slot, ExpiresAt: past}).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&store.DarkIPLease{Base: store.NewBase(), DomainID: store.DefaultNetworkDomainID, TargetNodeID: "n1", DarkIP: "192.0.2.99", Status: "active", ActiveSlot: &slot, ExpiresAt: &past}).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&store.TractionLease{Base: store.NewBase(), DomainID: store.DefaultNetworkDomainID, AttackerIP: "203.0.113.11", Status: "active", ActiveSlot: &slot, ExpiresAt: past}).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&store.CanaryBreadcrumb{Base: store.NewBase(), DomainID: store.DefaultNetworkDomainID, Name: "b1", TokenKind: "aws", Status: "active", SecretHash: strings.Repeat("a", 64), ExpiresAt: &past}).Error; err != nil {
		t.Fatal(err)
	}

	api.sweepExpiredLeases(context.Background(), now)

	for _, check := range []struct {
		name  string
		model any
		where string
	}{
		{"response", &store.ResponseLease{}, "active_slot IS NOT NULL"},
		{"darkip", &store.DarkIPLease{}, "active_slot IS NOT NULL"},
		{"traction", &store.TractionLease{}, "active_slot IS NOT NULL"},
		{"canary", &store.CanaryBreadcrumb{}, "status = 'active'"},
	} {
		var n int64
		if err := api.db.Model(check.model).Where(check.where).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s still has %d active due row(s) after sweep", check.name, n)
		}
	}
}

func TestPersistCorrelationResultPropagatesDossierMergeError(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.AttackerDossier{}, &store.AttackEpisode{}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("injected dossier merge error")
	if err := db.Callback().Update().Before("gorm:update").Register("fail_episode_merge", func(tx *gorm.DB) {
		if tx.Statement.Table == "attack_episodes" {
			_ = tx.AddError(boom)
		}
	}); err != nil {
		t.Fatal(err)
	}
	api := &API{db: db}
	res := correlation.ProcessResult{
		Dossier: &correlation.DossierUpdate{
			State: correlation.DossierState{
				ID:          uuid.NewString(),
				Status:      correlation.DossierTracking,
				FirstSeenAt: time.Now().UTC(),
				LastSeenAt:  time.Now().UTC(),
			},
			MergedDossierIDs: []string{uuid.NewString()},
		},
	}
	if err := api.persistCorrelationResult(db, res); !errors.Is(err, boom) {
		t.Fatalf("persistCorrelationResult err = %v, want %v", err, boom)
	}
}

func TestSavePotResultsBroadcastsCommittedFields(t *testing.T) {
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.Node{}, &store.PotInstance{}); err != nil {
		t.Fatal(err)
	}
	node := store.Node{Base: store.NewBase(), Name: "sync-node", Status: "online", PotRevision: 5, PotAppliedRevision: 4, PotSyncStatus: "pending"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	hub := NewHub()
	var (
		mu       sync.Mutex
		gotTopic string
		gotMap   map[string]any
	)
	hub.SetBroadcastHook(func(topic string, payload any) {
		if topic == "node.pots" {
			raw, _ := json.Marshal(payload)
			mu.Lock()
			gotTopic = topic
			_ = json.Unmarshal(raw, &gotMap)
			mu.Unlock()
		}
	})
	gw := NewAgentGateway(db, hub)
	client := &agentConnection{nodeID: node.ID}
	client.pots.revision = 5
	if !gw.savePotResults(client, nil, "synced", "all good") {
		t.Fatal("savePotResults returned false")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotTopic != "node.pots" || gotMap["pot_applied_revision"] != float64(5) || gotMap["pot_sync_error"] != "all good" || gotMap["pot_synced_at"] == nil {
		t.Fatalf("stale node.pots broadcast: topic=%q payload=%#v", gotTopic, gotMap)
	}
}

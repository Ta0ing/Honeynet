package httpapi

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/ingest"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/observability"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
	"gorm.io/datatypes"
)

func newServerWireTestEnv(t *testing.T) (*API, string, string, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	api, adminToken := newAuthedConsoleTestEnv(t)
	if err := api.db.AutoMigrate(
		&store.AttackEpisode{}, &store.AttackerDossier{}, &store.WebBundle{},
		&store.ResponseLease{}, &store.ResponsePolicy{}, &store.ActionProposal{}, &store.DelegationToken{},
		&store.ServerInstance{}, &store.ServerLease{}, &store.ServerCommandOutbox{},
		&store.ConsoleBroadcastLog{}, &store.Incident{}, &store.IncidentAlert{},
		&store.DetectionRule{},
	); err != nil {
		t.Fatal(err)
	}
	operator := store.User{Base: store.NewBase(), Username: "op1", PasswordHash: "unused", Role: "operator", Enabled: true, TokenVersion: 1}
	viewer := store.User{Base: store.NewBase(), Username: "vw1", PasswordHash: "unused", Role: "viewer", Enabled: true, TokenVersion: 1}
	if err := api.db.Create(&operator).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	opToken, _, err := api.tokens.Issue(AuthUser{ID: operator.ID, Username: operator.Username, Role: operator.Role, TokenVersion: operator.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}
	vwToken, _, err := api.tokens.Issue(AuthUser{ID: viewer.ID, Username: viewer.Username, Role: viewer.Role, TokenVersion: viewer.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}
	api.cfg.VaultDir = t.TempDir()
	api.cfg.VaultQuotaBytes = 10 << 20
	api.webBundleDir = t.TempDir()
	api.metrics = observability.NewRegistry()
	v, backend, err := initVault(api.cfg)
	if err != nil {
		t.Fatal(err)
	}
	api.vault = v
	api.vaultBackend = backend
	return api, adminToken, opToken, vwToken
}

func TestLockedWave3RoutesRegistered(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	consoleRoutes := api.consoleRouter().Routes()
	agentRoutes := api.agentRouter().Routes()

	wantConsole := []struct{ m, p string }{
		{http.MethodGet, "/metrics"},
		{http.MethodGet, "/api/v1/artifacts/:sha256/download"},
		{http.MethodGet, "/api/v1/episodes"},
		{http.MethodGet, "/api/v1/episodes/:id"},
		{http.MethodPost, "/api/v1/episodes/:id/promote-incident"},
		{http.MethodGet, "/api/v1/dossiers"},
		{http.MethodGet, "/api/v1/dossiers/:id"},
		{http.MethodGet, "/api/v1/web-bundles"},
		{http.MethodPost, "/api/v1/web-bundles:clone-url"},
		{http.MethodPost, "/api/v1/web-bundles:import-archive"},
		{http.MethodDelete, "/api/v1/web-bundles/:id"},
		{http.MethodPatch, "/api/v1/web-bundles/:id"},
		{http.MethodPost, "/api/v1/web-bundles/:id/preview-ticket"},
		{http.MethodGet, "/api/v1/web-bundles/preview/:ticket/*filepath"},
		{http.MethodGet, "/api/v1/response/leases"},
		{http.MethodPost, "/api/v1/response/leases"},
		{http.MethodPost, "/api/v1/response/leases/:id/revoke"},
		{http.MethodPost, "/api/v1/response/kill-switch"},
		{http.MethodGet, "/api/v1/response/policies"},
		{http.MethodPost, "/api/v1/response/policies"},
		{http.MethodPut, "/api/v1/response/policies/:id"},
		{http.MethodDelete, "/api/v1/response/policies/:id"},
		{http.MethodPost, "/api/v1/nodes/:id/edge-routes"},
		{http.MethodGet, "/api/v1/nodes/:id/install-command"},
		{http.MethodGet, "/api/v1/mcp/status"},
		{http.MethodGet, "/api/v1/auth/delegation-tokens"},
		{http.MethodPost, "/api/v1/auth/delegation-tokens"},
		{http.MethodDelete, "/api/v1/auth/delegation-tokens/:id"},
		{http.MethodPost, "/api/v1/mcp"},
		{http.MethodGet, "/api/v1/proposals"},
		{http.MethodPost, "/api/v1/proposals/:id/execute"},
		{http.MethodPost, "/api/v1/proposals/:id/reject"},
	}
	for _, rt := range wantConsole {
		if !matchesAnyGinRoute(rt.m, rt.p, consoleRoutes) {
			t.Errorf("missing console route: %s %s", rt.m, rt.p)
		}
	}

	wantAgent := []struct{ m, p string }{
		{http.MethodHead, "/agent/v1/artifacts/:sha256"},
		{http.MethodPut, "/agent/v1/artifacts/:sha256"},
		{http.MethodGet, "/agent/v1/web-bundles/:sha256"},
	}
	for _, rt := range wantAgent {
		if !matchesAnyGinRoute(rt.m, rt.p, agentRoutes) {
			t.Errorf("missing agent route: %s %s", rt.m, rt.p)
		}
	}
}

func TestMetricsMiddlewareAndEndpoint(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	api.cfg.MetricsToken = "top-secret-metrics"
	r := api.consoleRouter()

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "honeynet_vault_quota_bytes") {
		t.Fatalf("loopback /metrics = %d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "203.0.113.5:5555"
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("remote /metrics without token = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "203.0.113.5:5555"
	req.Header.Set("Authorization", "Bearer top-secret-metrics")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("remote /metrics with valid token = %d, want 200", rec.Code)
	}
}

func TestVaultAgentUploadDedupQuotaAndAdminDownloadAudit(t *testing.T) {
	api, adminToken, opToken, _ := newServerWireTestEnv(t)
	console := api.consoleRouter()

	payload := []byte("ELF-test-inert-malware-sample-bytes-12345")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	agent := gin.New()
	agent.HEAD("/agent/v1/artifacts/:sha256", api.headAgentArtifact)
	agent.PUT("/agent/v1/artifacts/:sha256", api.putAgentArtifact)

	// HEAD miss -> 404.
	req := httptest.NewRequest(http.MethodHead, "/agent/v1/artifacts/"+sha, nil)
	rec := httptest.NewRecorder()
	agent.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("HEAD miss = %d, want 404", rec.Code)
	}

	// PUT upload -> 201.
	req = httptest.NewRequest(http.MethodPut, "/agent/v1/artifacts/"+sha, bytes.NewReader(payload))
	req.Header.Set("X-Artifact-Kind", "malware_sample")
	rec = httptest.NewRecorder()
	agent.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT = %d body=%s", rec.Code, rec.Body.String())
	}

	// HEAD hit -> 200.
	req = httptest.NewRequest(http.MethodHead, "/agent/v1/artifacts/"+sha, nil)
	rec = httptest.NewRecorder()
	agent.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Artifact-Deduped") != "true" {
		t.Fatalf("HEAD hit = %d headers=%v", rec.Code, rec.Header())
	}

	// Operator forbidden from downloading sample.
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/artifacts/"+sha+"/download?format=zip_infected&confirm_inert=1", nil)
	dlReq.Header.Set("Authorization", "Bearer "+opToken)
	dlRec := httptest.NewRecorder()
	console.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusForbidden {
		t.Fatalf("operator download = %d, want 403", dlRec.Code)
	}

	// Admin missing confirm_inert=1 -> 400.
	dlReq = httptest.NewRequest(http.MethodGet, "/api/v1/artifacts/"+sha+"/download?format=zip_infected", nil)
	dlReq.Header.Set("Authorization", "Bearer "+adminToken)
	dlRec = httptest.NewRecorder()
	console.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusBadRequest {
		t.Fatalf("download without confirm_inert = %d, want 400", dlRec.Code)
	}

	// Admin zip_infected download -> 200 with strict inert headers + AuditLog row.
	dlReq = httptest.NewRequest(http.MethodGet, "/api/v1/artifacts/"+sha+"/download?format=zip_infected&confirm_inert=1", nil)
	dlReq.Header.Set("Authorization", "Bearer "+adminToken)
	dlRec = httptest.NewRecorder()
	console.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("admin download = %d body=%s", dlRec.Code, dlRec.Body.String())
	}
	if !strings.Contains(dlRec.Header().Get("Content-Disposition"), "attachment") ||
		dlRec.Header().Get("Content-Security-Policy") != "sandbox" ||
		dlRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing inert download headers: %v", dlRec.Header())
	}
	// Admin hnv_raw download -> MUST stream inert encrypted HNVAULT1\x00 envelope, NEVER plaintext!
	rawReq := httptest.NewRequest(http.MethodGet, "/api/v1/artifacts/"+sha+"/download?format=hnv_raw&confirm_inert=1", nil)
	rawReq.Header.Set("Authorization", "Bearer "+adminToken)
	rawRec := httptest.NewRecorder()
	console.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusOK {
		t.Fatalf("admin hnv_raw download = %d body=%s", rawRec.Code, rawRec.Body.String())
	}
	if !bytes.HasPrefix(rawRec.Body.Bytes(), vault.MagicHeader[:]) {
		t.Fatalf("hnv_raw must start with HNVAULT1\\x00 magic header, got %q", rawRec.Body.Bytes()[:min(16, rawRec.Body.Len())])
	}
	if bytes.Contains(rawRec.Body.Bytes(), payload) {
		t.Fatal("SECURITY REDLINE VIOLATION: hnv_raw leaked plaintext malware bytes!")
	}
	var auditCount int64
	if err := api.db.Model(&store.AuditLog{}).Where("action = ? AND object = ?", "DOWNLOAD", "/api/v1/artifacts/:sha256/download").Count(&auditCount).Error; err != nil || auditCount != 2 {
		t.Fatalf("expected 2 DOWNLOAD audit log rows, got %d (err=%v)", auditCount, err)
	}

	// Quota exceeded -> 507 VAULT_QUOTA_EXCEEDED.
	tinyKey, _ := vault.LoadOrCreateKey(t.TempDir() + "/k")
	tinyVault, err := vault.New(vault.Config{RootDir: t.TempDir(), MasterKey: tinyKey, MaxVaultBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	api.vault = tinyVault
	big := []byte(strings.Repeat("A", 1024))
	bsum := sha256.Sum256(big)
	req = httptest.NewRequest(http.MethodPut, "/agent/v1/artifacts/"+hex.EncodeToString(bsum[:]), bytes.NewReader(big))
	rec = httptest.NewRecorder()
	agent.ServeHTTP(rec, req)
	if rec.Code != http.StatusInsufficientStorage || !strings.Contains(rec.Body.String(), "VAULT_QUOTA_EXCEEDED") {
		t.Fatalf("quota exceeded = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWebBundleImportFetchAndDelete(t *testing.T) {
	api, adminToken, opToken, vwToken := newServerWireTestEnv(t)
	console := api.consoleRouter()

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	f, _ := zw.Create("index.html")
	_, _ = f.Write([]byte(`<!doctype html><html><body><form action="/login" method="post"><input name="username"><input name="password" type="password"></form></body></html>`))
	_ = zw.Close()

	// Operator can import archive.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web-bundles:import-archive?name=corp-sso", bytes.NewReader(zbuf.Bytes()))
	req.Header.Set("Authorization", "Bearer "+opToken)
	req.Header.Set("Content-Type", "application/zip")
	rec := httptest.NewRecorder()
	console.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("import-archive = %d body=%s", rec.Code, rec.Body.String())
	}
	var imported struct {
		Data store.WebBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}

	// Viewer can list web bundles.
	st, listBody := doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/web-bundles", nil)
	if st != http.StatusOK || !strings.Contains(mustMarshal(listBody), imported.Data.SHA256) {
		t.Fatalf("list web-bundles = %d %#v", st, listBody)
	}

	// Agent mTLS route serves .tar.zst.
	agent := gin.New()
	agent.GET("/agent/v1/web-bundles/:sha256", api.getAgentWebBundle)
	areq := httptest.NewRequest(http.MethodGet, "/agent/v1/web-bundles/"+imported.Data.SHA256, nil)
	arec := httptest.NewRecorder()
	agent.ServeHTTP(arec, areq)
	if arec.Code != http.StatusOK || arec.Header().Get("X-Bundle-SHA256") != imported.Data.SHA256 || arec.Body.Len() == 0 {
		t.Fatalf("agent web-bundle = %d len=%d hdr=%v", arec.Code, arec.Body.Len(), arec.Header())
	}

	// Admin deletes bundle.
	st, _ = doAuthedJSON(t, console, adminToken, http.MethodDelete, "/api/v1/web-bundles/"+imported.Data.ID, nil)
	if st != http.StatusOK {
		t.Fatalf("delete web-bundle = %d", st)
	}

	// Verify :clone-url dispatches strictly to admin role only (operator -> 403, unknown action -> 404).
	st, _ = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/web-bundles:clone-url", map[string]any{"url": "http://127.0.0.1"})
	if st != http.StatusForbidden {
		t.Fatalf("operator clone-url = %d, want 403", st)
	}
	st, _ = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/web-bundles:clone-url", map[string]any{"url": "http://127.0.0.1"})
	if st != http.StatusBadRequest {
		t.Fatalf("admin clone-url SSRF reject = %d, want 400", st)
	}
	st, _ = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/web-bundles:unknown", map[string]any{})
	if st != http.StatusNotFound {
		t.Fatalf("unknown web-bundles action = %d, want 404", st)
	}

	// Verify #86: standalone WebBundle deploy on web-template allows empty/nil template_id and validates web_bundle_sha256 + scenario_group.
	if _, err := normalizePotConfig(json.RawMessage(`{"web_bundle_sha256":"not-a-sha"}`)); err == nil {
		t.Fatal("expected invalid web_bundle_sha256 to fail")
	}
	if _, err := normalizePotConfig(json.RawMessage(`{"scenario_group":"bad\nctrl"}`)); err == nil {
		t.Fatal("expected control char in scenario_group to fail")
	}
	if cfg, err := normalizePotConfig(json.RawMessage(`{"web_bundle_sha256":"` + strings.ToUpper(imported.Data.SHA256) + `","scenario_group":"corp-sso"}`)); err != nil || cfg["web_bundle_sha256"] != imported.Data.SHA256 || cfg["scenario_group"] != "corp-sso" {
		t.Fatalf("normalizePotConfig valid bundle failed: %#v err=%v", cfg, err)
	}
	svc := store.PotService{Code: "web-template", Name: "Custom Web", Protocol: "tcp", DefaultPort: 8080}
	_ = api.db.Create(&svc).Error
	node := store.Node{Base: store.NewBase(), Name: "web-node", Status: "online", Capabilities: datatypes.JSON(`["pot.web-template"]`)}
	_ = api.db.Create(&node).Error
	tpl := store.PotTemplate{Base: store.NewBase(), Name: "tpl-old", YAML: "name: old\n"}
	_ = api.db.Create(&tpl).Error
	st, potResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id": node.ID, "service_code": "web-template", "name": "bundle-pot", "port": 18080,
		"template_id": "", "config": map[string]any{"web_bundle_sha256": imported.Data.SHA256, "scenario_group": "corp-sso"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create standalone WebBundle pot = %d %#v", st, potResp)
	}
	potID := potResp["data"].(map[string]any)["id"].(string)
	// Attach template, then clear template_id back to "" while keeping web_bundle_sha256 -> must succeed and clear TemplateID.
	st, updResp := doAuthedJSON(t, console, opToken, http.MethodPut, "/api/v1/pots/"+potID, map[string]any{"template_id": tpl.ID})
	if st != http.StatusOK {
		t.Fatalf("attach template = %d %#v", st, updResp)
	}
	st, clrResp := doAuthedJSON(t, console, opToken, http.MethodPut, "/api/v1/pots/"+potID, map[string]any{
		"template_id": "", "config": map[string]any{"web_bundle_sha256": imported.Data.SHA256},
	})
	if st != http.StatusOK {
		t.Fatalf("clear template_id with bundle = %d %#v", st, clrResp)
	}
	var refreshedPot store.PotInstance
	if err := api.db.First(&refreshedPot, "id = ?", potID).Error; err != nil || refreshedPot.TemplateID != nil {
		t.Fatalf("expected TemplateID cleared to nil, got %#v err=%v", refreshedPot.TemplateID, err)
	}
}

func TestResponseLeasesProtectedSetAndKillSwitch(t *testing.T) {
	api, adminToken, opToken, vwToken := newServerWireTestEnv(t)
	console := api.consoleRouter()

	node := store.Node{Base: store.NewBase(), Name: "edge-1", Status: "online", IP: "192.0.2.10", PrimaryDomainID: store.DefaultNetworkDomainID}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	var dom store.NetworkDomain
	if err := api.db.First(&dom, "id = ?", store.DefaultNetworkDomainID).Error; err != nil {
		t.Fatal(err)
	}
	dom.ProtectedAddrs = datatypes.JSON(`["198.51.100.99/32"]`)
	if err := api.db.Save(&dom).Error; err != nil {
		t.Fatal(err)
	}

	sock := &potTestSocket{}
	client := &agentConnection{gateway: api.agents, nodeID: node.ID, conn: sock, handshaking: false}
	api.agents.mu.Lock()
	api.agents.connections[node.ID] = client
	api.agents.mu.Unlock()

	// Reject /24 subnet.
	st, _ := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/leases", map[string]any{
		"node_id": node.ID, "attacker_ip": "203.0.113.0/24", "action": "block_ingress", "ttl_seconds": 300,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("subnet block = %d, want 400", st)
	}

	// Reject TTL < 60.
	st, _ = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/leases", map[string]any{
		"node_id": node.ID, "attacker_ip": "203.0.113.42", "action": "block_ingress", "ttl_seconds": 10,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("short TTL = %d, want 400", st)
	}

	// Reject protected address -> 409 PROTECTED_ADDRESS.
	st, resp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/leases", map[string]any{
		"node_id": node.ID, "attacker_ip": "198.51.100.99/32", "action": "block_ingress", "ttl_seconds": 300,
	})
	if st != http.StatusConflict || resp["code"] != "PROTECTED_ADDRESS" {
		t.Fatalf("protected IP = %d %#v, want 409 PROTECTED_ADDRESS", st, resp)
	}

	// Create valid /32 lease.
	st, resp = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/leases", map[string]any{
		"node_id": node.ID, "attacker_ip": "203.0.113.42/32", "action": "block_ingress", "ttl_seconds": 600,
	})
	if st != http.StatusCreated {
		t.Fatalf("create lease = %d %#v", st, resp)
	}
	leaseID := resp["data"].(map[string]any)["id"].(string)

	// Viewer can list leases.
	st, _ = doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/response/leases", nil)
	if st != http.StatusOK {
		t.Fatalf("viewer list leases = %d", st)
	}

	// Revoke lease.
	st, _ = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/response/leases/"+leaseID+"/revoke", nil)
	if st != http.StatusOK {
		t.Fatalf("revoke lease = %d", st)
	}

	// Create another lease and trigger kill-switch.
	st, resp = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/leases", map[string]any{
		"node_id": node.ID, "attacker_ip": "203.0.113.43", "action": "rate_limit", "ttl_seconds": 600,
	})
	if st != http.StatusCreated {
		t.Fatalf("create rate_limit lease = %d", st)
	}
	st, resp = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/kill-switch", map[string]any{"node_id": node.ID})
	if st != http.StatusOK {
		t.Fatalf("kill-switch = %d %#v", st, resp)
	}
	wire := mustMarshal(sock.sent)
	if !strings.Contains(wire, protocol.ResponseApplyCommand) || !strings.Contains(wire, `"kill_switch":true`) {
		t.Fatalf("expected cmd.response.apply kill_switch push, got %s", wire)
	}
}

func TestDelegationTokensMCPAndProposalExecutionGuardrails(t *testing.T) {
	api, adminToken, opToken, _ := newServerWireTestEnv(t)
	node := store.Node{Base: store.NewBase(), Name: "node-mcp", Status: "online", IP: "192.0.2.20", PrimaryDomainID: store.DefaultNetworkDomainID}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	// MCP default OFF -> 403 MCP_DISABLED.
	consoleOff := api.consoleRouter()
	st, resp := doAuthedJSON(t, consoleOff, opToken, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	if st != http.StatusForbidden || resp["code"] != "MCP_DISABLED" {
		t.Fatalf("MCP disabled = %d %#v", st, resp)
	}

	// Reject TTL > 3600.
	st, _ = doAuthedJSON(t, consoleOff, opToken, http.MethodPost, "/api/v1/auth/delegation-tokens", map[string]any{
		"ttl_seconds": 7200, "scopes": []string{"investigation:read"},
	})
	if st != http.StatusBadRequest {
		t.Fatalf("TTL > 3600 = %d, want 400", st)
	}

	// Issue delegation token.
	st, tokResp := doAuthedJSON(t, consoleOff, opToken, http.MethodPost, "/api/v1/auth/delegation-tokens", map[string]any{
		"ttl_seconds": 1800, "scopes": []string{"investigation:read", "response:propose"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create delegation token = %d %#v", st, tokResp)
	}
	delegToken := tokResp["data"].(map[string]any)["token"].(string)
	delegID := tokResp["data"].(map[string]any)["id"].(string)
	var storedTok store.DelegationToken
	if err := api.db.First(&storedTok, "id = ?", delegID).Error; err != nil {
		t.Fatal(err)
	}
	if storedTok.TokenHash == delegToken || len(storedTok.TokenHash) != 64 {
		t.Fatalf("delegation token must be stored as SHA-256 hash only: %#v", storedTok)
	}

	// Enable MCP and call tools/list + propose_block_ingress using delegation token.
	api.cfg.AIMcpEnabled = true
	console := api.consoleRouter()
	st, listResp := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	})
	if st != http.StatusOK {
		t.Fatalf("MCP tools/list = %d %#v", st, listResp)
	}
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 18 {
		t.Fatalf("expected 18 MCP tools (11 read + 7 propose), got %d", len(tools))
	}

	st, propResp := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "propose_block_ingress",
			"arguments": map[string]any{
				"node_id": node.ID, "attacker_ip": "203.0.113.77", "ttl_seconds": 600,
			},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("MCP propose_block_ingress = %d %#v", st, propResp)
	}
	textPayload := propResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var proposal store.ActionProposal
	if err := json.Unmarshal([]byte(textPayload), &proposal); err != nil {
		t.Fatal(err)
	}

	// STRICT: Delegation token MUST receive 403 on POST /api/v1/proposals/:id/execute!
	st, resp = doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/proposals/"+proposal.ID+"/execute", map[string]any{
		"confirm": true, "proposal_sha256": proposal.ProposalSHA256,
	})
	if st != http.StatusForbidden || resp["code"] != "DELEGATION_TOKEN_FORBIDDEN" {
		t.Fatalf("delegation token execute = %d %#v, want 403 DELEGATION_TOKEN_FORBIDDEN", st, resp)
	}

	// Operator JWT with confirm=false -> 400.
	st, _ = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/proposals/"+proposal.ID+"/execute", map[string]any{
		"confirm": false, "proposal_sha256": proposal.ProposalSHA256,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("confirm=false = %d, want 400", st)
	}

	// Operator JWT with wrong SHA-256 -> 409.
	st, _ = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/proposals/"+proposal.ID+"/execute", map[string]any{
		"confirm": true, "proposal_sha256": strings.Repeat("0", 64),
	})
	if st != http.StatusConflict {
		t.Fatalf("bad sha256 = %d, want 409", st)
	}

	// Operator JWT with confirm=true + exact SHA-256 -> 200 & executes lease!
	st, execResp := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/proposals/"+proposal.ID+"/execute", map[string]any{
		"confirm": true, "proposal_sha256": proposal.ProposalSHA256,
	})
	if st != http.StatusOK {
		t.Fatalf("execute proposal = %d %#v", st, execResp)
	}
	var updated store.ActionProposal
	if err := api.db.First(&updated, "id = ?", proposal.ID).Error; err != nil || updated.Status != "executed" {
		t.Fatalf("expected executed proposal, got %#v err=%v", updated, err)
	}

	// Verify domain-scoped delegation token isolates list_episodes / get_episode / list_response_leases.
	otherDomain := "00000000-0000-4000-8300-000000000099"
	otherEp := store.AttackEpisode{
		Base: store.NewBase(), NetworkDomainID: otherDomain, DossierID: uuid.NewString(),
		SourceIP: "203.0.113.200", Stage: "recon", Status: "active", RiskScore: 50,
		ActorClass: "unknown", RawEventCount: 1, FirstSeenAt: time.Now(), LastSeenAt: time.Now(), Revision: 1,
	}
	_ = api.db.Create(&otherEp).Error
	st, epRead := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "list_episodes", "arguments": map[string]any{}},
	})
	if st != http.StatusOK || strings.Contains(mustMarshal(epRead), otherEp.ID) {
		t.Fatalf("domain-scoped delegation token leaked foreign episode: %#v", epRead)
	}
	st, leaseRead := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "get_episode", "arguments": map[string]any{"id": otherEp.ID}},
	})
	if st != http.StatusOK || !strings.Contains(mustMarshal(leaseRead), "episode not found") {
		t.Fatalf("domain-scoped get_episode must reject foreign episode: %#v", leaseRead)
	}
	// Verify selfManagementBlockedPrefixes extracts literal control-plane IPs.
	api.cfg.PublicURL = "https://192.0.2.5:8080"
	api.cfg.AgentAddr = "198.51.100.5:8443"
	blockedStr := mustMarshal(api.selfManagementBlockedPrefixes())
	if !strings.Contains(blockedStr, "192.0.2.5/32") || !strings.Contains(blockedStr, "198.51.100.5/32") {
		t.Fatalf("expected self-management IPs blocked, got %s", blockedStr)
	}
}

func TestEdgeRoutesProtectedSetAndTunnelBrokerBridge(t *testing.T) {
	api, _, opToken, _ := newServerWireTestEnv(t)
	console := api.consoleRouter()

	edgeNode := store.Node{Base: store.NewBase(), Name: "edge-lite-1", Status: "online", IP: "192.0.2.30", PrimaryDomainID: store.DefaultNetworkDomainID}
	sbxNode := store.Node{Base: store.NewBase(), Name: "sandbox-1", Status: "online", IP: "192.0.2.31", PrimaryDomainID: store.DefaultNetworkDomainID}
	_ = api.db.Create(&edgeNode).Error
	_ = api.db.Create(&sbxNode).Error
	_ = api.db.Create(&store.PotInstance{Base: store.Base{ID: "pot-1"}, NodeID: sbxNode.ID, ServiceCode: "ssh", Name: "sbx-ssh", Port: 2222, DesiredStatus: "running"}).Error

	var dom store.NetworkDomain
	_ = api.db.First(&dom, "id = ?", store.DefaultNetworkDomainID).Error
	dom.ProtectedAddrs = datatypes.JSON(`["192.0.2.250/32"]`)
	_ = api.db.Save(&dom).Error

	// Protected bind_ip -> 409 PROTECTED_ADDRESS.
	st, resp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/nodes/"+edgeNode.ID+"/edge-routes", map[string]any{
		"tunnels": []map[string]any{{
			"listen_mode": "port_bind", "bind_ip": "192.0.2.250", "protocol": "tcp",
			"listen_port": 2222, "sandbox_node_id": sbxNode.ID, "target_pot_id": "pot-1", "target_port": 22,
		}},
	})
	if st != http.StatusConflict || resp["code"] != "PROTECTED_ADDRESS" {
		t.Fatalf("protected edge route = %d %#v", st, resp)
	}

	// Valid route -> 200.
	st, resp = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/nodes/"+edgeNode.ID+"/edge-routes", map[string]any{
		"tunnels": []map[string]any{{
			"listen_mode": "port_bind", "bind_ip": "198.51.100.10", "protocol": "tcp",
			"listen_port": 2222, "sandbox_node_id": sbxNode.ID, "target_pot_id": "pot-1", "target_port": 22,
		}},
	})
	if st != http.StatusOK {
		t.Fatalf("valid edge route = %d %#v", st, resp)
	}

	// Live TLS 1.3 Upgrade: honeynet-tunnel-v1 BrokerBridge test.
	authority, err := nodepki.LoadOrCreate(t.TempDir(), []string{"127.0.0.1", "localhost"}, 400*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	edgeEnroll, err := authority.IssueNode(edgeNode.ID, "edge-lite-1")
	if err != nil {
		t.Fatal(err)
	}
	sbxEnroll, err := authority.IssueSandboxNode(sbxNode.ID, "sandbox-1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	edgeCert, _ := tls.X509KeyPair(edgeEnroll.CertificatePEM, edgeEnroll.PrivateKeyPEM)
	sbxCert, _ := tls.X509KeyPair(sbxEnroll.CertificatePEM, sbxEnroll.PrivateKeyPEM)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(authority.CACertificatePEM())

	srv := httptest.NewUnstartedServer(api.agentRouter())
	srv.TLS = authority.ServerTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	dialUpgrade := func(cert tls.Certificate, headerName, peerID string) (net.Conn, *bufio.Reader, error) {
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			ServerName:   "127.0.0.1",
		})
		if err != nil {
			return nil, nil, err
		}
		_, err = io.WriteString(conn, "GET /agent/v1/tunnel HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: "+protocol.EdgeTunnelALPN+"\r\n"+headerName+": "+peerID+"\r\n\r\n")
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "101") {
			_ = conn.Close()
			return nil, nil, err
		}
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				_ = conn.Close()
				return nil, nil, err
			}
			if h == "\r\n" || h == "\n" {
				break
			}
		}
		return conn, br, nil
	}

	var wg sync.WaitGroup
	var edgeConn, sbxConn net.Conn
	var sbxBR *bufio.Reader
	var edgeErr, sbxErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		edgeConn, _, edgeErr = dialUpgrade(edgeCert, "X-Tunnel-Sandbox-ID", sbxNode.ID)
	}()
	go func() {
		defer wg.Done()
		sbxConn, sbxBR, sbxErr = dialUpgrade(sbxCert, "X-Tunnel-Edge-ID", edgeNode.ID)
	}()
	wg.Wait()
	if edgeErr != nil || sbxErr != nil {
		t.Fatalf("upgrade failed: edgeErr=%v sbxErr=%v", edgeErr, sbxErr)
	}
	defer edgeConn.Close()
	defer sbxConn.Close()

	_, _ = edgeConn.Write([]byte("HELLO-TUNNEL\n"))
	got, err := sbxBR.ReadString('\n')
	if err != nil || got != "HELLO-TUNNEL\n" {
		t.Fatalf("bridged read = %q err=%v", got, err)
	}

	// Verify edge_lite skips cmd.pot.apply, syncs edge routes & response leases on hello, and broker accepts ?edge_node_id/?sandbox_node_id.
	edgeSock := &potTestSocket{}
	edgeClient := &agentConnection{gateway: api.agents, nodeID: edgeNode.ID, conn: edgeSock, handshaking: false}
	api.agents.mu.Lock()
	api.agents.connections[edgeNode.ID] = edgeClient
	api.agents.mu.Unlock()
	active := true
	_ = api.db.Create(&store.ResponseLease{
		Base: store.NewBase(), NodeID: edgeNode.ID, NetworkDomainID: store.DefaultNetworkDomainID,
		AttackerIP: "203.0.113.88", Action: protocol.ResponseActionBlock, ActiveSlot: &active, Status: "active",
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute), Revision: 1,
	}).Error
	helloPayload, _ := json.Marshal(map[string]any{
		"role":         protocol.AgentRoleEdgeLite,
		"capabilities": []string{protocol.EdgeForwardCapability, protocol.ResponseBlockCapability},
	})
	api.agents.handleHello(edgeClient, AgentEnvelope{ID: "h1", Type: "hello", Payload: helloPayload})
	edgeWire := mustMarshal(edgeSock.sent)
	if strings.Contains(edgeWire, `"cmd.pot.apply"`) {
		t.Fatalf("edge_lite MUST NOT receive cmd.pot.apply on hello: %s", edgeWire)
	}
	if !strings.Contains(edgeWire, protocol.EdgeApplyCommand) || !strings.Contains(edgeWire, protocol.ResponseApplyCommand) {
		t.Fatalf("expected edge_lite hello to push cmd.edge.apply and cmd.response.apply, got: %s", edgeWire)
	}
	if resend, verified := api.agents.checkPotHeartbeat(edgeClient, edgeNode, 0, "", nil); resend || !verified {
		t.Fatalf("edge_lite checkPotHeartbeat = (%v,%v), want (false,true)", resend, verified)
	}
	// Verify broker also honors ?edge_node_id= / ?sandbox_node_id= query parameters.
	dialUpgradeQuery := func(cert tls.Certificate, qKey, peerID string) (net.Conn, *bufio.Reader, error) {
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
			RootCAs: caPool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1",
		})
		if err != nil {
			return nil, nil, err
		}
		_, err = io.WriteString(conn, "GET /agent/v1/tunnel/edge?"+qKey+"="+peerID+" HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: "+protocol.EdgeTunnelALPN+"\r\n\r\n")
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "101") {
			_ = conn.Close()
			return nil, nil, err
		}
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" || h == "\n" {
				break
			}
		}
		return conn, br, nil
	}
	var qEdgeConn, qSbxConn net.Conn
	var qSbxBR *bufio.Reader
	wg.Add(2)
	go func() {
		defer wg.Done()
		qEdgeConn, _, edgeErr = dialUpgradeQuery(edgeCert, "sandbox_node_id", sbxNode.ID)
	}()
	go func() {
		defer wg.Done()
		qSbxConn, qSbxBR, sbxErr = dialUpgradeQuery(sbxCert, "edge_node_id", edgeNode.ID)
	}()
	wg.Wait()
	if edgeErr != nil || sbxErr != nil {
		t.Fatalf("query-param tunnel upgrade failed: edgeErr=%v sbxErr=%v", edgeErr, sbxErr)
	}
	defer qEdgeConn.Close()
	defer qSbxConn.Close()
	_, _ = qEdgeConn.Write([]byte("QUERY-OK\n"))
	got, err = qSbxBR.ReadString('\n')
	if err != nil || got != "QUERY-OK\n" {
		t.Fatalf("query-param bridged read = %q err=%v", got, err)
	}
}

func TestWALPipelineCorrelationPromoteAndSpoofRejection(t *testing.T) {
	api, _, opToken, vwToken := newServerWireTestEnv(t)
	api.cfg.WALDir = t.TempDir()
	api.cfg.WALMaxBytes = 4 << 20

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := api.initIngestPipeline(ctx); err != nil {
		t.Fatalf("initIngestPipeline: %v", err)
	}

	nodeA := uuid.NewString()
	nodeB := uuid.NewString()
	ev1 := uuid.NewString()
	ev2 := uuid.NewString()
	now := time.Now().Unix()

	st, resp := ingestBatchRequest(t, api, nodeA, []map[string]any{
		eventPayload(ev1, now-2),
		{
			"event_id": ev2, "event_type": "ssh.credential", "service": "ssh", "ts": now,
			"src": map[string]any{"ip": "203.0.113.8", "port": 50000},
			"dst": map[string]any{"ip": "192.0.2.10", "port": 22},
		},
	})
	if st != http.StatusOK || len(responseData(t, resp)["ack_ids"].([]any)) != 2 {
		t.Fatalf("WAL ingest = %d %#v", st, resp)
	}

	// Cross-node spoof attempt reusing ev1 from nodeB.
	st, _ = ingestBatchRequest(t, api, nodeB, []map[string]any{eventPayload(ev1, now)})
	if st != http.StatusOK {
		t.Fatalf("spoof batch HTTP = %d", st)
	}

	// Wait for shard flush (FlushInterval = 100ms).
	deadline := time.Now().Add(3 * time.Second)
	var episodes []store.AttackEpisode
	for time.Now().Before(deadline) {
		_ = api.db.Find(&episodes).Error
		var spoofAudits int64
		_ = api.db.Model(&store.AuditLog{}).Where("action = ?", "SPOOF_REJECT").Count(&spoofAudits).Error
		if len(episodes) > 0 && episodes[0].RawEventCount >= 2 && spoofAudits >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(episodes) != 1 || episodes[0].RawEventCount != 2 {
		t.Fatalf("expected 1 converged episode with 2 events, got %#v", episodes)
	}

	console := api.consoleRouter()
	st, epList := doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/episodes", nil)
	if st != http.StatusOK || epList["data"].(map[string]any)["total"].(float64) < 1 {
		t.Fatalf("GET /episodes = %d %#v", st, epList)
	}
	st, dList := doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/dossiers", nil)
	if st != http.StatusOK || dList["data"].(map[string]any)["total"].(float64) < 1 {
		t.Fatalf("GET /dossiers = %d %#v", st, dList)
	}

	// Promote episode to durable incident.
	st, promoResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/episodes/"+episodes[0].ID+"/promote-incident", nil)
	if st != http.StatusOK {
		t.Fatalf("promote-incident = %d %#v", st, promoResp)
	}
	var promoted store.AttackEpisode
	_ = api.db.First(&promoted, "id = ?", episodes[0].ID).Error
	if promoted.Status != "promoted_incident" || promoted.ActiveSlot != nil || promoted.PromotedIncident == "" {
		t.Fatalf("unexpected promoted episode: %#v", promoted)
	}

	// Verify review regression fixes:
	// (a) edge_forward provenance survives ingest -> WAL -> AttackEpisode.IngressModes verbatim.
	edgeEvID := uuid.NewString()
	st, resp = ingestBatchRequest(t, api, nodeA, []map[string]any{{
		"event_id": edgeEvID, "event_type": "web.request", "service": "http", "ts": now,
		"src":     map[string]any{"ip": "203.0.113.199", "port": 44444},
		"dst":     map[string]any{"ip": "192.0.2.10", "port": 8080},
		"tags":    []string{protocol.TagEdgeForward},
		"payload": map[string]any{"provenance": map[string]any{"ingress_mode": protocol.IngressEdgeForward, "edge_node_id": "edge-01", "edge_route_id": "rt-9", "orig_dst_port": 8443}},
	}})
	if st != http.StatusOK || len(responseData(t, resp)["ack_ids"].([]any)) != 1 {
		t.Fatalf("edge_forward WAL ingest = %d %#v", st, resp)
	}
	var edgeEp store.AttackEpisode
	edgeDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(edgeDeadline) {
		if err := api.db.Where("source_ip = ?", "203.0.113.199").First(&edgeEp).Error; err == nil {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !strings.Contains(string(edgeEp.IngressModes), protocol.IngressEdgeForward) {
		t.Fatalf("expected edge_forward preserved in AttackEpisode.IngressModes, got %s", string(edgeEp.IngressModes))
	}
	var storedEdgeEv store.AttackEvent
	if err := api.db.First(&storedEdgeEv, "event_id = ?", edgeEvID).Error; err != nil {
		t.Fatalf("stored edge_forward event missing: %v", err)
	}
	evPayloadStr := string(storedEdgeEv.Payload)
	for _, want := range []string{`"ingress_mode":"edge_forward"`, `"edge_node_id":"edge-01"`, `"edge_route_id":"rt-9"`, `"orig_dst_port":8443`} {
		if !strings.Contains(evPayloadStr, want) {
			t.Fatalf("stored edge_forward payload missing %s: %s", want, evPayloadStr)
		}
	}

	// (b) Cross-IP hard pivot merges into one AttackerDossier across shared engine, and protected IP is skipped.
	var dom store.NetworkDomain
	_ = api.db.First(&dom, "id = ?", store.DefaultNetworkDomainID).Error
	dom.ProtectedAddrs = datatypes.JSON(`["198.51.100.222/32"]`)
	_ = api.db.Save(&dom).Error
	invalidateDomainProtectedSetCache(api.db, store.DefaultNetworkDomainID)
	rProt := api.runCorrelationEvent(api.db, 0, store.AttackEvent{EventID: uuid.NewString(), NodeID: nodeA, Service: "ssh", EventType: "ssh.connect", Timestamp: time.Now(), SrcIP: "198.51.100.222"}, 0)
	if !rProt.Skipped {
		t.Fatalf("expected protected IP correlation event to be skipped, got %+v", rProt)
	}
	rPivot1 := api.runCorrelationEvent(api.db, 0, store.AttackEvent{
		EventID: uuid.NewString(), NodeID: nodeA, Service: "ssh", EventType: "ssh.credential", Timestamp: time.Now(), SrcIP: "203.0.113.10",
		Payload: datatypes.JSON(`{"ssh_key_fp":"SHA256:sharedkey123"}`),
	}, 1)
	rPivot2 := api.runCorrelationEvent(api.db, 3, store.AttackEvent{
		EventID: uuid.NewString(), NodeID: nodeB, Service: "ssh", EventType: "ssh.credential", Timestamp: time.Now(), SrcIP: "203.0.113.11",
		Payload: datatypes.JSON(`{"ssh_key_fp":"SHA256:sharedkey123"}`),
	}, 1)
	if rPivot1.Dossier == nil || rPivot2.Dossier == nil || rPivot1.Dossier.State.ID != rPivot2.Dossier.State.ID {
		t.Fatalf("expected cross-shard hard pivot merge into one dossier: %+v vs %+v", rPivot1.Dossier, rPivot2.Dossier)
	}

	// Direct WAL backpressure returns 429 WAL_BACKPRESSURE + Retry-After: 5.
	bpAPI, _ := newIngestTestAPI(t, nil)
	tinyPipe, err := ingest.OpenPipeline(ingest.PipelineConfig{
		WAL: ingest.WALConfig{
			Dir:               t.TempDir(),
			MaxTotalBytes:     4096,
			SegmentBytes:      4096,
			BackpressureRatio: 0.1,
		},
		ShardCount:    2,
		FlushInterval: time.Hour,
		Processor:     ingest.BatchProcessorFunc(func(context.Context, int, []ingest.EventItem) error { return nil }),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tinyPipe.Close()
	bpCtx, bpCancel := context.WithCancel(context.Background())
	defer bpCancel()
	if err := tinyPipe.Start(bpCtx); err != nil {
		t.Fatal(err)
	}
	bpAPI.ingestPipeline = tinyPipe
	// Fill WAL past 10% threshold (409 bytes).
	_, _ = ingestBatchRequest(t, bpAPI, uuid.NewString(), []map[string]any{eventPayload(uuid.NewString(), now)})
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	body, _ := json.Marshal([]map[string]any{eventPayload(uuid.NewString(), now)})
	c.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/events", bytes.NewReader(body))
	c.Set("agent.node", store.Node{Base: store.Base{ID: uuid.NewString()}})
	bpAPI.ingestEvents(c)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "5" || !strings.Contains(rec.Body.String(), "WAL_BACKPRESSURE") {
		t.Fatalf("expected 429 WAL_BACKPRESSURE Retry-After: 5, got %d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestHAOrphanCleanupAndCASLeaderElection(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	now := time.Now().UTC()
	recent := now.Add(-2 * time.Second)
	stale := now.Add(-60 * time.Second)

	// Sibling live replica, stale replica, and self.
	_ = api.db.Create(&store.ServerInstance{ID: "srv-live", Addr: ":8080", LastHeartbeatAt: recent}).Error
	_ = api.db.Create(&store.ServerInstance{ID: "srv-stale", Addr: ":8081", LastHeartbeatAt: stale}).Error

	nLive := store.Node{Base: store.NewBase(), Name: "on-live", Status: "online", ConnectedServerID: "srv-live", LastHeartbeatAt: &recent}
	nSelf := store.Node{Base: store.NewBase(), Name: "on-self", Status: "online", ConnectedServerID: "srv-self", LastHeartbeatAt: &recent}
	nStale := store.Node{Base: store.NewBase(), Name: "on-stale", Status: "online", ConnectedServerID: "srv-stale", LastHeartbeatAt: &stale}
	for _, n := range []*store.Node{&nLive, &nSelf, &nStale} {
		_ = api.db.Create(n).Error
	}

	CleanupOrphanNodes(api.db, "srv-self", now)
	_ = api.db.First(&nLive, "id = ?", nLive.ID).Error
	_ = api.db.First(&nSelf, "id = ?", nSelf.ID).Error
	_ = api.db.First(&nStale, "id = ?", nStale.ID).Error
	if nLive.Status != "online" {
		t.Fatalf("live sibling node MUST remain online, got %s", nLive.Status)
	}
	if nSelf.Status != "offline" || nStale.Status != "offline" {
		t.Fatalf("self/stale orphan nodes MUST be offline, got self=%s stale=%s", nSelf.Status, nStale.Status)
	}

	ha1 := NewHACoordinator(api.db, "srv-1", ":8080", api.hub, api.agents)
	ha2 := NewHACoordinator(api.db, "srv-2", ":8081", api.hub, api.agents)
	won1, err := ha1.TryAcquireOrRenewLease(context.Background(), haLeaseKeyBGP, now)
	if err != nil || !won1 {
		t.Fatalf("ha1 acquire = %v %v", won1, err)
	}
	won2, err := ha2.TryAcquireOrRenewLease(context.Background(), haLeaseKeyBGP, now.Add(time.Second))
	if err != nil || won2 {
		t.Fatalf("ha2 must lose active lease, got %v %v", won2, err)
	}
	won2After, err := ha2.TryAcquireOrRenewLease(context.Background(), haLeaseKeyBGP, now.Add(haLeaseTTL+time.Second))
	if err != nil || !won2After {
		t.Fatalf("ha2 must take over expired lease, got %v %v", won2After, err)
	}

	// Cross-replica broadcast relay skips origin and delivers to peer.
	_ = ha1.AppendBroadcast(context.Background(), "episode.updated", gin.H{"id": "ep-1"})
	if n := ha1.PollBroadcastsOnce(context.Background()); n != 0 {
		t.Fatalf("origin must skip own broadcast, relayed=%d", n)
	}
	if n := ha2.PollBroadcastsOnce(context.Background()); n != 1 {
		t.Fatalf("peer must relay broadcast, relayed=%d", n)
	}
}

func mustMarshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/webtemplate"
)

func TestWebServiceStudioPreviewAndCloneTemplate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api, adminToken := newAuthedConsoleTestEnv(t)
	if err := store.MigrateAndSeed(api.db, config.Config{AdminUsername: "admin", AdminPassword: "TestPassword123!"}); err != nil {
		t.Fatal(err)
	}
	router := api.consoleRouter()

	viewer := store.User{Base: store.NewBase(), Username: "viewer", Role: "viewer", Enabled: true, TokenVersion: 1, PasswordHash: "unused"}
	if err := api.db.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	viewerToken, _, err := api.tokens.Issue(AuthUser{ID: viewer.ID, Username: viewer.Username, Role: viewer.Role, TokenVersion: viewer.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, target, token string, body any) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			reader = bytes.NewReader(raw)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, reader)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// 1. Viewer can preview a built-in Web persona service (oa-tongda).
	w := doReq(http.MethodGet, "/api/v1/pot-services/oa-tongda/preview", viewerToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET preview oa-tongda = %d: %s", w.Code, w.Body.String())
	}
	var webResp struct {
		Data struct {
			Code          string               `json:"code"`
			Name          string               `json:"name"`
			IsWeb         bool                 `json:"is_web"`
			HTTPS         bool                 `json:"https"`
			IndexPath     string               `json:"index_path"`
			CSPEnforced   bool                 `json:"csp_enforced"`
			CanaryGated   bool                 `json:"canary_gated"`
			CaptureFields []string             `json:"capture_fields"`
			Routes        []studioPreviewRoute `json:"routes"`
			HTMLPreview   string               `json:"html_preview"`
			ErrorPreview  string               `json:"error_preview"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &webResp); err != nil {
		t.Fatal(err)
	}
	if !webResp.Data.IsWeb || !webResp.Data.HTTPS || !webResp.Data.CSPEnforced || !webResp.Data.CanaryGated {
		t.Fatalf("unexpected web preview flags: %+v", webResp.Data)
	}
	if len(webResp.Data.Routes) < 2 || len(webResp.Data.CaptureFields) < 2 {
		t.Fatalf("expected routes and capture_fields, got %+v", webResp.Data)
	}
	if !strings.Contains(webResp.Data.HTMLPreview, "<html") || !strings.Contains(webResp.Data.ErrorPreview, `role="alert"`) {
		t.Fatalf("expected HTML preview and inline error preview alert")
	}

	// 2. Non-Web service (ssh) returns is_web=false with sample_banner & capabilities.
	w = doReq(http.MethodGet, "/api/v1/pot-services/ssh/preview", viewerToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET preview ssh = %d: %s", w.Code, w.Body.String())
	}
	var sshResp struct {
		Data struct {
			Code         string   `json:"code"`
			IsWeb        bool     `json:"is_web"`
			SampleBanner string   `json:"sample_banner"`
			Capabilities []string `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sshResp); err != nil {
		t.Fatal(err)
	}
	if sshResp.Data.IsWeb || sshResp.Data.SampleBanner == "" || len(sshResp.Data.Capabilities) == 0 {
		t.Fatalf("unexpected ssh preview response: %+v", sshResp.Data)
	}

	// 3. Viewer cannot clone a service into a custom template (403 Forbidden).
	w = doReq(http.MethodPost, "/api/v1/pot-services/oa-tongda/clone-template", viewerToken, map[string]any{})
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST clone-template = %d, want 403", w.Code)
	}

	// 4. Non-Web service cannot be cloned (400).
	w = doReq(http.MethodPost, "/api/v1/pot-services/ssh/clone-template", adminToken, map[string]any{})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("ssh POST clone-template = %d, want 400", w.Code)
	}

	// 5. Admin clones oa-tongda into a valid multi-route PotTemplate (201 Created).
	w = doReq(http.MethodPost, "/api/v1/pot-services/oa-tongda/clone-template", adminToken, map[string]any{"name": "tongda-studio-clone"})
	if w.Code != http.StatusCreated {
		t.Fatalf("admin POST clone-template = %d: %s", w.Code, w.Body.String())
	}
	var cloneResp struct {
		Data store.PotTemplate `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cloneResp); err != nil {
		t.Fatal(err)
	}
	if cloneResp.Data.Name != "tongda-studio-clone" || cloneResp.Data.Version != 1 {
		t.Fatalf("unexpected cloned template: %+v", cloneResp.Data)
	}
	parsedDoc, err := webtemplate.Parse(cloneResp.Data.YAML)
	if err != nil {
		t.Fatalf("cloned YAML failed webtemplate.Parse: %v", err)
	}
	if len(parsedDoc.Pages) < 3 {
		t.Fatalf("expected >= 3 routes in cloned template, got %d", len(parsedDoc.Pages))
	}
	foundPostLogin := false
	for _, p := range parsedDoc.Pages {
		if p.Method == http.MethodPost && p.Path == "/login" && p.Capture.EventType == "web.credential" && strings.Contains(p.Response.Body, `role="alert"`) {
			foundPostLogin = true
		}
	}
	if !foundPostLogin {
		t.Fatalf("cloned template missing POST /login capture + inline error HTML: %+v", parsedDoc.Pages)
	}

	// 6. Auto-named clone succeeds twice without name collision.
	w1 := doReq(http.MethodPost, "/api/v1/pot-services/http/clone-template", adminToken, map[string]any{})
	w2 := doReq(http.MethodPost, "/api/v1/pot-services/http/clone-template", adminToken, map[string]any{})
	if w1.Code != http.StatusCreated || w2.Code != http.StatusCreated {
		t.Fatalf("auto-named clones = %d, %d; want 201, 201", w1.Code, w2.Code)
	}

	// 7. Verify clean seeded descriptions and upgraded depth on pot_services.
	var oaSvc store.PotService
	if err := api.db.First(&oaSvc, "code = ?", "oa-tongda").Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(oaSvc.Description, "honeypot-templates-server") {
		t.Fatalf("pot service description leaked raw folder name: %q", oaSvc.Description)
	}
	if oaSvc.Depth != "中交互" {
		t.Fatalf("oa-tongda depth = %q, want 中交互", oaSvc.Depth)
	}

	// 8. Verify product-authentic form field detection on sangfor-vpn & redirect following on isport.
	w = doReq(http.MethodGet, "/api/v1/pot-services/sangfor-vpn/preview", viewerToken, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "svpn_name") || !strings.Contains(w.Body.String(), "svpn_password") {
		t.Fatalf("sangfor-vpn preview missing actual form fields: %d %s", w.Code, w.Body.String())
	}
	w = doReq(http.MethodPost, "/api/v1/pot-services/sangfor-vpn/clone-template", adminToken, map[string]any{"name": "sangfor-vpn-clone"})
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), "svpn_password") {
		t.Fatalf("sangfor-vpn clone missing svpn_password capture field: %d %s", w.Code, w.Body.String())
	}
	w = doReq(http.MethodGet, "/api/v1/pot-services/isport/preview", viewerToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET preview isport = %d: %s", w.Code, w.Body.String())
	}
	var isportResp struct {
		Data struct {
			HTMLPreview   string   `json:"html_preview"`
			CaptureFields []string `json:"capture_fields"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &isportResp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(isportResp.Data.HTMLPreview, "<form") || len(isportResp.Data.CaptureFields) < 2 {
		t.Fatalf("isport preview should follow redirect to logon form: %+v", isportResp.Data)
	}
}

func TestInjectWireCanaryHashesTargetsPotAndDomain(t *testing.T) {
	api, _ := newAuthedConsoleTestEnv(t)

	node := store.Node{Base: store.NewBase(), Name: "web-node-1", Status: "online", PrimaryDomainID: store.DefaultNetworkDomainID}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "oa-tongda", Name: "oa", Port: 9099, DesiredStatus: "running"}
	if err := api.db.Create(&pot).Error; err != nil {
		t.Fatal(err)
	}

	activeHash := sha256Hex("cny_secret_active_1")
	domainHash := sha256Hex("cny_secret_domain_2")
	revokedHash := sha256Hex("cny_secret_revoked_3")
	expiredHash := sha256Hex("cny_secret_expired_4")
	past := time.Now().UTC().Add(-time.Hour)

	items := []store.CanaryBreadcrumb{
		{Base: store.NewBase(), Name: "bc-pot", DomainID: store.DefaultNetworkDomainID, TokenKind: "web_login", SecretHash: activeHash, TargetPotID: pot.ID, Status: "active"},
		{Base: store.NewBase(), Name: "bc-dom", DomainID: store.DefaultNetworkDomainID, TokenKind: "web_login", SecretHash: domainHash, Status: "triggered"},
		{Base: store.NewBase(), Name: "bc-rev", DomainID: store.DefaultNetworkDomainID, TokenKind: "web_login", SecretHash: revokedHash, TargetPotID: pot.ID, Status: "revoked"},
		{Base: store.NewBase(), Name: "bc-exp", DomainID: store.DefaultNetworkDomainID, TokenKind: "web_login", SecretHash: expiredHash, TargetPotID: pot.ID, Status: "active", ExpiresAt: &past},
	}
	for _, item := range items {
		if err := api.db.Create(&item).Error; err != nil {
			t.Fatal(err)
		}
	}

	wire := protocol.PotTarget{ID: pot.ID, Service: pot.ServiceCode, Config: map[string]any{"bind": "127.0.0.1"}}
	injectWireCanaryHashes(api.db, pot, &wire)

	hashes, ok := wire.Config[canarySecretHashesConfigKey].([]string)
	if !ok || len(hashes) != 2 {
		t.Fatalf("expected 2 injected canary hashes, got %#v", wire.Config[canarySecretHashesConfigKey])
	}
	joined := strings.Join(hashes, ",")
	if !strings.Contains(joined, activeHash) || !strings.Contains(joined, domainHash) {
		t.Fatalf("missing active/domain hashes: %v", hashes)
	}
	if strings.Contains(joined, revokedHash) || strings.Contains(joined, expiredHash) {
		t.Fatalf("revoked or expired hash leaked into wire config: %v", hashes)
	}
}

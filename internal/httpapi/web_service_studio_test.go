package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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

	// 1. Viewer can preview a built-in Web persona service (oa-tongda) and receive a signed preview_url.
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
			EntryPath     string               `json:"entry_path"`
			IndexPath     string               `json:"index_path"`
			PreviewURL    string               `json:"preview_url"`
			AssetCount    int                  `json:"asset_count"`
			CaptureFields []string             `json:"capture_fields"`
			Routes        []studioPreviewRoute `json:"routes"`
			HTMLPreview   string               `json:"html_preview"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &webResp); err != nil {
		t.Fatal(err)
	}
	if !webResp.Data.IsWeb || !webResp.Data.HTTPS || webResp.Data.AssetCount < 1 {
		t.Fatalf("unexpected web preview metadata: %+v", webResp.Data)
	}
	if !strings.HasPrefix(webResp.Data.PreviewURL, "/api/v1/pot-services/oa-tongda/preview-site/") || !strings.HasSuffix(webResp.Data.PreviewURL, "/index.html") {
		t.Fatalf("unexpected preview_url: %q", webResp.Data.PreviewURL)
	}
	if len(webResp.Data.Routes) < 2 || len(webResp.Data.CaptureFields) < 2 || !strings.Contains(strings.ToLower(webResp.Data.HTMLPreview), "<html") {
		t.Fatalf("expected routes, capture_fields, and html_preview, got %+v", webResp.Data)
	}

	// Fetch signed preview_url WITHOUT Authorization header (as an opaque-origin sandboxed iframe does).
	siteW := doReq(http.MethodGet, webResp.Data.PreviewURL, "", nil)
	if siteW.Code != http.StatusOK {
		t.Fatalf("GET signed preview_url = %d: %s", siteW.Code, siteW.Body.String())
	}
	if gotXFO := siteW.Header().Get("X-Frame-Options"); gotXFO != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options = %q, want SAMEORIGIN", gotXFO)
	}
	if gotCORS := siteW.Header().Get("Access-Control-Allow-Origin"); gotCORS != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", gotCORS)
	}
	if gotCSP := siteW.Header().Get("Content-Security-Policy"); !strings.Contains(gotCSP, "connect-src 'self'") || !strings.Contains(gotCSP, "frame-ancestors 'self'") {
		t.Fatalf("unexpected preview CSP = %q", gotCSP)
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
	if strings.Contains(oaSvc.Description, "honeypot-templates-server") || strings.Contains(oaSvc.Description, "染色凭据会话放行") {
		t.Fatalf("pot service description contained retired text: %q", oaSvc.Description)
	}
	if oaSvc.Depth != "中交互" {
		t.Fatalf("oa-tongda depth = %q, want 中交互", oaSvc.Depth)
	}

	// 8. Verify redirect following on isport and form field detection on ruoyi.
	w = doReq(http.MethodGet, "/api/v1/pot-services/ruoyi/preview", viewerToken, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "username") || !strings.Contains(w.Body.String(), "password") {
		t.Fatalf("ruoyi preview missing username/password fields: %d %s", w.Code, w.Body.String())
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
	if len(isportResp.Data.HTMLPreview) == 0 || len(isportResp.Data.CaptureFields) < 2 {
		t.Fatalf("isport preview should follow redirect to logon form: %+v", isportResp.Data)
	}
}

func TestWebServiceStudioPreviewSiteSecuritySubAssetsRewritingAndSizeGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tempPack := t.TempDir()
	t.Setenv("HONEYPOT_WEB_TEMPLATES_DIR", tempPack)

	manifest := `{
		"ruoyi":{"https":true,"root":"root","index":"index.html"},
		"isport":{"https":true,"root":"root","index":"index.html"},
		"edr-sangfor":{"https":true,"root":"root","index":"index.html"},
		"kibana":{"https":false,"root":"root","index":"index.html"}
	}`
	if err := os.WriteFile(filepath.Join(tempPack, "config.json"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}

	// Build rich multi-asset RuoYi fixture with root-leading paths, unquoted attrs, CSS url(/...), frame-busters, PNG-in-html, and blocked files.
	ryRoot := filepath.Join(tempPack, "ruoyi", "root")
	if err := os.MkdirAll(filepath.Join(ryRoot, "static", "css"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ryRoot, "static", "js"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ryRoot, "WEB-INF"), 0755); err != nil {
		t.Fatal(err)
	}

	ryHTML := `<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>若依后台管理系统</title>
<link rel="stylesheet" href="/static/css/login.min.css">
<script src=/static/js/login.js></script>
<script src="//cdn.evil.example/beacon.js"></script>
<script>if(window.top!==window.self){alert('超时');window.top.location=window.location};</script>
</head>
<body style="background:url(/static/img/bg.jpg)">
<form name="nav_search" method="get" action="/search"><input type="hidden" name="q" value="1"></form>
<form method="post" action="/login">
  <input name="svpn_name" type="text">
  <input name="svpn_password" type="password">
  <button type="submit">登录</button>
</form>
</body>
</html>`
	ryCSS := `body { background: url(/static/img/login-bg.png) no-repeat; } .ext { background: url(//evil.example/x.png); }`
	ryJS := `if (top != self) { top.location = self.location; } if (parent.location != location.href) { parent.location = location.href; }`
	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")

	for path, data := range map[string][]byte{
		filepath.Join(ryRoot, "index.html"):                     []byte(ryHTML),
		filepath.Join(ryRoot, "index.html.res"):                 []byte(`{"status-code":200,"Set-Cookie":"JSESSIONID=leak; Path=/"}`),
		filepath.Join(ryRoot, "index.html.req"):                 []byte("GET / HTTP/1.1\r\n"),
		filepath.Join(ryRoot, "meta.json"):                      []byte(`{"ip":"10.0.0.9"}`),
		filepath.Join(ryRoot, "WEB-INF", "web.xml"):             []byte("<web-app/>"),
		filepath.Join(ryRoot, "verify.html"):                            pngBytes,
		filepath.Join(ryRoot, "login_bg_rnd=00000000.png"):              pngBytes,
		filepath.Join(ryRoot, "static", "css", "login.min.css"):         []byte(ryCSS),
		filepath.Join(ryRoot, "static", "js", "login.js"):       []byte(ryJS),
	} {
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Build isport fixture with external https:// Location in .res (as in raw 44bb273).
	isportRoot := filepath.Join(tempPack, "isport", "root")
	if err := os.MkdirAll(filepath.Join(isportRoot, "service", "logon？path=ABC"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(isportRoot, "index.html"), []byte(""), 0644)
	_ = os.WriteFile(filepath.Join(isportRoot, "index.html.res"), []byte(`{"status-code":302,"Location":"http://yqgz.beijing.gov.cn/service/logon?path=ABC"}`), 0644)
	_ = os.WriteFile(filepath.Join(isportRoot, "service", "logon？path=ABC", "index.html"), []byte(`<html><body><form method="post" action="/login"><input name="username"><input name="password" type="password"></form></body></html>`), 0644)

	// Build oversized edr-sangfor SPA (> 512 KiB MaxBodyBytes) and medium kibana SPA (260 KiB, between 200 KiB and 512 KiB).
	edrRoot := filepath.Join(tempPack, "edr-sangfor", "root")
	kibanaRoot := filepath.Join(tempPack, "kibana", "root")
	_ = os.MkdirAll(edrRoot, 0755)
	_ = os.MkdirAll(kibanaRoot, 0755)
	oversizedHTML := "<!doctype html><html><head><title>EDR</title></head><body>" + strings.Repeat("A", webtemplate.MaxBodyBytes+4096) + "</body></html>"
	mediumHTML := "<!doctype html><html><head><title>Kibana</title></head><body><form method=\"post\" action=\"/api/security/v1/login\"><input name=\"username\"><input name=\"password\" type=\"password\"></form>" + strings.Repeat("B", 260<<10) + "</body></html>"
	_ = os.WriteFile(filepath.Join(edrRoot, "index.html"), []byte(oversizedHTML), 0644)
	_ = os.WriteFile(filepath.Join(kibanaRoot, "index.html"), []byte(mediumHTML), 0644)

	api, adminToken := newAuthedConsoleTestEnv(t)
	if err := store.MigrateAndSeed(api.db, config.Config{AdminUsername: "admin", AdminPassword: "TestPassword123!"}); err != nil {
		t.Fatal(err)
	}
	router := api.consoleRouter()

	doReq := func(method, target, token string, headers map[string]string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// 1. Mint signed ticket for ruoyi and verify multi-form password-form prioritization + asset_count.
	w := doReq(http.MethodGet, "/api/v1/pot-services/ruoyi/preview", adminToken, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET preview ruoyi = %d: %s", w.Code, w.Body.String())
	}
	var preview struct {
		Data struct {
			PreviewURL    string   `json:"preview_url"`
			AssetCount    int      `json:"asset_count"`
			CaptureFields []string `json:"capture_fields"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if preview.Data.AssetCount != 5 {
		t.Fatalf("asset_count = %d, want 5 (excluding .res, .req, meta.json, WEB-INF)", preview.Data.AssetCount)
	}
	if len(preview.Data.CaptureFields) != 2 || preview.Data.CaptureFields[0] != "svpn_name" || preview.Data.CaptureFields[1] != "svpn_password" {
		t.Fatalf("capture_fields = %v, want [svpn_name svpn_password]", preview.Data.CaptureFields)
	}
	prefix := strings.TrimSuffix(preview.Data.PreviewURL, "/index.html")

	// 2. Ticket security: tampered, expired, or cross-service reuse must all return 403 Forbidden.
	expiredExp := strconv.FormatInt(time.Now().UTC().Add(-time.Minute).Unix(), 10)
	expiredTicket := expiredExp + "." + api.signPotPreviewTicket("ruoyi", expiredExp)
	for name, badURL := range map[string]string{
		"malformed":     "/api/v1/pot-services/ruoyi/preview-site/not-a-ticket/index.html",
		"tampered-sig":  "/api/v1/pot-services/ruoyi/preview-site/1999999999.00000000000000000000000000000000/index.html",
		"expired":       "/api/v1/pot-services/ruoyi/preview-site/" + expiredTicket + "/index.html",
		"cross-service": strings.Replace(preview.Data.PreviewURL, "/pot-services/ruoyi/", "/pot-services/isport/", 1),
	} {
		bw := doReq(http.MethodGet, badURL, "", nil, nil)
		if bw.Code != http.StatusForbidden {
			t.Fatalf("%s (%s) = %d, want 403", name, badURL, bw.Code)
		}
	}

	// 3. Entry HTML: root-leading paths rewritten, // left untouched, frame-buster neutralized, sandbox shim injected, Set-Cookie stripped!
	w = doReq(http.MethodGet, preview.Data.PreviewURL, "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET entry HTML = %d", w.Code)
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("preview endpoint must never forward template Set-Cookie onto Console origin: %q", w.Header().Get("Set-Cookie"))
	}
	if w.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options = %q, want SAMEORIGIN", w.Header().Get("X-Frame-Options"))
	}
	htmlBody := w.Body.String()
	for _, wantSub := range []string{
		`href="` + prefix + `/static/css/login.min.css"`,
		`src=` + prefix + `/static/js/login.js`,
		`url(` + prefix + `/static/img/bg.jpg)`,
		`action="` + prefix + `/login"`,
		`src="//cdn.evil.example/beacon.js"`,
		`window.localStorage`,
		`history.pushState`,
	} {
		if !strings.Contains(htmlBody, wantSub) {
			t.Fatalf("transformed HTML missing %q:\n%s", wantSub, htmlBody)
		}
	}
	if strings.Contains(htmlBody, "window.top!==window.self") || strings.Contains(htmlBody, "window.top.location") {
		t.Fatalf("inline frame-buster was not neutralized:\n%s", htmlBody)
	}

	// 4. Sub-asset CSS: url(/...) rewritten, url(//...) untouched.
	w = doReq(http.MethodGet, prefix+"/static/css/login.min.css", "", nil, nil)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("GET CSS = %d CT=%q", w.Code, w.Header().Get("Content-Type"))
	}
	cssBody := w.Body.String()
	if !strings.Contains(cssBody, "url("+prefix+"/static/img/login-bg.png)") || !strings.Contains(cssBody, "url(//evil.example/x.png)") {
		t.Fatalf("unexpected transformed CSS: %s", cssBody)
	}

	// 5. Sub-asset JS: frame-busters neutralized.
	w = doReq(http.MethodGet, prefix+"/static/js/login.js", "", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("GET JS = %d CT=%q", w.Code, w.Header().Get("Content-Type"))
	}
	jsBody := w.Body.String()
	if strings.Contains(jsBody, "top != self") || strings.Contains(jsBody, "top.location") || strings.Contains(jsBody, "parent.location") {
		t.Fatalf("JS frame-busters were not neutralized: %s", jsBody)
	}

	// 6. Binary PNG-in-HTML captcha and percent-encoded sub-delim path (%3D -> =) served unmodified as image/png.
	w = doReq(http.MethodGet, prefix+"/verify.html", "", nil, nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/png" || !bytes.Equal(w.Body.Bytes(), pngBytes) {
		t.Fatalf("GET /verify.html = %d CT=%q bytesMatch=%v", w.Code, w.Header().Get("Content-Type"), bytes.Equal(w.Body.Bytes(), pngBytes))
	}
	w = doReq(http.MethodGet, prefix+"/login_bg_rnd%3D00000000.png", "", nil, nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/png" || !bytes.Equal(w.Body.Bytes(), pngBytes) {
		t.Fatalf("GET /login_bg_rnd%%3D00000000.png = %d CT=%q", w.Code, w.Header().Get("Content-Type"))
	}

	// 7. Blocked internal paths return 404 inside preview-site too.
	for _, blocked := range []string{"/meta.json", "/index.html.res", "/index.html.req", "/WEB-INF/web.xml"} {
		bw := doReq(http.MethodGet, prefix+blocked, "", nil, nil)
		if bw.Code != http.StatusNotFound {
			t.Fatalf("GET preview %s = %d, want 404", blocked, bw.Code)
		}
	}

	// 8. Unmatched XHR POST inside preview-site returns natural 200 OK JSON auth error.
	w = doReq(http.MethodPost, prefix+"/login", "", map[string]string{
		"X-Requested-With": "XMLHttpRequest",
		"Content-Type":     "application/x-www-form-urlencoded",
	}, []byte("username=admin&password=123"))
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !strings.Contains(w.Body.String(), `"code":500`) {
		t.Fatalf("XHR POST preview /login = %d CT=%q body=%s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}

	// 9. External http:// Location in .res (isport) normalizes cleanly into <isportPrefix>/service/logon?path=ABC.
	w = doReq(http.MethodGet, "/api/v1/pot-services/isport/preview", adminToken, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET preview isport = %d", w.Code)
	}
	var isportPrev struct {
		Data struct {
			PreviewURL string `json:"preview_url"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &isportPrev)
	isportPrefix := strings.TrimSuffix(isportPrev.Data.PreviewURL, "/index.html")
	w = doReq(http.MethodGet, isportPrev.Data.PreviewURL, "", nil, nil)
	if w.Code != http.StatusFound || w.Header().Get("Location") != isportPrefix+"/service/logon?path=ABC" {
		t.Fatalf("isport 302 Location = %d %q, want %q", w.Code, w.Header().Get("Location"), isportPrefix+"/service/logon?path=ABC")
	}
	w = doReq(http.MethodGet, w.Header().Get("Location"), "", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="`+isportPrefix+`/login"`) {
		t.Fatalf("isport redirected logon page = %d: %s", w.Code, w.Body.String())
	}

	// 10. Clone size guard: medium portal (260 KiB kibana) succeeds without duplicating GET /login (201),
	// while multi-MB SPA (edr-sangfor > 512 KiB) returns a clean 400 TEMPLATE_TOO_LARGE_FOR_YAML!
	w = doReq(http.MethodPost, "/api/v1/pot-services/kibana/clone-template", adminToken, map[string]string{"Content-Type": "application/json"}, []byte(`{}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("260 KiB kibana clone = %d, want 201: %s", w.Code, w.Body.String())
	}
	w = doReq(http.MethodPost, "/api/v1/pot-services/edr-sangfor/clone-template", adminToken, map[string]string{"Content-Type": "application/json"}, []byte(`{}`))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "TEMPLATE_TOO_LARGE_FOR_YAML") {
		t.Fatalf("oversized edr-sangfor clone = %d, want 400 TEMPLATE_TOO_LARGE_FOR_YAML: %s", w.Code, w.Body.String())
	}
}

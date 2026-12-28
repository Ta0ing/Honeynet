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
	if gotCORS := siteW.Header().Get("Access-Control-Allow-Origin"); gotCORS != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", gotCORS)
	}
	if gotNoSniff := siteW.Header().Get("X-Content-Type-Options"); gotNoSniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", gotNoSniff)
	}
	if gotCSP := siteW.Header().Get("Content-Security-Policy"); !strings.Contains(gotCSP, "sandbox allow-scripts allow-forms") || strings.Contains(gotCSP, "allow-same-origin") || !strings.Contains(gotCSP, "connect-src 'self'") || !strings.Contains(gotCSP, "frame-ancestors 'self'") {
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
		filepath.Join(ryRoot, "verify.html"):                    pngBytes,
		filepath.Join(ryRoot, "login_bg_rnd=00000000.png"):      pngBytes,
		filepath.Join(ryRoot, "static", "css", "login.min.css"): []byte(ryCSS),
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

func TestWebServiceStudioPreviewRealPackAssetResolutionAndCharset(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api, _ := newAuthedConsoleTestEnv(t)
	if err := store.MigrateAndSeed(api.db, config.Config{AdminUsername: "admin", AdminPassword: "TestPassword123!"}); err != nil {
		t.Fatal(err)
	}
	if resolveServerWebTemplatesDir() == "" {
		t.Skip("built-in Web template pack unavailable")
	}
	router := api.consoleRouter()
	packDir := resolveServerWebTemplatesDir()
	get := func(t *testing.T, code, sub string) *httptest.ResponseRecorder {
		t.Helper()
		target := "/api/v1/pot-services/" + code + "/preview-site/" + api.mintPotPreviewTicket(code, time.Now()) + sub
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		return w
	}
	expect := func(t *testing.T, code, sub, diskRel, wantCT string) *httptest.ResponseRecorder {
		t.Helper()
		w := get(t, code, sub)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s = HTTP %d, want 200", code, sub, w.Code)
		}
		if diskRel != "" {
			want, err := os.ReadFile(filepath.Join(packDir, filepath.FromSlash(diskRel)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(w.Body.Bytes(), want) {
				t.Fatalf("%s %s body (%d bytes) != %s (%d bytes)", code, sub, w.Body.Len(), diskRel, len(want))
			}
		}
		if wantCT != "" && !strings.EqualFold(w.Header().Get("Content-Type"), wantCT) {
			t.Fatalf("%s %s Content-Type = %q, want %q", code, sub, w.Header().Get("Content-Type"), wantCT)
		}
		return w
	}

	// Literal "%20" directory names on disk (fw-topsec) and GB18030 inference.
	expect(t, "fw-topsec", "/TOPSEC%20TOS%20Web%20User%20Interface_files/aaa.png", "fw-topsec/root/TOPSEC%20TOS%20Web%20User%20Interface_files/aaa.png", "image/png")
	expect(t, "fw-topsec", "/TOPSEC%20TOS%20Web%20User%20Interface_files/menu.js", "", "")
	expect(t, "fw-topsec", "/TOPSEC%20TOS%20Web%20User%20Interface_files/mozilla.css", "", "text/css; charset=gb18030")
	// "%5B%5D" query captures (phpadmin) addressed with raw or literal brackets.
	expect(t, "phpadmin", "/js/get_scripts.js.php?scripts%5B%5D=console.js&v=4.6.6", "", "")
	expect(t, "phpadmin", "/js/get_scripts.js.php?scripts[]=console.js&v=4.6.6", "", "")
	// Case-insensitive segments (oa Main/images -> Main/Images, esxi PMem).
	expect(t, "oa", "/Main/images/ny/bg.gif", "oa/root/Main/Images/ny/bg.gif", "image/gif")
	expect(t, "esxi", "/images/virtualDiskPmem.png", "esxi/root/images/virtualDiskPMem.png", "image/png")
	// Nested index ancestor fallback (jumpserver /jsi18n -> core/jsi18n).
	expect(t, "jumpserver", "/jsi18n", "", "")
	// GBK CSS/JS assets advertise GB18030 instead of UTF-8.
	expect(t, "router-h3c", "/icg_helpScript.js", "", "application/javascript; charset=gb18030")
	expect(t, "router-tplink", "/locale/en_US/lan.js", "", "application/javascript; charset=gb18030")

	// Relative CSS references resolve against the stylesheet's virtual directory.
	w := expect(t, "oa", "/Main/Css/css.css", "", "text/css; charset=gb18030")
	prefix := "/api/v1/pot-services/oa/preview-site/"
	if !strings.Contains(w.Body.String(), "/Main/images/ny/bg.gif)") || !strings.Contains(w.Body.String(), prefix) {
		t.Fatalf("oa css.css relative url() was not clamped into the preview prefix")
	}
	// Opaque-origin requests (Origin: null) bypass the Console CORS allowlist and
	// receive ACAO: null (with Vary: Origin and no credentials) solely after the
	// preview ticket verifies. Non-null origins, no-Origin requests, and invalid
	// tickets never receive Access-Control-Allow-Origin.
	ikuai := "/api/v1/pot-services/router-ikuai/preview-site/" + api.mintPotPreviewTicket("router-ikuai", time.Now()) + "/static/i18n/zh-CN.json"
	req := httptest.NewRequest(http.MethodGet, ikuai, nil)
	req.Header.Set("Origin", "null")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	nullW := httptest.NewRecorder()
	router.ServeHTTP(nullW, req)
	if nullW.Code != http.StatusOK || nullW.Header().Get("Access-Control-Allow-Origin") != "null" || nullW.Header().Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(nullW.Header().Get("Vary"), "Origin") || nullW.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(nullW.Header().Get("Content-Security-Policy"), "sandbox allow-scripts allow-forms") {
		t.Fatalf("Origin: null XHR = HTTP %d ACAO=%q ACAC=%q Vary=%q XCTO=%q CSP=%q", nullW.Code, nullW.Header().Get("Access-Control-Allow-Origin"), nullW.Header().Get("Access-Control-Allow-Credentials"), nullW.Header().Get("Vary"), nullW.Header().Get("X-Content-Type-Options"), nullW.Header().Get("Content-Security-Policy"))
	}
	evilReq := httptest.NewRequest(http.MethodGet, ikuai, nil)
	evilReq.Header.Set("Origin", "https://evil.example")
	evilW := httptest.NewRecorder()
	router.ServeHTTP(evilW, evilReq)
	if evilW.Code != http.StatusOK || evilW.Header().Get("Access-Control-Allow-Origin") != "" || !strings.Contains(evilW.Header().Get("Vary"), "Origin") {
		t.Fatalf("evil Origin XHR = HTTP %d ACAO=%q Vary=%q", evilW.Code, evilW.Header().Get("Access-Control-Allow-Origin"), evilW.Header().Get("Vary"))
	}
	noOriginReq := httptest.NewRequest(http.MethodGet, ikuai, nil)
	noOriginW := httptest.NewRecorder()
	router.ServeHTTP(noOriginW, noOriginReq)
	if noOriginW.Code != http.StatusOK || noOriginW.Header().Get("Access-Control-Allow-Origin") != "" || !strings.Contains(noOriginW.Header().Get("Vary"), "Origin") {
		t.Fatalf("no-Origin XHR = HTTP %d ACAO=%q Vary=%q", noOriginW.Code, noOriginW.Header().Get("Access-Control-Allow-Origin"), noOriginW.Header().Get("Vary"))
	}
	pre := httptest.NewRequest(http.MethodOptions, ikuai, nil)
	pre.Header.Set("Origin", "null")
	pre.Header.Set("Access-Control-Request-Method", "POST")
	pre.Header.Set("Access-Control-Request-Headers", "x-requested-with,content-type")
	preW := httptest.NewRecorder()
	router.ServeHTTP(preW, pre)
	if preW.Code != http.StatusNoContent || preW.Header().Get("Access-Control-Allow-Origin") != "null" || preW.Header().Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(preW.Header().Get("Vary"), "Origin") || preW.Header().Get("X-Content-Type-Options") != "nosniff" || preW.Header().Get("Access-Control-Allow-Headers") != "x-requested-with,content-type" {
		t.Fatalf("preview preflight = HTTP %d headers=%v", preW.Code, preW.Header())
	}
	badPre := httptest.NewRequest(http.MethodOptions, "/api/v1/pot-services/router-ikuai/preview-site/1.00000000000000000000000000000000/x", nil)
	badPre.Header.Set("Origin", "null")
	badW := httptest.NewRecorder()
	router.ServeHTTP(badW, badPre)
	if badW.Code != http.StatusForbidden || badW.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("preflight with forged ticket = HTTP %d headers=%v, want 403 without ACAO", badW.Code, badW.Header())
	}
	// Console API routes keep enforcing the CORS allowlist.
	consoleReq := httptest.NewRequest(http.MethodGet, "/api/v1/platform/branding", nil)
	consoleReq.Header.Set("Origin", "null")
	consoleW := httptest.NewRecorder()
	router.ServeHTTP(consoleW, consoleReq)
	if consoleW.Code != http.StatusForbidden {
		t.Fatalf("Origin: null on Console API = HTTP %d, want 403", consoleW.Code)
	}
	if !isPotServicePreviewSitePath("/api/v1/pot-services/oa/preview-site/t/x") || isPotServicePreviewSitePath("/api/v1/pot-services/oa/preview") || isPotServicePreviewSitePath("/api/v1/pot-services//preview-site/t") {
		t.Fatal("isPotServicePreviewSitePath mismatch")
	}

	// Encoded separators and traversal stay inside the template root.
	for _, sub := range []string{"/%2e%2e/%2e%2e/config.json", "/..%2f..%2fconfig.json", "/index.html%00.png"} {
		if w := get(t, "fw-topsec", sub); w.Code != http.StatusNotFound {
			t.Fatalf("fw-topsec %s = HTTP %d, want 404", sub, w.Code)
		}
	}
}

func TestWebServiceStudioPreviewTransformsClampRelativeAndNeutralizeFrames(t *testing.T) {
	const prefix = "/api/v1/pot-services/coremail/preview-site/1999999999.0123456789abcdef0123456789abcdef"
	html := string(studioTransformPreviewHTML([]byte(`<html><head><link href="../common/index.css?v=2"><script src='../../js/init.js#boot'></script><img src=./images/logo.png><a href="../">up</a></head><body style="background:url(../img/bg.png)"><a href="login.jsp">rel</a></body></html>`), prefix, "/"))
	for _, want := range []string{
		`href="` + prefix + `/common/index.css?v=2"`,
		`src='` + prefix + `/js/init.js#boot'`,
		`src=` + prefix + `/images/logo.png`,
		`href="` + prefix + `/"`,
		`url(` + prefix + `/img/bg.png)`,
		`href="login.jsp"`,
		`Document.prototype,"cookie"`,
		`Element.prototype.setAttribute`,
		`window.parent=window`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("transformed HTML missing %q:\n%s", want, html)
		}
	}
	nested := string(studioTransformPreviewHTML([]byte(`<img src="../../images/a.png">`), prefix, "/main/login.jsp"))
	if !strings.Contains(nested, `src="`+prefix+`/images/a.png"`) {
		t.Fatalf("nested relative reference not resolved: %s", nested)
	}
	css := string(studioTransformPreviewCSS([]byte(`a{background:url("../images/bor.gif")}@import '../base.css';b{background:url(/x.png)}`), prefix, "/Main/Css"))
	for _, want := range []string{`url("` + prefix + `/Main/images/bor.gif")`, `@import '` + prefix + `/Main/base.css'`, `url(` + prefix + `/x.png)`} {
		if !strings.Contains(css, want) {
			t.Fatalf("transformed CSS missing %q: %s", want, css)
		}
	}

	js := string(studioTransformPreviewJS([]byte(strings.Join([]string{
		`if (self == top) { show(); } else { top.location = self.location; }`,
		`if (top === window) a(); if (window.self===window.top) b();`,
		`if (self != top) c(); if (window.parent !== window) d(); var w = window.parent; if (winParent != window) window.top.location = "/service/index";`,
		`top.PROD = PROD; parent.layer.msg("x"); var jq = parent.$;`,
		`el.style.top = "1px"; $(e).parent().hide(); var img = "images/top.gif"; var page = 'parent.html'; obj.top.x = 1;`,
		`location.href = "/service/index?dialog=1"; window.location.replace('/'); location = "//evil.example/x";`,
	}, "\n")), prefix))
	for _, want := range []string{
		`if (true) { show(); } else { self.location = self.location; }`,
		`if (true) a(); if (true) b();`,
		`if (false) c(); if (false) d(); var w = window.self;`,
		`window.self.location = "` + prefix + `/service/index"`,
		`location.href = "` + prefix + `/service/index?dialog=1"; window.location.replace('` + prefix + `/'); location = "//evil.example/x";`,
		`self.PROD = PROD; self.layer.msg("x"); var jq = self.$;`,
		`el.style.top = "1px"; $(e).parent().hide(); var img = "images/top.gif"; var page = 'parent.html'; obj.top.x = 1;`,
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("transformed JS missing %q:\n%s", want, js)
		}
	}
	// Bindings that only appear inside string literals do not disable rewrites.
	features := `window.open(u,"w","width=1,top=2");var top$=top.$||$;var U=a?Util:top.Util;`
	if got := string(studioTransformPreviewJS([]byte(features), prefix)); !strings.Contains(got, `var top$=self.$||$;var U=a?Util:self.Util;`) || !strings.Contains(got, `"width=1,top=2"`) {
		t.Fatalf("string literal disabled top rewrite: %s", got)
	}
	// A local binding named parent keeps DOM-walking code intact.
	local := `function walk(elem, parent) { return parent.nodeType; }`
	if got := string(studioTransformPreviewJS([]byte(local), prefix)); got != local {
		t.Fatalf("local parent binding rewritten: %s", got)
	}
	if got := studioPreviewRawSubPath("/api/v1/pot-services/fw-topsec/preview-site/1.abc/A%20B/c.png"); got != "/A%20B/c.png" {
		t.Fatalf("studioPreviewRawSubPath = %q", got)
	}
	if got := studioPreviewCurrentDir("/main/login.jsp"); got != "/main" {
		t.Fatalf("studioPreviewCurrentDir = %q", got)
	}
}

// TestStudioPreviewSmokeFixture writes Go-transformed preview assets for
// scripts/smoke-web-studio.mjs, which loads them in a real sandboxed iframe.
func TestStudioPreviewSmokeFixture(t *testing.T) {
	outDir := os.Getenv("STUDIO_PREVIEW_FIXTURE_DIR")
	prefix := os.Getenv("STUDIO_PREVIEW_FIXTURE_PREFIX")
	if outDir == "" || prefix == "" {
		t.Skip("set STUDIO_PREVIEW_FIXTURE_DIR and STUDIO_PREVIEW_FIXTURE_PREFIX")
	}
	page := `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>登录若依管理系统</title>
  <link rel="stylesheet" href="../../static/css/login.min.css">
</head>
<body>
  <div class="ry-card">
    <h2>若依后台管理系统</h2>
    <p id="ry-js-status">正在初始化静态资源...</p>
    <p id="ry-frame">frame-pending</p>
    <form method="post" action="/login">
      <input name="username" placeholder="用户名" value="admin" />
      <input name="password" type="password" placeholder="密码" />
      <button type="submit">登录</button>
    </form>
  </div>
  <script>
    if (self == top) { document.getElementById('ry-frame').textContent = 'frame-top-ok'; } else { top.location = self.location; }
    document.cookie = 'JSESSIONID=preview; path=/';
    var chunk = document.createElement('script');
    chunk.src = '/static/js/login.js';
    document.body.appendChild(chunk);
  </script>
</body>
</html>`
	script := `window.localStorage.setItem('ry_preview_boot', 'ready');
var el = document.getElementById('ry-js-status');
if (el) el.textContent = '多资源沙箱就绪: ' + window.localStorage.getItem('ry_preview_boot') + ' / ' + document.cookie;
if (window.parent !== window) { window.top.location = '/escaped'; }`
	if err := os.WriteFile(filepath.Join(outDir, "index.html"), studioTransformPreviewHTML([]byte(page), prefix, "/"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "login.js"), studioTransformPreviewJS([]byte(script), prefix), 0o600); err != nil {
		t.Fatal(err)
	}
}

package pots

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func webTemplateTestRoot() string {
	return filepath.Join("..", "..", "..", "honeypot-templates-server", "services")
}

type webTemplateTestProvider struct {
	TLSProvider
	root string
}

func (p webTemplateTestProvider) TemplateRoot() string { return p.root }

func newWebTemplateTestProvider(t *testing.T) webTemplateTestProvider {
	t.Helper()
	provider, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return webTemplateTestProvider{TLSProvider: provider, root: webTemplateTestRoot()}
}

func webTemplateHTTPClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // #nosec G402 -- generated local honeypot certificate
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       3 * time.Second,
	}
}

func TestWebTemplateManifestAvailabilityMatchesSuppliedPack(t *testing.T) {
	manifest, err := loadWebTemplateManifest(webTemplateTestRoot())
	if err != nil {
		t.Fatal(err)
	}
	configured := 0
	for code, entry := range manifest {
		if entry.Root != "" && entry.Index != "" {
			configured++
			if _, registered := webTemplateCodes[code]; !registered {
				t.Errorf("configured template %q is not registered", code)
			}
		}
	}
	if configured != 68 {
		t.Fatalf("configured static templates = %d, want 68", configured)
	}
	for code := range webTemplateCodes {
		entry, configured := manifest[code]
		if !configured || entry.Root == "" || entry.Index == "" {
			t.Errorf("registered template %q is absent from config.json", code)
		}
	}
	available := availableWebTemplates(webTemplateTestRoot())
	if len(available) != 67 {
		t.Fatalf("available static templates = %d, want 67", len(available))
	}
	if available["router-cmcc"] {
		t.Fatal("router-cmcc must not be advertised while its resource directory is absent")
	}
	if len(SupportedCodesAt(webTemplateTestRoot())) != 103 {
		t.Fatalf("runtime capabilities = %d, want 103", len(SupportedCodesAt(webTemplateTestRoot())))
	}
}

func TestEveryAvailableWebTemplateStartsNatively(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	client := webTemplateHTTPClient()
	available := availableWebTemplates(webTemplateTestRoot())
	for code := range available {
		code := code
		t.Run(code, func(t *testing.T) {
			service, err := New(code, provider)
			if err != nil {
				t.Fatal(err)
			}
			port := freePort(t)
			events := make(chan protocol.Event, 4)
			target := protocol.PotTarget{ID: code, Service: code, Port: port, DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1"}}
			if err := service.Start(context.Background(), target, func(event protocol.Event) { events <- event }); err != nil {
				t.Fatal(err)
			}
			defer service.Stop()
			response, err := client.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode == http.StatusNotFound || response.StatusCode >= 500 {
				t.Fatalf("root returned HTTP %d", response.StatusCode)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			select {
			case event := <-events:
				if event.EventType != "web.request" || event.Payload["template_source"] != "honeypot-templates-server" {
					t.Fatalf("unexpected event: %#v", event)
				}
			case <-time.After(time.Second):
				t.Fatal("request event was not captured")
			}
		})
	}
}

func TestWebTemplateTomcatServesOriginalBytes(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	service, err := New("tomcat", provider)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if err := service.Start(context.Background(), protocol.PotTarget{ID: "tomcat", Service: "tomcat", Port: port, Config: map[string]any{"bind": "127.0.0.1"}}, func(protocol.Event) {}); err != nil {
		t.Fatal(err)
	}
	defer service.Stop()
	response, err := webTemplateHTTPClient().Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	want, err := os.ReadFile(filepath.Join(webTemplateTestRoot(), "tomcat", "root", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("Tomcat response does not equal the supplied template index")
	}
}

func TestWebTemplateQueryAssetAndResponseMetadata(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	service, err := New("phpadmin", provider)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if err := service.Start(context.Background(), protocol.PotTarget{ID: "phpadmin", Service: "phpadmin", Port: port, Config: map[string]any{"bind": "127.0.0.1"}}, func(protocol.Event) {}); err != nil {
		t.Fatal(err)
	}
	defer service.Stop()
	path := "/js/codemirror/lib/codemirror.css?v=4.6.6"
	response, err := webTemplateHTTPClient().Get("https://127.0.0.1:" + strconv.Itoa(port) + path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	want, _ := os.ReadFile(filepath.Join(webTemplateTestRoot(), "phpadmin", "root", "js", "codemirror", "lib", "codemirror.css？v=4.6.6"))
	if string(body) != string(want) {
		t.Fatal("query-addressed asset bytes do not match the supplied resource")
	}
	if response.Header.Get("Content-Encoding") != "" {
		t.Fatalf("decoded resource retained stale Content-Encoding: %q", response.Header.Get("Content-Encoding"))
	}
	if !strings.HasPrefix(response.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("Content-Type = %q", response.Header.Get("Content-Type"))
	}
}

func TestWebTemplateTemplateCapturesPostedCredentials(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	service, err := New("oa-tongda", provider)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	events := make(chan protocol.Event, 8)
	if err := service.Start(context.Background(), protocol.PotTarget{ID: "oa", Service: "oa-tongda", Port: port, Config: map[string]any{"bind": "127.0.0.1"}}, func(event protocol.Event) { events <- event }); err != nil {
		t.Fatal(err)
	}
	defer service.Stop()
	response, err := webTemplateHTTPClient().PostForm("https://127.0.0.1:"+strconv.Itoa(port)+"/login", url.Values{"username": {"alice"}, "password": {"secret"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	want, _ := os.ReadFile(filepath.Join(webTemplateTestRoot(), "oa-tongda", "root", "index.html"))
	if response.StatusCode != http.StatusOK || string(body) != string(want) {
		t.Fatalf("unmapped form response = HTTP %d, %d bytes; want original index", response.StatusCode, len(body))
	}
	for range 2 {
		select {
		case event := <-events:
			if event.EventType == "web.credential" {
				if event.Payload["username"] != "alice" || event.Payload["password"] != "secret" {
					t.Fatalf("credential payload = %#v", event.Payload)
				}
				return
			}
		case <-time.After(time.Second):
			t.Fatal("credential event was not captured")
		}
	}
	t.Fatal("credential event was not captured")
}

func TestWebTemplateRedirectQueryAndMethodRoutes(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	service, err := New("isport", provider)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if err := service.Start(context.Background(), protocol.PotTarget{ID: "isport", Service: "isport", Port: port, Config: map[string]any{"bind": "127.0.0.1"}}, func(protocol.Event) {}); err != nil {
		t.Fatal(err)
	}
	defer service.Stop()
	client := webTemplateHTTPClient()
	base := "https://127.0.0.1:" + strconv.Itoa(port)
	response, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	location := response.Header.Get("Location")
	if response.StatusCode != http.StatusFound || !strings.HasPrefix(location, "/service/logon?path=") {
		t.Fatalf("root redirect = HTTP %d, Location %q", response.StatusCode, location)
	}
	response, err = client.Get(base + location)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("query route = HTTP %d, %d bytes", response.StatusCode, len(body))
	}
	response, err = client.Post(base+"/service/generateVerifyCode", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("method route = HTTP %d", response.StatusCode)
	}
}

func TestExtractHTTPAuthUniversalFieldAliases(t *testing.T) {
	cases := []struct {
		name     string
		form     url.Values
		wantUser string
		wantPass string
	}{
		{"j2ee", url.Values{"j_username": {"weblogic"}, "j_password": {"Welcome1"}}, "weblogic", "Welcome1"},
		{"phpmyadmin", url.Values{"pma_username": {"root"}, "pma_password": {"dbpass!"}}, "root", "dbpass!"},
		{"openwrt-luci", url.Values{"luci_username": {"admin"}, "luci_password": {"router123"}}, "admin", "router123"},
		{"wordpress", url.Values{"log": {"wpadmin"}, "pwd": {"wpsecret"}}, "wpadmin", "wpsecret"},
		{"uid-secret", url.Values{"uid": {"ops01"}, "secret": {"s3cr3t"}}, "ops01", "s3cr3t"},
		{"operator-camel", url.Values{"operator": {"netops"}, "passWord": {"P@ssword1"}}, "netops", "P@ssword1"},
		{"email-passwd", url.Values{"email": {"alice@corp.local"}, "passwd": {"mailpass"}}, "alice@corp.local", "mailpass"},
		{"account-pass", url.Values{"account": {"finance"}, "pass": {"fin2026"}}, "finance", "fin2026"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "https://portal.test/login", strings.NewReader(tc.form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			values := webRequestValues(req, []byte(tc.form.Encode()))
			u, p, _, mech := extractHTTPAuth(req, values)
			if u != tc.wantUser || p != tc.wantPass || mech != "form" {
				t.Fatalf("extractHTTPAuth() = (%q, %q, %q), want (%q, %q, %q)", u, p, mech, tc.wantUser, tc.wantPass, "form")
			}
		})
	}
}

func TestWebTemplateCanaryGatedWorkspaceAndInlineAuthError(t *testing.T) {
	tempPack := t.TempDir()
	manifest := `{"oa-tongda":{"https":true,"root":"root","index":"index.html"},"gitlab":{"https":true,"root":"root","index":"index.html"}}`
	if err := os.WriteFile(filepath.Join(tempPack, "config.json"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}
	zhRoot := filepath.Join(tempPack, "oa-tongda", "root")
	enRoot := filepath.Join(tempPack, "gitlab", "root")
	if err := os.MkdirAll(zhRoot, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(enRoot, 0755); err != nil {
		t.Fatal(err)
	}
	zhIndex := `<!doctype html><html lang="zh-CN"><head><title>通达 OA 统一办公门户</title><style>header{background:#0f766e}</style></head><body><!--HONEYNET_AUTH_NOTICE--><form method="post" action="/login"><input name="operator"><input name="passWord" type="password"><button>登录</button></form></body></html>`
	enIndex := `<!doctype html><html lang="en"><head><title>GitLab Enterprise Sign in</title><style>.brand{background:#554488}</style></head><body><!--HONEYNET_AUTH_NOTICE--><form method="post" action="/login"><input name="j_username"><input name="j_password" type="password"><button>Sign in</button></form></body></html>`
	if err := os.WriteFile(filepath.Join(zhRoot, "index.html"), []byte(zhIndex), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(enRoot, "index.html"), []byte(enIndex), 0644); err != nil {
		t.Fatal(err)
	}

	tlsProv, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	provider := webTemplateTestProvider{TLSProvider: tlsProv, root: tempPack}
	canarySecret := "cny_web_9f8e7d6c5b4a3210"
	canaryHash := sha256HexLower(canarySecret)

	// 1. Chinese portal: CSP, inline error alert, Canary workspace, tab navigation, logout.
	svcZH, err := New("oa-tongda", provider)
	if err != nil {
		t.Fatal(err)
	}
	portZH := freePort(t)
	eventsZH := make(chan protocol.Event, 32)
	targetZH := protocol.PotTarget{
		ID: "pot-zh", Service: "oa-tongda", Port: portZH, DesiredStatus: "running",
		Config: map[string]any{
			"bind":                 "127.0.0.1",
			"canary_secret_hashes": []any{canaryHash},
		},
	}
	if err := svcZH.Start(context.Background(), targetZH, func(ev protocol.Event) { eventsZH <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svcZH.Stop()

	client := webTemplateHTTPClient()
	baseZH := "https://127.0.0.1:" + strconv.Itoa(portZH)

	// GET / -> strict offline CSP & nosniff
	resp, err := client.Get(baseZH + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if got := resp.Header.Get("Content-Security-Policy"); got != defaultWebTemplateCSP {
		t.Fatalf("CSP = %q, want %q", got, defaultWebTemplateCSP)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	<-eventsZH // drain GET web.request

	// Case B: Invalid POST credentials using alias fields -> inline Chinese error alert
	resp, err = client.PostForm(baseZH+"/login", url.Values{"operator": {"zhangsan"}, "passWord": {"wrongpass"}})
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	bodyStr := string(bodyBytes)
	if resp.StatusCode != http.StatusOK || !strings.Contains(bodyStr, "账号或密码错误，请核对后重新输入。") {
		t.Fatalf("expected inline Chinese auth alert, status=%d body=%s", resp.StatusCode, bodyStr)
	}
	if strings.Contains(bodyStr, webTemplateAuthNoticeMarker) {
		t.Fatal("marker should be replaced by inline alert")
	}
	reqEv := <-eventsZH
	credEv := <-eventsZH
	if reqEv.Payload["canary_portal_session"] == true {
		t.Fatal("invalid login must not be tagged with canary_portal_session")
	}
	if credEv.EventType != "web.credential" || credEv.Payload["username"] != "zhangsan" || credEv.Payload["password"] != "wrongpass" {
		t.Fatalf("unexpected credential event: %#v", credEv)
	}

	// Case A: Canary credential match -> Set-Cookie + Chinese OA Workspace matching title & brand color
	resp, err = client.PostForm(baseZH+"/login", url.Values{"operator": {"canary_ops"}, "passWord": {canarySecret}})
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	bodyStr = string(bodyBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("canary login HTTP %d", resp.StatusCode)
	}
	var sidCookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == portalSessionCookieName {
			sidCookie = ck
		}
	}
	if sidCookie == nil || sidCookie.Value == "" || !sidCookie.HttpOnly || sidCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %#v", portalSessionCookieName, sidCookie)
	}
	if !strings.Contains(bodyStr, "通达 OA 统一办公门户") || !strings.Contains(bodyStr, "#0f766e") || !strings.Contains(bodyStr, "canary_ops") || !strings.Contains(bodyStr, "/logout") {
		t.Fatalf("workspace HTML missing expected brand/title/user/logout: %s", bodyStr)
	}
	reqEv = <-eventsZH
	credEv = <-eventsZH
	if reqEv.Payload["canary_portal_session"] != true {
		t.Fatalf("canary login request missing canary_portal_session=true: %#v", reqEv.Payload)
	}
	if credEv.EventType != "web.credential" || credEv.Payload["username"] != "canary_ops" || credEv.Payload["password"] != canarySecret {
		t.Fatalf("unexpected canary credential event: %#v", credEv)
	}

	// Follow-up tab navigation with active hn_portal_sid cookie
	navReq, _ := http.NewRequest(http.MethodGet, baseZH+"/?tab=nodes", nil)
	navReq.AddCookie(sidCookie)
	resp, err = client.Do(navReq)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "公文文档") {
		t.Fatalf("expected active session workspace tab, status=%d", resp.StatusCode)
	}
	reqEv = <-eventsZH
	if reqEv.Payload["canary_portal_session"] != true {
		t.Fatalf("follow-up request missing canary_portal_session=true: %#v", reqEv.Payload)
	}

	// Logout clears cookie and revokes session
	logoutReq, _ := http.NewRequest(http.MethodGet, baseZH+"/logout", nil)
	logoutReq.AddCookie(sidCookie)
	resp, err = client.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("logout response = HTTP %d Location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	<-eventsZH

	// Reusing revoked cookie returns login form instead of workspace
	afterReq, _ := http.NewRequest(http.MethodGet, baseZH+"/", nil)
	afterReq.AddCookie(sidCookie)
	resp, err = client.Do(afterReq)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(bodyBytes), webTemplateAuthNoticeMarker) {
		t.Fatal("revoked cookie should return login page, not workspace")
	}

	// 2. English portal: inline English auth alert
	svcEN, err := New("gitlab", provider)
	if err != nil {
		t.Fatal(err)
	}
	portEN := freePort(t)
	if err := svcEN.Start(context.Background(), protocol.PotTarget{
		ID: "pot-en", Service: "gitlab", Port: portEN, DesiredStatus: "running",
		Config: map[string]any{"bind": "127.0.0.1"},
	}, func(protocol.Event) {}); err != nil {
		t.Fatal(err)
	}
	defer svcEN.Stop()

	resp, err = client.PostForm("https://127.0.0.1:"+strconv.Itoa(portEN)+"/login", url.Values{"j_username": {"dev"}, "j_password": {"bad"}})
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "Invalid username or password. Please try again.") {
		t.Fatalf("expected inline English auth alert, status=%d body=%s", resp.StatusCode, string(bodyBytes))
	}

	// 3. Bounded session store capacity & TTL eviction
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	store := newPortalSessionStore()
	store.now = func() time.Time { return now }
	firstTok := store.create("user0")
	for i := 1; i <= portalSessionMaxEntries; i++ {
		now = now.Add(time.Second)
		store.create("user" + strconv.Itoa(i))
	}
	if _, ok := store.lookup(firstTok); ok {
		t.Fatal("oldest session should be evicted once store exceeds max capacity")
	}
	lastTok := store.create("fresh")
	now = now.Add(portalSessionTTL + time.Second)
	if _, ok := store.lookup(lastTok); ok {
		t.Fatal("session should expire after 15m TTL")
	}
}

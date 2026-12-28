package pots

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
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
	root       string
	bundleRoot string
}

func (p webTemplateTestProvider) TemplateRoot() string  { return p.root }
func (p webTemplateTestProvider) WebBundleRoot() string { return p.bundleRoot }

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
		Timeout:       10 * time.Second,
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
	if len(SupportedCodesAt(webTemplateTestRoot())) != 125 {
		t.Fatalf("runtime capabilities = %d, want 125", len(SupportedCodesAt(webTemplateTestRoot())))
	}
}

func TestEveryAvailableWebTemplateStartsNatively(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	client := webTemplateHTTPClient()
	available := availableWebTemplates(webTemplateTestRoot())
	for code := range available {
		code := code
		t.Run(code, func(t *testing.T) {
			resolved, err := resolveWebTemplate(webTemplateTestRoot(), code)
			if err != nil {
				t.Fatal(err)
			}
			scheme := "https"
			if !resolved.Secure {
				scheme = "http"
			}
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
			response, err := client.Get(scheme + "://127.0.0.1:" + strconv.Itoa(port) + "/")
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode == http.StatusNotFound || response.StatusCode >= 500 {
				t.Fatalf("root returned HTTP %d", response.StatusCode)
			}
			// Verify zero synthetic cross-persona CSP fingerprint headers on honeypot ports.
			if gotCSP := response.Header.Get("Content-Security-Policy"); strings.Contains(gotCSP, "script-src 'none'") {
				t.Fatalf("%s emitted synthetic CSP header: %q", code, gotCSP)
			}
			if gotNosniff := response.Header.Get("X-Content-Type-Options"); gotNosniff != "" {
				res := readWebTemplateResponse(filepath.Join(resolved.Root, filepath.FromSlash(resolved.Index)) + ".res")
				hasResHeader := false
				for k := range res.Headers {
					if strings.EqualFold(k, "X-Content-Type-Options") {
						hasResHeader = true
					}
				}
				if !hasResHeader {
					t.Fatalf("%s emitted synthetic X-Content-Type-Options: %q", code, gotNosniff)
				}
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
	queryPath := "/js/codemirror/lib/codemirror.css?v=4.6.6"
	response, err := webTemplateHTTPClient().Get("https://127.0.0.1:" + strconv.Itoa(port) + queryPath)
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
		t.Fatalf("unmapped browser form POST response = HTTP %d (%d bytes), want authentic index (%d bytes)", response.StatusCode, len(body), len(want))
	}
	if gotCSP := response.Header.Get("Content-Security-Policy"); gotCSP != "" {
		t.Fatalf("unexpected synthetic CSP on form POST: %q", gotCSP)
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

func TestExtractHTTPAuthUniversalFieldAliasesAndProtocols(t *testing.T) {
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
		{"sangfor-vpn-with-otp", url.Values{"svpn_name": {"vpnuser"}, "svpn_password": {"VpnRealSecret!"}, "token": {"654321"}}, "vpnuser", "VpnRealSecret!"},
		{"zabbix-name-password", url.Values{"name": {"Admin"}, "password": {"zabbix"}}, "Admin", "zabbix"},
		{"webmin-cpanel", url.Values{"user": {"root"}, "pass": {"syspass"}}, "root", "syspass"},
		{"confluence-os", url.Values{"os_username": {"confadmin"}, "os_password": {"Conf#2026"}}, "confadmin", "Conf#2026"},
		{"ac-sangfor-change", url.Values{"changeUserName": {"ac_admin"}, "changePwd": {"AcPass!9"}}, "ac_admin", "AcPass!9"},
		{"login-name-pwd", url.Values{"login_name": {"auditor"}, "login_pwd": {"Aud1t!"}}, "auditor", "Aud1t!"},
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

	// Multipart form-data (e.g. RouterOS FormData fetch("/login"))
	t.Run("multipart-form-data", func(t *testing.T) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("username", "routos_admin")
		_ = mw.WriteField("password", "WinBox#2026")
		filePart, _ := mw.CreateFormFile("upload", "ignore.bin")
		_, _ = filePart.Write([]byte("binary-payload"))
		_ = mw.Close()

		req, _ := http.NewRequest(http.MethodPost, "https://routos.test/login", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		values := webRequestValues(req, buf.Bytes())
		if _, hasUpload := values["upload"]; hasUpload {
			t.Fatal("file parts must not be buffered as credential form fields")
		}
		u, p, _, mech := extractHTTPAuth(req, values)
		if u != "routos_admin" || p != "WinBox#2026" || mech != "form" {
			t.Fatalf("multipart extractHTTPAuth() = (%q, %q, %q)", u, p, mech)
		}
	})

	// Fallback JSON body parsing even when Content-Type is text/plain or x-www-form-urlencoded (e.g. sangfor-fcg)
	t.Run("fallback-json-body", func(t *testing.T) {
		rawJSON := []byte(`  {"opr":"login","username":"fcg_admin","password":"FcgSecret!"} `)
		req, _ := http.NewRequest(http.MethodPost, "https://fcg.test/login", bytes.NewReader(rawJSON))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		values := webRequestValues(req, rawJSON)
		u, p, _, mech := extractHTTPAuth(req, values)
		if u != "fcg_admin" || p != "FcgSecret!" || mech != "form" {
			t.Fatalf("fallback JSON extractHTTPAuth() = (%q, %q, %q)", u, p, mech)
		}
	})

	// Basic, Bearer, X-API-Key, and X-Auth-Token header extraction
	t.Run("auth-headers", func(t *testing.T) {
		basicReq, _ := http.NewRequest(http.MethodGet, "https://tomcat.test/manager/html", nil)
		basicReq.SetBasicAuth("tomcat", "s3cret")
		if u, p, _, mech := extractHTTPAuth(basicReq, webRequestValues(basicReq, nil)); u != "tomcat" || p != "s3cret" || mech != "basic" {
			t.Fatalf("basic = (%q, %q, %q)", u, p, mech)
		}

		bearerReq, _ := http.NewRequest(http.MethodGet, "https://api.test/v1/me", nil)
		bearerReq.Header.Set("Authorization", "Bearer cny_jwt_token_123")
		if _, _, tok, mech := extractHTTPAuth(bearerReq, webRequestValues(bearerReq, nil)); tok != "cny_jwt_token_123" || mech != "bearer" {
			t.Fatalf("bearer = (%q, %q)", tok, mech)
		}

		authTokenReq, _ := http.NewRequest(http.MethodGet, "https://api.test/v1/nodes", nil)
		authTokenReq.Header.Set("X-Auth-Token", "cny_x_auth_tok_456")
		if _, _, tok, mech := extractHTTPAuth(authTokenReq, webRequestValues(authTokenReq, nil)); tok != "cny_x_auth_tok_456" || mech != "auth_token" {
			t.Fatalf("x-auth-token = (%q, %q)", tok, mech)
		}
	})
}

func TestInferWebAssetContentTypeMagicBytesAndExtensions(t *testing.T) {
	pngHead := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")
	jpegHead := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'}
	gifHead := []byte("GIF89a\x01\x00\x01\x00")
	bmpHead := []byte{'B', 'M', 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00}
	icoHead := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00}

	cases := []struct {
		name       string
		path       string
		head       []byte
		wantPrefix string
	}{
		{"png-in-html-captcha", "/root/verify.html", pngHead, "image/png"},
		{"jpeg-in-jsp-captcha", "/root/displayVerifyCode_sid=123.jsp", jpegHead, "image/jpeg"},
		{"extensionless-png-captcha", "/root/core/auth/captcha/image/9f13804f", pngHead, "image/png"},
		{"gif-magic", "/root/code.php", gifHead, "image/gif"},
		{"bmp-magic", "/root/captcha.asp", bmpHead, "image/bmp"},
		{"ico-magic", "/root/favicon", icoHead, "image/x-icon"},
		{"jsp-html", "/root/index.jsp", []byte("<!doctype html><html><body>JSPSpy</body></html>"), "text/html"},
		{"css-php", "/root/phpmyadmin.css.php？nocache=123", []byte("body{margin:0}"), "text/css"},
		{"js-php", "/root/js/get_scripts.js.php？v=4.6.6", []byte("var PMA = {};"), "application/javascript"},
		{"js-jsp", "/root/wps/themes/html/Portal/js.jsp", []byte("/* IBM Portal */\nvar ibm = {};"), "application/javascript"},
		{"cgi-js", "/root/webapi/entry.cgi", []byte(`_SYNO={"a":1}; function _D(s){return s;}`), "application/javascript"},
		{"jsi18n", "/root/core/jsi18n", []byte("\n(function(globals){ var django = {}; })(this);"), "application/javascript"},
		{"woff2", "/root/fonts/element-icons.woff2", []byte("wOF2"), "font/woff2"},
		{"woff", "/root/fonts/fontawesome.woff", []byte("wOFF"), "font/woff"},
		{"ttf", "/root/fonts/iconfont.ttf", []byte{0x00, 0x01, 0x00, 0x00}, "font/ttf"},
		{"eot", "/root/fonts/iconfont.eot", []byte{0x10, 0x00, 0x00, 0x00}, "application/vnd.ms-fontobject"},
		{"svg", "/root/img/logo.svg", []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"), "image/svg+xml"},
		{"json", "/root/static/js/first.json", []byte(`{"oemLoginPage":false}`), "application/json"},
		{"xml", "/root/autodiscover.xml", []byte(`<?xml version="1.0"?><Autodiscover/>`), "application/xml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inferWebAssetContentType(tc.path, tc.head)
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Fatalf("inferWebAssetContentType(%q) = %q, want prefix %q", tc.path, got, tc.wantPrefix)
			}
		})
	}
}

func TestWebTemplateAuthenticHeadersBlockedMetadataAndXHRVersusFormPOST(t *testing.T) {
	tempPack := t.TempDir()
	manifest := `{"ruoyi":{"https":true,"root":"root","index":"index.html"}}`
	if err := os.WriteFile(filepath.Join(tempPack, "config.json"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tempPack, "ruoyi", "root")
	for _, sub := range []string{
		root,
		filepath.Join(root, "static", "js"),
		filepath.Join(root, "service", "POST__generateVerifyCode"),
		filepath.Join(root, "WEB-INF"),
		filepath.Join(root, "META-INF"),
	} {
		if err := os.MkdirAll(sub, 0755); err != nil {
			t.Fatal(err)
		}
	}

	indexHTML := `<!doctype html><html lang="zh"><head><title>若依管理系统</title></head><body><form method="post" action="/login"><input name="username"><input name="password" type="password"></form><script src="static/js/login.js"></script></body></html>`
	indexRes := `{"status-code":200,"Server":"nginx/1.20.2","X-Powered-By":"RuoYi"}`
	pngVerify := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")

	files := map[string][]byte{
		filepath.Join(root, "index.html"):                                            []byte(indexHTML),
		filepath.Join(root, "index.html.res"):                                        []byte(indexRes),
		filepath.Join(root, "index.html.req"):                                        []byte("GET / HTTP/1.1\r\nCookie: secret=1\r\n"),
		filepath.Join(root, "meta.json"):                                             []byte(`{"target":"10.0.0.1"}`),
		filepath.Join(root, "WEB-INF", "web.xml"):                                    []byte("<web-app/>"),
		filepath.Join(root, "META-INF", "MANIFEST.MF"):                               []byte("Manifest-Version: 1.0\n"),
		filepath.Join(root, "verify.html"):                                           pngVerify,
		filepath.Join(root, "static", "js", "login.js"):                              []byte("function login(){}"),
		filepath.Join(root, "service", "POST__generateVerifyCode", "index.html"):     []byte(`{"verify":"ABCD"}`),
		filepath.Join(root, "service", "POST__generateVerifyCode", "index.html.res"): []byte(`{"status-code":200,"Content-Type":"application/json"}`),
	}
	for p, content := range files {
		if err := os.WriteFile(p, content, 0644); err != nil {
			t.Fatal(err)
		}
	}

	tlsProv, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	provider := webTemplateTestProvider{TLSProvider: tlsProv, root: tempPack}
	svc, err := New("ruoyi", provider)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	events := make(chan protocol.Event, 32)
	target := protocol.PotTarget{
		ID: "pot-ruoyi", Service: "ruoyi", Port: port, DesiredStatus: "running",
		Config: map[string]any{"bind": "127.0.0.1"},
	}
	if err := svc.Start(context.Background(), target, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	client := webTemplateHTTPClient()
	base := "https://127.0.0.1:" + strconv.Itoa(port)

	// 1. Authentic .res headers preserved; zero synthetic CSP or X-Content-Type-Options.
	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotBody) != indexHTML {
		t.Fatalf("GET / = %d, body mismatch", resp.StatusCode)
	}
	if resp.Header.Get("Server") != "nginx/1.20.2" || resp.Header.Get("X-Powered-By") != "RuoYi" {
		t.Fatalf("missing authentic .res headers: %#v", resp.Header)
	}
	if resp.Header.Get("Content-Security-Policy") != "" || resp.Header.Get("X-Content-Type-Options") != "" {
		t.Fatalf("unexpected synthetic security headers on honeypot port: %#v", resp.Header)
	}

	// 2. Magic-byte MIME inference serves verify.html (PNG bytes) as image/png.
	resp, err = client.Get(base + "/verify.html")
	if err != nil {
		t.Fatal(err)
	}
	gotPNG, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" || !bytes.Equal(gotPNG, pngVerify) {
		t.Fatalf("GET /verify.html = %d CT=%q len=%d", resp.StatusCode, resp.Header.Get("Content-Type"), len(gotPNG))
	}

	// 3. Internal metadata paths (.req, .res, meta.json, WEB-INF, META-INF) are strictly 404-blocked.
	for _, blocked := range []string{"/index.html.req", "/index.html.res", "/meta.json", "/WEB-INF/web.xml", "/web-inf/web.xml", "/META-INF/MANIFEST.MF"} {
		resp, err = client.Get(base + blocked)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", blocked, resp.StatusCode)
		}
	}

	drainEvents := func() {
		for {
			select {
			case <-events:
			default:
				return
			}
		}
	}
	drainEvents()

	// 4. Unmatched XHR POST (jQuery $.ajax with X-Requested-With: XMLHttpRequest) returns 200 OK JSON auth error & captures credentials.
	xhrForm := url.Values{"username": {"ry_admin"}, "password": {"admin123"}, "validateCode": {"8888"}}
	xhrReq, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader(xhrForm.Encode()))
	xhrReq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	xhrReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	xhrReq.Header.Set("Accept", "*/*")
	resp, err = client.Do(xhrReq)
	if err != nil {
		t.Fatal(err)
	}
	xhrBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("XHR POST /login = %d CT=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(xhrBytes))
	}
	var parsedXHR map[string]any
	if err := json.Unmarshal(xhrBytes, &parsedXHR); err != nil {
		t.Fatalf("invalid XHR JSON response: %v (%s)", err, string(xhrBytes))
	}
	if parsedXHR["code"] != float64(500) || parsedXHR["msg"] != "用户名或密码错误" {
		t.Fatalf("unexpected RuoYi XHR JSON fields: %#v", parsedXHR)
	}
	if _, hasBilingualMessage := parsedXHR["message"]; hasBilingualMessage {
		t.Fatalf("RuoYi XHR response leaked generic bilingual message field: %#v", parsedXHR)
	}

	var sawCred bool
	for range 2 {
		ev := <-events
		if ev.EventType == "web.credential" {
			sawCred = true
			if ev.Payload["username"] != "ry_admin" || ev.Payload["password"] != "admin123" {
				t.Fatalf("unexpected XHR credential payload: %#v", ev.Payload)
			}
		}
	}
	if !sawCred {
		t.Fatal("expected web.credential event on XHR POST /login")
	}

	// 5. Explicit POST__ static route remains authoritative over generic XHR JSON fallback.
	explicitReq, _ := http.NewRequest(http.MethodPost, base+"/service/generateVerifyCode", strings.NewReader("{}"))
	explicitReq.Header.Set("Content-Type", "application/json")
	explicitReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err = client.Do(explicitReq)
	if err != nil {
		t.Fatal(err)
	}
	explicitBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(explicitBody) != `{"verify":"ABCD"}` {
		t.Fatalf("explicit POST__ route returned %d %q", resp.StatusCode, string(explicitBody))
	}

	// 6. Standard browser <form method="post"> navigation falls back to serving template Index (+ .res).
	formReq, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader("username=bob&password=bad"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err = client.Do(formReq)
	if err != nil {
		t.Fatal(err)
	}
	formBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(formBody) != indexHTML || resp.Header.Get("X-Powered-By") != "RuoYi" {
		t.Fatalf("browser form POST fallback mismatch: status=%d len=%d hdr=%#v", resp.StatusCode, len(formBody), resp.Header)
	}

	// 7. Multipart POST (e.g. RouterOS fetch FormData) emits web.credential end-to-end on live listener.
	drainEvents()
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("username", "router_ops")
	_ = mw.WriteField("password", "MikroTik!88")
	_ = mw.Close()
	mpReq, _ := http.NewRequest(http.MethodPost, base+"/login", bytes.NewReader(mpBuf.Bytes()))
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err = client.Do(mpReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	sawMPCred := false
	deadline := time.After(time.Second)
	for !sawMPCred {
		select {
		case ev := <-events:
			if ev.EventType == "web.credential" && ev.Payload["username"] == "router_ops" && ev.Payload["password"] == "MikroTik!88" {
				sawMPCred = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for multipart web.credential event")
		}
	}
}

func assertNoSyntheticWebSecurityHeaders(t *testing.T, code, assetPath string, hdr http.Header) {
	t.Helper()
	res := readWebTemplateResponse(assetPath + ".res")
	hasResHeader := func(want string) bool {
		for k := range res.Headers {
			if strings.EqualFold(k, want) {
				return true
			}
		}
		return false
	}
	if gotCSP := hdr.Get("Content-Security-Policy"); gotCSP != "" && !hasResHeader("Content-Security-Policy") {
		t.Fatalf("%s (%s): emitted synthetic Content-Security-Policy header %q", code, filepath.Base(assetPath), gotCSP)
	}
	if gotNosniff := hdr.Get("X-Content-Type-Options"); gotNosniff != "" && !hasResHeader("X-Content-Type-Options") {
		t.Fatalf("%s (%s): emitted synthetic X-Content-Type-Options header %q", code, filepath.Base(assetPath), gotNosniff)
	}
}

func TestAll67WebPersonasServeAuthenticEntryWithoutRetiredMarkers(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	client := webTemplateHTTPClient()
	available := availableWebTemplates(webTemplateTestRoot())
	if len(available) != 67 {
		t.Fatalf("available static Web personas = %d, want 67", len(available))
	}

	retiredMarkers := []string{
		"Document register",
		"Last reporting interval",
		"AvailableDocument",
	}

	codes := make([]string, 0, len(available))
	for code := range available {
		codes = append(codes, code)
	}
	sort.Strings(codes)

	for _, code := range codes {
		code := code
		t.Run(code, func(t *testing.T) {
			resolved, err := resolveWebTemplate(webTemplateTestRoot(), code)
			if err != nil {
				t.Fatal(err)
			}
			scheme := "https"
			if !resolved.Secure {
				scheme = "http"
			}
			service, err := New(code, provider)
			if err != nil {
				t.Fatal(err)
			}
			port := freePort(t)
			target := protocol.PotTarget{
				ID:            "pot-" + code,
				Service:       code,
				Port:          port,
				DesiredStatus: "running",
				Config:        map[string]any{"bind": "127.0.0.1"},
			}
			if err := service.Start(context.Background(), target, func(protocol.Event) {}); err != nil {
				t.Fatal(err)
			}
			defer service.Stop()

			base := scheme + "://127.0.0.1:" + strconv.Itoa(port)
			entryURI := "/"
			indexAssetPath := filepath.Join(resolved.Root, filepath.FromSlash(resolved.Index))
			resp, err := client.Get(base + entryURI)
			if err != nil {
				t.Fatalf("%s: GET / failed: %v", code, err)
			}
			assertNoSyntheticWebSecurityHeaders(t, code, indexAssetPath, resp.Header)

			expectRedirect := code == "electric" || code == "isport"
			if expectRedirect {
				if resp.StatusCode != http.StatusFound {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					t.Fatalf("%s: GET / returned HTTP %d, want 302 redirect", code, resp.StatusCode)
				}
				loc := resp.Header.Get("Location")
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") {
					t.Fatalf("%s: unsafe redirect Location %q", code, loc)
				}
				entryURI = loc
				redirectReq, reqErr := http.NewRequest(http.MethodGet, base+entryURI, nil)
				if reqErr != nil {
					t.Fatalf("%s: build redirect request %s: %v", code, entryURI, reqErr)
				}
				redirectAsset, _, resolveErr := service.(*WebTemplateService).resolveRequestAsset(redirectReq)
				if resolveErr != nil {
					t.Fatalf("%s: resolve redirect target %s: %v", code, entryURI, resolveErr)
				}
				resp, err = client.Get(base + entryURI)
				if err != nil {
					t.Fatalf("%s: GET redirected %s failed: %v", code, entryURI, err)
				}
				assertNoSyntheticWebSecurityHeaders(t, code, redirectAsset, resp.Header)
			}

			entryBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || len(entryBytes) == 0 {
				t.Fatalf("%s: entry %s returned HTTP %d (%d bytes), want 200 OK", code, entryURI, resp.StatusCode, len(entryBytes))
			}
			gotCT := strings.ToLower(resp.Header.Get("Content-Type"))
			if !strings.HasPrefix(gotCT, "text/html") {
				t.Fatalf("%s: entry %s Content-Type = %q, want text/html", code, entryURI, resp.Header.Get("Content-Type"))
			}
			entryHTML := string(entryBytes)
			for _, marker := range retiredMarkers {
				if strings.Contains(entryHTML, marker) {
					t.Fatalf("%s: entry HTML contains retired placeholder marker %q", code, marker)
				}
			}
		})
	}
}

func TestProductionWebTemplatesSubAssetsBlockedMetadataAndMultiProtocolCapture(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	client := webTemplateHTTPClient()

	startRealTemplate := func(t *testing.T, code string) (string, chan protocol.Event) {
		t.Helper()
		resolved, err := resolveWebTemplate(webTemplateTestRoot(), code)
		if err != nil {
			t.Fatal(err)
		}
		scheme := "https"
		if !resolved.Secure {
			scheme = "http"
		}
		svc, err := New(code, provider)
		if err != nil {
			t.Fatal(err)
		}
		port := freePort(t)
		events := make(chan protocol.Event, 32)
		target := protocol.PotTarget{
			ID:            "pot-prod-" + code,
			Service:       code,
			Port:          port,
			DesiredStatus: "running",
			Config:        map[string]any{"bind": "127.0.0.1"},
		}
		if err := svc.Start(context.Background(), target, func(ev protocol.Event) { events <- ev }); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Stop() })
		return scheme + "://127.0.0.1:" + strconv.Itoa(port), events
	}

	assertSubAsset := func(t *testing.T, base, uri, diskRelPath, wantCTPrefix string, minBytes int) {
		t.Helper()
		resp, err := client.Get(base + uri)
		if err != nil {
			t.Fatalf("GET %s failed: %v", uri, err)
		}
		got, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("read %s body: %v", uri, readErr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = HTTP %d, want 200", uri, resp.StatusCode)
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if !strings.HasPrefix(ct, wantCTPrefix) {
			t.Fatalf("GET %s Content-Type = %q, want prefix %q", uri, resp.Header.Get("Content-Type"), wantCTPrefix)
		}
		if len(got) < minBytes {
			t.Fatalf("GET %s length = %d, want >= %d", uri, len(got), minBytes)
		}
		diskPath := filepath.Join(webTemplateTestRoot(), filepath.FromSlash(diskRelPath))
		want, err := os.ReadFile(diskPath)
		if err != nil {
			t.Fatalf("read expected disk asset %s: %v", diskPath, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("GET %s bytes (%d) != disk %s (%d)", uri, len(got), diskRelPath, len(want))
		}
		assertNoSyntheticWebSecurityHeaders(t, diskRelPath, diskPath, resp.Header)
	}

	assert404 := func(t *testing.T, base string, paths ...string) {
		t.Helper()
		for _, p := range paths {
			resp, err := client.Get(base + p)
			if err != nil {
				t.Fatalf("GET %s failed: %v", p, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("GET %s = HTTP %d, want 404", p, resp.StatusCode)
			}
		}
	}

	waitCredential := func(t *testing.T, events chan protocol.Event, wantUser, wantPass string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case ev := <-events:
				if ev.EventType == "web.credential" {
					if ev.Payload["username"] != wantUser || ev.Payload["password"] != wantPass {
						t.Fatalf("web.credential payload = %#v, want (%q, %q)", ev.Payload, wantUser, wantPass)
					}
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for web.credential (%q, %q)", wantUser, wantPass)
			}
		}
	}

	drain := func(events chan protocol.Event) {
		for {
			select {
			case <-events:
			default:
				return
			}
		}
	}

	t.Run("ruoyi-subassets-xhr-and-form-login", func(t *testing.T) {
		base, events := startRealTemplate(t, "ruoyi")
		assertSubAsset(t, base, "/static/css/ry-ui.css", "ruoyi/root/static/css/ry-ui.css", "text/css", 1000)
		// Note: RuoYi's login-background.jpg is PNG data and favicon.ico is BMP data on disk; magic-byte detection serves exact binary MIME types.
		assertSubAsset(t, base, "/static/image/login-background.jpg", "ruoyi/root/static/image/login-background.jpg", "image/png", 10000)
		assertSubAsset(t, base, "/static/picture/captchaImage.jpg", "ruoyi/root/static/picture/captchaImage.jpg", "image/jpeg", 1000)
		assertSubAsset(t, base, "/static/js/login.js", "ruoyi/root/static/js/login.js", "application/javascript", 500)
		assertSubAsset(t, base, "/favicon.ico", "ruoyi/root/favicon.ico", "image/bmp", 100)
		assert404(t, base, "/index.html.req", "/index.html.res", "/meta.json", "/WEB-INF/", "/WEB-INF/web.xml", "/META-INF/MANIFEST.MF")

		// Production RuoYi XHR POST /login -> 200 OK JSON failure payload + web.credential
		drain(events)
		xhrData := url.Values{"username": {"admin"}, "password": {"admin123"}, "validateCode": {"ABCD"}, "rememberMe": {"false"}}
		xhrReq, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader(xhrData.Encode()))
		xhrReq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		xhrReq.Header.Set("X-Requested-With", "XMLHttpRequest")
		xhrReq.Header.Set("Accept", "*/*")
		resp, err := client.Do(xhrReq)
		if err != nil {
			t.Fatal(err)
		}
		xhrBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
			t.Fatalf("ruoyi XHR POST /login = %d CT=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(xhrBody))
		}
		var xhrJSON map[string]any
		if err := json.Unmarshal(xhrBody, &xhrJSON); err != nil || xhrJSON["code"] != float64(500) || xhrJSON["msg"] != "用户名或密码错误" {
			t.Fatalf("unexpected ruoyi XHR JSON: %s", string(xhrBody))
		}
		waitCredential(t, events, "admin", "admin123")

		// Standard browser <form method="post"> -> 200 OK authentic login page + web.credential
		drain(events)
		formData := url.Values{"username": {"ruoyi_operator"}, "password": {"RuoYi#2026"}}
		formReq, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader(formData.Encode()))
		formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		formReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		resp, err = client.Do(formReq)
		if err != nil {
			t.Fatal(err)
		}
		formBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		wantIndex, err := os.ReadFile(filepath.Join(webTemplateTestRoot(), "ruoyi", "root", "index.html"))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || !bytes.Equal(formBody, wantIndex) {
			t.Fatalf("standard form POST /login = %d (%d bytes), want authentic ruoyi index (%d bytes)", resp.StatusCode, len(formBody), len(wantIndex))
		}
		waitCredential(t, events, "ruoyi_operator", "RuoYi#2026")
	})

	t.Run("sangfor-vpn-query-subassets-and-blocked-metadata", func(t *testing.T) {
		base, _ := startRealTemplate(t, "sangfor-vpn")
		assertSubAsset(t, base, "/index.css?v=582537319", "sangfor-vpn/root/index_v=582537319.css", "text/css", 1000)
		assertSubAsset(t, base, "/jssdk/index.js?v=582537319", "sangfor-vpn/root/jssdk/index_v=582537319.js", "application/javascript", 100)
		assert404(t, base, "/index.html.req", "/index.html.res", "/meta.json", "/WEB-INF/web.xml")
	})

	t.Run("esxi-large-main-js-subasset", func(t *testing.T) {
		base, _ := startRealTemplate(t, "esxi")
		assertSubAsset(t, base, "/scripts/main.js", "esxi/root/scripts/main.js", "application/javascript", 4_800_000)
		assert404(t, base, "/index.html.req", "/index.html.res", "/meta.json", "/WEB-INF/")
	})

	t.Run("fw-360-png-magic-verify-html", func(t *testing.T) {
		base, _ := startRealTemplate(t, "fw-360")
		assertSubAsset(t, base, "/verify.html", "fw-360/root/verify.html", "image/png", 100)
		assertSubAsset(t, base, "/web/resources/favicon.ico", "fw-360/root/web/resources/favicon.ico", "image/x-icon", 100)
		assert404(t, base, "/verify.html.res", "/verify.html.req", "/meta.json", "/WEB-INF/")
	})

	t.Run("jspspy-index-jsp-html-mime", func(t *testing.T) {
		base, _ := startRealTemplate(t, "jspspy")
		assertSubAsset(t, base, "/index.jsp", "jspspy/root/index.jsp", "text/html", 1000)
		assert404(t, base, "/index.jsp.res", "/index.jsp.req", "/meta.json", "/WEB-INF/web.xml")
	})

	t.Run("routos-multipart-form-data-login", func(t *testing.T) {
		base, events := startRealTemplate(t, "routos")
		assert404(t, base, "/index.html.res", "/index.html.req", "/meta.json", "/WEB-INF/")
		drain(events)
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("username", "admin")
		_ = mw.WriteField("password", "MikroTik#RouterOS9")
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, base+"/login", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("routos multipart POST /login = HTTP %d, want 200", resp.StatusCode)
		}
		waitCredential(t, events, "admin", "MikroTik#RouterOS9")
	})

	t.Run("sangfor-fcg-and-router-ikuai-json-login", func(t *testing.T) {
		for _, tc := range []struct {
			code    string
			payload string
			user    string
			pass    string
		}{
			{"sangfor-fcg", `{"opr":"login","username":"fcg_secops","password":"Sangfor#Fcg2026"}`, "fcg_secops", "Sangfor#Fcg2026"},
			{"router-ikuai", `{"username":"ikuai_admin","passwd":"iKuai#Pass88","remember_password":"false"}`, "ikuai_admin", "iKuai#Pass88"},
		} {
			base, events := startRealTemplate(t, tc.code)
			drain(events)
			req, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader(tc.payload))
			req.Header.Set("Content-Type", "application/json;charset=UTF-8")
			req.Header.Set("Accept", "application/json, text/plain, */*")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s POST /login failed: %v", tc.code, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
				t.Fatalf("%s JSON POST /login = HTTP %d CT=%q body=%s", tc.code, resp.StatusCode, resp.Header.Get("Content-Type"), string(body))
			}
			waitCredential(t, events, tc.user, tc.pass)
		}
	})
}

func TestWebTemplateLiteralPercentQueryVariantsCaseFoldNestedIndexAndLegacyCharset(t *testing.T) {
	provider := newWebTemplateTestProvider(t)
	client := webTemplateHTTPClient()
	start := func(t *testing.T, code string) string {
		t.Helper()
		svc, err := New(code, provider)
		if err != nil {
			t.Fatal(err)
		}
		port := freePort(t)
		if err := svc.Start(context.Background(), protocol.PotTarget{ID: "pot-" + code, Service: code, Port: port, Config: map[string]any{"bind": "127.0.0.1"}}, func(protocol.Event) {}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Stop() })
		return "https://127.0.0.1:" + strconv.Itoa(port)
	}
	get := func(t *testing.T, base, uri string) (*http.Response, []byte) {
		t.Helper()
		resp, err := client.Get(base + uri)
		if err != nil {
			t.Fatalf("GET %s: %v", uri, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}
	expect := func(t *testing.T, base, uri, diskRel, wantCT string) {
		t.Helper()
		resp, body := get(t, base, uri)
		want, err := os.ReadFile(filepath.Join(webTemplateTestRoot(), filepath.FromSlash(diskRel)))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Fatalf("GET %s = HTTP %d (%d bytes), want 200 with %s (%d bytes)", uri, resp.StatusCode, len(body), diskRel, len(want))
		}
		if wantCT != "" && !strings.EqualFold(resp.Header.Get("Content-Type"), wantCT) {
			t.Fatalf("GET %s Content-Type = %q, want %q", uri, resp.Header.Get("Content-Type"), wantCT)
		}
	}

	t.Run("fw-topsec-literal-percent-directory", func(t *testing.T) {
		base := start(t, "fw-topsec")
		dir := "fw-topsec/root/TOPSEC%20TOS%20Web%20User%20Interface_files/"
		expect(t, base, "/TOPSEC%20TOS%20Web%20User%20Interface_files/aaa.png", dir+"aaa.png", "image/png")
		expect(t, base, "/TOPSEC%20TOS%20Web%20User%20Interface_files/exploerscss.js", dir+"exploerscss.js", "")
		expect(t, base, "/TOPSEC%20TOS%20Web%20User%20Interface_files/menu.js", dir+"menu.js", "")
		expect(t, base, "/TOPSEC%20TOS%20Web%20User%20Interface_files/mozilla.css", dir+"mozilla.css", "text/css; charset=gb18030")
		// Encoded separators, NUL bytes, and traversal never reach the file system.
		for _, uri := range []string{"/%2e%2e/%2e%2e/config.json", "/..%2f..%2fconfig.json", "/TOPSEC%20TOS%20Web%20User%20Interface_files%2faaa.png", "/index.html%00.png", "/TOPSEC%20TOS%20Web%20User%20Interface_files/..%5c..%5cconfig.json"} {
			if resp, _ := get(t, base, uri); resp.StatusCode != http.StatusNotFound {
				t.Fatalf("GET %s = HTTP %d, want 404", uri, resp.StatusCode)
			}
		}
	})

	t.Run("phpadmin-bracket-query-variants", func(t *testing.T) {
		base := start(t, "phpadmin")
		disk := "phpadmin/root/js/get_scripts.js.php？scripts%5B%5D=console.js&v=4.6.6"
		expect(t, base, "/js/get_scripts.js.php?scripts%5B%5D=console.js&v=4.6.6", disk, "")
		expect(t, base, "/js/get_scripts.js.php?scripts[]=console.js&v=4.6.6", disk, "")
	})

	t.Run("oa-esxi-case-insensitive-segments", func(t *testing.T) {
		base := start(t, "oa")
		expect(t, base, "/Main/images/ny/bg.gif", "oa/root/Main/Images/ny/bg.gif", "image/gif")
		expect(t, base, "/Main/Css/css.css", "oa/root/Main/Css/css.css", "text/css; charset=gb18030")
		esxi := start(t, "esxi")
		expect(t, esxi, "/images/virtualDiskPmem.png", "esxi/root/images/virtualDiskPMem.png", "image/png")
		// The directory scan reports the true on-disk casing on every file system.
		for candidate, want := range map[string]string{
			"Main/images/ny/bg.gif": "Main/Images/ny/bg.gif",
			"main/IMAGES/NY/BG.GIF": "Main/Images/ny/bg.gif",
		} {
			got, ok := resolveCaseInsensitive(filepath.Join(webTemplateTestRoot(), "oa", "root"), candidate)
			if !ok || got != want {
				t.Fatalf("resolveCaseInsensitive(%q) = %q, %v; want %q", candidate, got, ok, want)
			}
		}
		if got, ok := resolveCaseInsensitive(filepath.Join(webTemplateTestRoot(), "esxi", "root"), "images/virtualDiskPmem.png"); !ok || got != "images/virtualDiskPMem.png" {
			t.Fatalf("esxi case fold = %q, %v", got, ok)
		}
		if _, ok := resolveCaseInsensitive(filepath.Join(webTemplateTestRoot(), "oa", "root"), "Main/images/../../../config.json"); ok {
			t.Fatal("case fold must reject traversal segments")
		}
	})

	t.Run("jumpserver-nested-index-ancestor", func(t *testing.T) {
		base := start(t, "jumpserver")
		expect(t, base, "/jsi18n", "jumpserver/root/core/jsi18n", "")
		if got := indexAncestorDirs("core/auth/login/index.html"); strings.Join(got, ",") != "core/auth/login,core/auth,core" {
			t.Fatalf("indexAncestorDirs = %v", got)
		}
	})

	t.Run("router-h3c-tplink-gb18030", func(t *testing.T) {
		h3c := start(t, "router-h3c")
		expect(t, h3c, "/icg_helpScript.js", "router-h3c/root/icg_helpScript.js", "application/javascript; charset=gb18030")
		expect(t, h3c, "/index.css", "router-h3c/root/index.css", "text/css; charset=gb18030")
		tplink := start(t, "router-tplink")
		expect(t, tplink, "/locale/en_US/lan.js", "router-tplink/root/locale/en_US/lan.js", "application/javascript; charset=gb18030")
	})
}

func TestWebTemplateCaseFoldFixtureAndCharsetHelpers(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Static", "Images"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "WEB-INF"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "Static", "Images", "Logo.PNG"), []byte("\x89PNG\r\n\x1a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "WEB-INF", "web.xml"), []byte("<web-app/>"), 0o644)
	resolved, err := containedFile(root, "static/images/logo.png")
	if err != nil || !strings.EqualFold(filepath.Base(resolved), "Logo.PNG") {
		t.Fatalf("containedFile case fold = %q, %v", resolved, err)
	}
	if _, err := containedFile(root, "web-inf/web.xml"); err == nil {
		t.Fatal("case fold must not expose WEB-INF")
	}
	if _, err := containedFile(root, "../"+filepath.Base(root)+"/Static/Images/Logo.PNG"); err == nil {
		t.Fatal("containedFile must reject traversal")
	}

	gbk := []byte("body{font-family:\"\xcb\xce\xcc\xe5\"}") // "宋体" in GBK
	if got := applyLegacyCharset("text/css; charset=utf-8", gbk, true); got != "text/css; charset=gb18030" {
		t.Fatalf("GBK CSS charset = %q", got)
	}
	if got := applyLegacyCharset("text/css; charset=utf-8", []byte("body{font-family:\"宋体\"}"), true); got != "text/css; charset=utf-8" {
		t.Fatalf("UTF-8 CSS charset = %q", got)
	}
	// A multi-byte rune split by a partial sample must not be mistaken for GBK.
	split := []byte("var a='宋体'")
	if got := applyLegacyCharset("application/javascript; charset=utf-8", split[:len(split)-2], false); got != "application/javascript; charset=utf-8" {
		t.Fatalf("truncated UTF-8 sample charset = %q", got)
	}
	if got := applyLegacyCharset("image/png", gbk, true); got != "image/png" {
		t.Fatalf("binary content type changed: %q", got)
	}
	if variants := webQueryVariants("scripts[]=a.js&v=1"); len(variants) != 2 || variants[1] != "scripts%5B%5D=a.js&v=1" {
		t.Fatalf("webQueryVariants brackets = %v", variants)
	}
	if variants := webQueryVariants("scripts%5B%5D=a.js"); len(variants) != 2 || variants[1] != "scripts[]=a.js" {
		t.Fatalf("webQueryVariants decoded = %v", variants)
	}
	if variants := webQueryVariants("p=%2e%2e/%2e%2e/x"); len(variants) != 1 {
		t.Fatalf("webQueryVariants must drop traversal: %v", variants)
	}
	if got := webRequestPathVariants("/a b/c.png", "/a%20b/c.png"); len(got) != 2 || got[1] != "/a%20b/c.png" {
		t.Fatalf("webRequestPathVariants = %v", got)
	}
	for _, unsafe := range []string{"/a%2fb", "/a%5Cb", "/a%00b", "/../a"} {
		if got := webRequestPathVariants("/x", unsafe); len(got) != 1 {
			t.Fatalf("webRequestPathVariants accepted unsafe raw path %q", unsafe)
		}
	}
}

func TestWebTemplateDynamicWebBundleMountingAndSymlinkContainment(t *testing.T) {
	stateRoot := t.TempDir()
	bundlesRoot := filepath.Join(stateRoot, "web-bundles")
	bundleDir := filepath.Join(bundlesRoot, "deadbeef01")
	bundleContentDir := filepath.Join(bundleDir, "root")
	if err := os.MkdirAll(bundleContentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("host-secret"), 0o644)

	bundleHTML := `<!doctype html><html><head><title>Corp SSO</title></head><body><form method="post" action="/login"><input name="username"><input name="password" type="password"></form></body></html>`
	_ = os.WriteFile(filepath.Join(bundleContentDir, "index.html"), []byte(bundleHTML), 0o644)
	_ = os.WriteFile(filepath.Join(bundleContentDir, "index.html.res"), []byte(`{"status-code":200,"Server":"nginx/1.24.0","X-Powered-By":"Express"}`), 0o644)
	_ = os.WriteFile(filepath.Join(bundleContentDir, "favicon.ico"), []byte("hello"), 0o644)

	tlsProv, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	provider := webTemplateTestProvider{TLSProvider: tlsProv, root: webTemplateTestRoot(), bundleRoot: bundlesRoot}

	// 1. Reject outside path and symlink escape!
	for _, badDir := range []string{
		outsideDir,
		bundlesRoot, // must be a child bundle directory, not the root itself
		"relative/bundle",
	} {
		svc, _ := New("web-template", provider)
		if err := svc.Start(t.Context(), protocol.PotTarget{
			ID: "bad-bundle", Service: "web-template", Port: freePort(t),
			Config: map[string]any{"bind": "127.0.0.1", "web_bundle_dir": badDir},
		}, func(protocol.Event) {}); err == nil {
			_ = svc.Stop()
			t.Fatalf("expected Start to reject unsafe web_bundle_dir %q", badDir)
		}
	}

	escapeLink := filepath.Join(bundlesRoot, "symlink-escape")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	_ = os.WriteFile(filepath.Join(outsideDir, "index.html"), []byte("escaped"), 0o644)
	svcEsc, _ := New("web-template", provider)
	if err := svcEsc.Start(t.Context(), protocol.PotTarget{
		ID: "sym-bundle", Service: "web-template", Port: freePort(t),
		Config: map[string]any{"bind": "127.0.0.1", "web_bundle_dir": escapeLink},
	}, func(protocol.Event) {}); err == nil {
		_ = svcEsc.Stop()
		t.Fatal("expected Start to reject symlinked web_bundle_dir escaping bundles root")
	}

	// 2. Valid WebBundle mounts cleanly via "web-template", strips X-Powered-By, captures credentials, and attaches FaviconMMH3!
	port := freePort(t)
	events := make(chan protocol.Event, 16)
	svc, err := New("web-template", provider)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(t.Context(), protocol.PotTarget{
		ID: "good-bundle", Service: "web-template", Port: port,
		Config: map[string]any{
			"bind":              "127.0.0.1",
			"web_bundle_dir":    bundleDir,
			"web_bundle_sha256": "deadbeef01",
		},
	}, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatalf("valid WebBundle Start failed: %v", err)
	}
	defer svc.Stop()

	client := webTemplateHTTPClient()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotBody) != bundleHTML {
		t.Fatalf("GET / = %d %q", resp.StatusCode, string(gotBody))
	}
	if resp.Header.Get("X-Powered-By") != "" {
		t.Fatalf("WebBundle leaked X-Powered-By header: %q", resp.Header.Get("X-Powered-By"))
	}
	reqEv := waitType(t, events, "web.request")
	if reqEv.Payload["template_source"] != "web_bundle" || reqEv.Payload["web_bundle_sha256"] != "deadbeef01" {
		t.Fatalf("unexpected WebBundle event metadata: %#v", reqEv.Payload)
	}
	ca, ok := protocol.ReadClientAssessment(reqEv.Payload)
	if !ok || ca.FaviconMMH3 == 0 {
		t.Fatalf("expected non-zero FaviconMMH3 from WebBundle favicon.ico, got %+v", ca)
	}

	// 3. Also verify webclone CAS .tar.zst unpacked layout: config.json + <svc>/root/index.html!
	keyedBundle := filepath.Join(bundlesRoot, "cafebabe02")
	keyedRoot := filepath.Join(keyedBundle, "corp-vpn", "root")
	if err := os.MkdirAll(keyedRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(keyedBundle, "config.json"), []byte(`{"corp-vpn":{"https":false,"root":"root","index":"login.html"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(keyedRoot, "login.html"), []byte(`<!doctype html><title>VPN Cloned</title><h1>VPN</h1>`), 0o644)
	svcKeyed, _ := New("web-template", provider)
	keyedPort := freePort(t)
	if err := svcKeyed.Start(t.Context(), protocol.PotTarget{
		ID: "keyed-bundle", Service: "web-template", Port: keyedPort,
		Config: map[string]any{"bind": "127.0.0.1", "web_bundle_dir": keyedBundle, "web_bundle_sha256": "cafebabe02"},
	}, func(protocol.Event) {}); err != nil {
		t.Fatalf("keyed WebBundle Start failed: %v", err)
	}
	defer svcKeyed.Stop()
	kResp, err := client.Get("http://127.0.0.1:" + strconv.Itoa(keyedPort) + "/")
	if err != nil {
		t.Fatal(err)
	}
	kBody, _ := io.ReadAll(kResp.Body)
	_ = kResp.Body.Close()
	if kResp.StatusCode != http.StatusOK || !strings.Contains(string(kBody), "VPN Cloned") {
		t.Fatalf("keyed WebBundle GET / = %d %q", kResp.StatusCode, string(kBody))
	}

	// 4. Regression check: StateDirProvider must restrict web_bundle_dir to <stateDir>/web-bundles
	//    and reject sibling state paths such as <stateDir>/pki.
	stateOnlyDir := t.TempDir()
	pkiDir := filepath.Join(stateOnlyDir, "pki")
	if err := os.MkdirAll(pkiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pkiDir, "index.html"), []byte("pki-leak"), 0o644)
	_ = os.WriteFile(filepath.Join(pkiDir, "ca.key"), []byte("private-ca-key"), 0o600)

	stateBundleDir := filepath.Join(stateOnlyDir, "web-bundles", "safe01")
	if err := os.MkdirAll(filepath.Join(stateBundleDir, "root"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(stateBundleDir, "root", "index.html"), []byte("safe-state-bundle"), 0o644)

	stateProv := stateDirOnlyTestProvider{TLSProvider: tlsProv, stateDir: stateOnlyDir}
	svcPKI, _ := New("web-template", stateProv)
	if err := svcPKI.Start(t.Context(), protocol.PotTarget{
		ID: "pki-escape", Service: "web-template", Port: freePort(t),
		Config: map[string]any{"bind": "127.0.0.1", "web_bundle_dir": pkiDir},
	}, func(protocol.Event) {}); err == nil {
		_ = svcPKI.Stop()
		t.Fatal("StateDirProvider allowed web_bundle_dir pointing to <stateDir>/pki")
	}

	svcSafe, _ := New("web-template", stateProv)
	safePort := freePort(t)
	if err := svcSafe.Start(t.Context(), protocol.PotTarget{
		ID: "state-bundle", Service: "web-template", Port: safePort,
		Config: map[string]any{"bind": "127.0.0.1", "web_bundle_dir": stateBundleDir},
	}, func(protocol.Event) {}); err != nil {
		t.Fatalf("StateDirProvider rejected valid <stateDir>/web-bundles subdir: %v", err)
	}
	defer svcSafe.Stop()
	sResp, err := client.Get("http://127.0.0.1:" + strconv.Itoa(safePort) + "/")
	if err != nil {
		t.Fatal(err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK || string(sBody) != "safe-state-bundle" {
		t.Fatalf("StateDirProvider bundle GET / = %d %q", sResp.StatusCode, string(sBody))
	}
}

type stateDirOnlyTestProvider struct {
	TLSProvider
	stateDir string
}

func (p stateDirOnlyTestProvider) StateDir() string { return p.stateDir }

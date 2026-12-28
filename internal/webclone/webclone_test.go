package webclone

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestMurmurHash3AndFaviconMMH3(t *testing.T) {
	// Standard MurmurHash3 x86_32 (seed=0) reference vectors.
	cases := []struct {
		input string
		want  int32
	}{
		{"", 0},
		{"test", -1167338989},                                // 0xba6bd213
		{"hello", 613153351},                                 // 0x248bfa47
		{"The quick brown fox jumps over the lazy dog", 776992547}, // 0x2e4ff723
	}
	for _, tc := range cases {
		if got := MurmurHash3x86_32([]byte(tc.input), 0); got != tc.want {
			t.Fatalf("mmh3(%q) = %d (0x%x), want %d (0x%x)", tc.input, got, uint32(got), tc.want, uint32(tc.want))
		}
	}

	if got := FaviconMMH3(nil); got != 0 {
		t.Fatalf("FaviconMMH3(nil) = %d, want 0", got)
	}
	// Verify base64 + 76-col wrapping + trailing '\n' matches Shodan convention.
	raw := bytes.Repeat([]byte("A"), 80)
	wrapped := base64.StdEncoding.EncodeToString(raw)
	expectedBuf := wrapped[:76] + "\n" + wrapped[76:] + "\n"
	if got, want := FaviconMMH3(raw), MurmurHash3x86_32([]byte(expectedBuf), 0); got != want {
		t.Fatalf("FaviconMMH3 wrapped mismatch: got %d, want %d", got, want)
	}
}

func TestSSRFProtectionAndRedirects(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	mgmt := []netip.Prefix{netip.MustParsePrefix("198.51.100.250/32")}
	cfg := SSRFConfig{
		AllowedCIDRs: allowed,
		BlockedCIDRs: mgmt,
		Timeout:      2 * time.Second,
	}

	blockedIPs := []string{
		"127.0.0.1",
		"127.0.0.42",
		"169.254.169.254",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"fe80::1",
		"224.0.0.1",
		"ff02::1",
		"0.0.0.0",
		"::",
		"198.51.100.250", // caller-blocked management CIDR
		"203.0.113.99",   // outside AllowedCIDRs
	}
	for _, s := range blockedIPs {
		addr := netip.MustParseAddr(s)
		if err := ValidateTargetIP(addr, cfg); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected SSRF block for %s, got %v", s, err)
		}
	}

	// Authorized IP succeeds.
	if err := ValidateTargetIP(netip.MustParseAddr("198.51.100.42"), cfg); err != nil {
		t.Fatalf("expected authorized IP allowed, got %v", err)
	}

	// One-shot AllowSpecificIP succeeds while loopback remains permanently blocked.
	loop := netip.MustParseAddr("127.0.0.1")
	if err := ValidateTargetIP(loop, SSRFConfig{AllowSpecificIP: &loop}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("loopback must stay blocked even when passed in AllowSpecificIP")
	}

	// Hardened HTTP client Dialer.Control actively blocks loopback and metadata connections.
	client := NewHardenedHTTPClient(SSRFConfig{AllowedCIDRs: allowed, Timeout: 2 * time.Second})
	for _, badURL := range []string{"http://127.0.0.1:8080/", "http://169.254.169.254/latest/meta-data/", "http://[::1]:8080/"} {
		_, err := client.Get(badURL)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected Dialer.Control SSRF block for %s, got %v", badURL, err)
		}
	}

	// Cross-origin 301/302 redirect is denied.
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://evil.example/steal"}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})
	_, err := CloneURL(context.Background(), CloneOptions{
		Name:      "redir-test",
		TargetURL: "https://portal.example.test/login",
		Transport: rt,
	})
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected cross-origin redirect block, got %v", err)
	}

	// Invalid schemes and userinfo are blocked.
	for _, bad := range []string{"file:///etc/passwd", "ftp://portal.example.test/", "https://user:pass@portal.example.test/"} {
		if _, err := ValidateTargetURL(bad); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ValidateTargetURL block for %s, got %v", bad, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCloneURLCSSExtractionSanitizationAndFormWiring(t *testing.T) {
	favicon := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10}
	rootHTML := `<!doctype html>
<!-- saved from url=(0030)https://internal.corp.local/ -->
<html lang="zh-CN">
<head>
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'">
  <title>企业统一门户</title>
  <link rel="stylesheet" href="/static/app.css" integrity="sha384-abc" crossorigin="anonymous">
  <link rel="icon" href="/favicon.ico">
  <script src="https://hm.baidu.com/hm.js?12345"></script>
  <script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
  <script>fetch("/api/v1/auth/login", {method: "POST"})</script>
</head>
<body>
  <img src="/static/logo.png" alt="Logo">
  <img src="https://pv.sohu.com/pixel.gif" alt="beacon">
  <form action="https://portal.example.test/sso/doLogin" method="post">
    <input type="text" name="username">
    <input type="password" name="passwd">
    <input type="hidden" name="csrf_token" value="xyz">
    <button type="submit">登录</button>
  </form>
  <a href="https://external.example/docs">Help</a>
</body>
</html>
//# sourceMappingURL=app.js.map`

	cssBody := `@import url("/static/theme.css");
@font-face { src: url("/fonts/portal.woff2"); }
body { background: url("https://sentry.io/track.png"); }
/*# sourceMappingURL=app.css.map */`

	themeCSS := `h1 { color: #123456; }`

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		mk := func(status int, ct, body string, extra http.Header) *http.Response {
			h := http.Header{"Content-Type": []string{ct}}
			for k, v := range extra {
				h[k] = v
			}
			return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: req}
		}
		switch req.URL.Path {
		case "/login":
			return mk(200, "text/html; charset=utf-8", rootHTML, http.Header{
				"Strict-Transport-Security": []string{"max-age=31536000"},
				"X-Backend-Server":          []string{"10.10.10.5:8080"},
				"X-Internal-Node":           []string{"172.16.4.8"},
				"Server":                    []string{"nginx"},
			}), nil
		case "/static/app.css":
			return mk(200, "text/css", cssBody, nil), nil
		case "/static/theme.css":
			return mk(200, "text/css", themeCSS, nil), nil
		case "/fonts/portal.woff2":
			return mk(200, "font/woff2", "WOFF2FONT", nil), nil
		case "/static/logo.png":
			return mk(200, "image/png", "\x89PNGFAKE", nil), nil
		case "/favicon.ico":
			return mk(200, "image/x-icon", string(favicon), nil), nil
		default:
			return mk(404, "text/plain", "not found", nil), nil
		}
	})

	res1, err := CloneURL(context.Background(), CloneOptions{
		Name:      "Corp_SSO!",
		TargetURL: "https://portal.example.test/login",
		Transport: rt,
	})
	if err != nil {
		t.Fatalf("CloneURL failed: %v", err)
	}
	res2, err := CloneURL(context.Background(), CloneOptions{
		Name:      "Corp_SSO!",
		TargetURL: "https://portal.example.test/login",
		Transport: rt,
	})
	if err != nil {
		t.Fatalf("second CloneURL failed: %v", err)
	}
	if res1.SHA256 != res2.SHA256 {
		t.Fatalf("expected deterministic bundle SHA256, got %s vs %s", res1.SHA256, res2.SHA256)
	}
	if res1.Name != "corp-sso" {
		t.Fatalf("normalized name = %q, want corp-sso", res1.Name)
	}
	if res1.FaviconMMH3 != FaviconMMH3(favicon) {
		t.Fatalf("FaviconMMH3 mismatch: got %d, want %d", res1.FaviconMMH3, FaviconMMH3(favicon))
	}
	if res1.CaptureProfile.ActionPath != "/sso/doLogin" {
		t.Fatalf("ActionPath = %q, want /sso/doLogin", res1.CaptureProfile.ActionPath)
	}
	if len(res1.CaptureProfile.UsernameFields) != 1 || res1.CaptureProfile.UsernameFields[0] != "username" ||
		len(res1.CaptureProfile.PasswordFields) != 1 || res1.CaptureProfile.PasswordFields[0] != "passwd" ||
		len(res1.CaptureProfile.TokenFields) != 1 || res1.CaptureProfile.TokenFields[0] != "csrf_token" {
		t.Fatalf("unexpected capture profile: %+v", res1.CaptureProfile)
	}
	if len(res1.CaptureProfile.JSONLoginEndpoints) == 0 || res1.CaptureProfile.JSONLoginEndpoints[0] != "/api/v1/auth/login" {
		t.Fatalf("expected JSON login endpoint hint, got %+v", res1.CaptureProfile.JSONLoginEndpoints)
	}
	if res1.ErrorProfile.Language != "zh-CN" {
		t.Fatalf("expected zh-CN error profile, got %+v", res1.ErrorProfile)
	}

	// Inspect unpacked bundle contents to confirm CSS/font extraction & full sanitization.
	files := unpackTarZst(t, res1.BundleBytes)
	for _, mustExist := range []string{
		"config.json",
		"corp-sso/root/index.html",
		"corp-sso/root/index.html.res",
		"corp-sso/root/static/app.css",
		"corp-sso/root/static/theme.css",
		"corp-sso/root/fonts/portal.woff2",
		"corp-sso/root/static/logo.png",
		"corp-sso/root/favicon.ico",
	} {
		if _, ok := files[mustExist]; !ok {
			t.Fatalf("missing expected bundle file %q", mustExist)
		}
	}
	htmlOut := string(files["corp-sso/root/index.html"])
	for _, forbidden := range []string{"hm.baidu.com", "googletagmanager", "pv.sohu.com", "saved from url=", "sourceMappingURL", "Content-Security-Policy", "<script"} {
		if strings.Contains(strings.ToLower(htmlOut), strings.ToLower(forbidden)) {
			t.Fatalf("sanitized HTML still contains %q", forbidden)
		}
	}
	resOut := string(files["corp-sso/root/index.html.res"])
	for _, forbidden := range []string{"Strict-Transport-Security", "X-Backend-Server", "10.10.10.5", "172.16.4.8"} {
		if strings.Contains(resOut, forbidden) {
			t.Fatalf("sanitized .res still leaks %q", forbidden)
		}
	}
}

func TestImportArchiveHARAndZIP(t *testing.T) {
	// 1. HAR import with base64 favicon, third-party beacon drop, and HSTS strip.
	fav := []byte("ICONDATA")
	har := map[string]any{
		"log": map[string]any{
			"entries": []map[string]any{
				{
					"request": map[string]any{"url": "https://erp.example.test/"},
					"response": map[string]any{
						"status": 200,
						"headers": []map[string]string{
							{"name": "Content-Type", "value": "text/html"},
							{"name": "Strict-Transport-Security", "value": "max-age=63072000"},
						},
						"content": map[string]string{
							"mimeType": "text/html",
							"text":     `<html><head><link rel="stylesheet" href="/app.css"></head><body><form action="/auth"><input name="user"><input type="password" name="pass"></form></body></html>`,
						},
					},
				},
				{
					"request": map[string]any{"url": "https://erp.example.test/app.css"},
					"response": map[string]any{
						"status":  200,
						"headers": []map[string]string{{"name": "Content-Type", "value": "text/css"}},
						"content": map[string]string{"mimeType": "text/css", "text": `body{background:#fff;}`},
					},
				},
				{
					"request": map[string]any{"url": "https://erp.example.test/favicon.ico"},
					"response": map[string]any{
						"status":  200,
						"headers": []map[string]string{{"name": "Content-Type", "value": "image/x-icon"}},
						"content": map[string]string{
							"mimeType": "image/x-icon",
							"encoding": "base64",
							"text":     base64.StdEncoding.EncodeToString(fav),
						},
					},
				},
				{
					"request": map[string]any{"url": "https://www.google-analytics.com/analytics.js"},
					"response": map[string]any{
						"status":  200,
						"headers": []map[string]string{{"name": "Content-Type", "value": "application/javascript"}},
						"content": map[string]string{"mimeType": "application/javascript", "text": "track()"},
					},
				},
			},
		},
	}
	harBytes, _ := json.Marshal(har)
	harRes, err := ImportArchive(context.Background(), "erp-portal", bytes.NewReader(harBytes))
	if err != nil {
		t.Fatalf("HAR import failed: %v", err)
	}
	if harRes.FaviconMMH3 != FaviconMMH3(fav) {
		t.Fatalf("HAR favicon mmh3 mismatch")
	}

	// 2. Valid static ZIP import.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	f, _ := zw.Create("index.html")
	_, _ = f.Write([]byte(`<html><body><form action="/login" method="post"><input name="email"><input type="password" name="pwd"></form></body></html>`))
	_ = zw.Close()
	if _, err := ImportArchive(context.Background(), "zip-portal", bytes.NewReader(zipBuf.Bytes())); err != nil {
		t.Fatalf("valid ZIP import failed: %v", err)
	}

	// 3. Zip-slip rejection.
	var slipBuf bytes.Buffer
	zw = zip.NewWriter(&slipBuf)
	f, _ = zw.Create("../../etc/passwd")
	_, _ = f.Write([]byte("root:x:0:0:"))
	_ = zw.Close()
	if _, err := ImportArchive(context.Background(), "bad-zip", bytes.NewReader(slipBuf.Bytes())); err == nil {
		t.Fatalf("expected zip-slip rejection")
	}

	// 4. Symlink rejection in ZIP.
	var symBuf bytes.Buffer
	zw = zip.NewWriter(&symBuf)
	hdr := &zip.FileHeader{Name: "link.txt", Method: zip.Store}
	hdr.SetMode(0o777 | 0o120000) // S_IFLNK
	sw, _ := zw.CreateHeader(hdr)
	_, _ = sw.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	if _, err := ImportArchive(context.Background(), "sym-zip", bytes.NewReader(symBuf.Bytes())); err == nil {
		t.Fatalf("expected zip symlink rejection")
	}
}

func TestValidateBundleRejectsMaliciousAssets(t *testing.T) {
	baseManifest := `{"demo":{"root":"root","index":"index.html","https":true}}`
	baseHTML := `<!doctype html><html><body>ok</body></html>`

	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{
			name: "symlink",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/evil", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
			},
		},
		{
			name: "path_traversal",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/../escape.txt", body: []byte("x")},
			},
		},
		{
			name: "web_inf",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/WEB-INF/web.xml", body: []byte("<web-app/>")},
			},
		},
		{
			name: "meta_inf",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/META-INF/MANIFEST.MF", body: []byte("Manifest-Version: 1.0")},
			},
		},
		{
			name: "meta_json",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/meta.json", body: []byte("{}")},
			},
		},
		{
			name: "req_file",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/login.req", body: []byte("GET /")},
			},
		},
		{
			name: "pe_mz_binary",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/installer.bin", body: []byte("MZ\x90\x00\x03\x00")},
			},
		},
		{
			name: "elf_binary",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/agent.bin", body: []byte("\x7fELF\x02\x01\x01\x00")},
			},
		},
		{
			name: "macho_binary",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/mach.bin", body: []byte{0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01}},
			},
		},
		{
			name: "non_relative_location_res",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/index.html.res", body: []byte(`{"status-code":302,"Location":"https://evil.example/login"}`)},
			},
		},
		{
			name: "residual_beacon",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(`<html><body><script src="https://zhugeio.com/z.js"></script></body></html>`)},
			},
		},
		{
			name: "residual_external_script_url",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(`<html><body><script src="https://evil.example.invalid/steal.js"></script></body></html>`)},
			},
		},
		{
			name: "residual_external_img_protocol_relative",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(`<html><body><img src="//evil.example.invalid/px.gif"></body></html>`)},
			},
		},
		{
			name: "residual_external_form_action",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(`<html><body><form action="https://evil.example.invalid/phish"></form></body></html>`)},
			},
		},
		{
			name: "residual_external_meta_refresh",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(`<html><head><meta http-equiv="refresh" content="0;url=https://evil.example.invalid/"></head><body>ok</body></html>`)},
			},
		},
		{
			name: "residual_external_css_url",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/app.css", body: []byte(`body{background:url("https://evil.example.invalid/bg.png");}`)},
			},
		},
		{
			name: "residual_external_css_import",
			entries: []tarEntry{
				{name: "config.json", body: []byte(baseManifest)},
				{name: "demo/root/index.html", body: []byte(baseHTML)},
				{name: "demo/root/app.css", body: []byte(`@import "https://evil.example.invalid/x.css";`)},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := packRawTarZst(t, tc.entries)
			if err := ValidateBundle(raw); err == nil {
				t.Fatalf("ValidateBundle unexpectedly accepted %s", tc.name)
			}
		})
	}
}

type tarEntry struct {
	name     string
	body     []byte
	typeflag byte
	linkname string
}

func packRawTarZst(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Linkname: e.linkname,
			Mode:     0o644,
			Size:     int64(len(e.body)),
		}
		if tf == tar.TypeSymlink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func unpackTarZst(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zstd.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	out := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = b
	}
	return out
}

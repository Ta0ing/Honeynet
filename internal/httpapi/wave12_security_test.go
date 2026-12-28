package httpapi

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/webclone"
	"github.com/klauspost/compress/zstd"
)

func assertSandboxedPreviewHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "sandbox allow-scripts allow-forms") {
		t.Fatalf("%s CSP missing sandbox directive: %q", label, csp)
	}
	if strings.Contains(csp, "allow-same-origin") {
		t.Fatalf("%s CSP must not include allow-same-origin: %q", label, csp)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("%s X-Content-Type-Options = %q, want nosniff", label, got)
	}
	if got := h.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("%s Access-Control-Allow-Origin = %q, want empty (no wildcard)", label, got)
	}
	if got := h.Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("%s X-Frame-Options = %q, want SAMEORIGIN", label, got)
	}
}

func TestWave12SecurityPreviewHeadersAndBundleLimits(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api, _ := newAuthedConsoleTestEnv(t)
	if err := store.MigrateAndSeed(api.db, config.Config{AdminUsername: "admin", AdminPassword: "TestPassword123!"}); err != nil {
		t.Fatal(err)
	}
	router := api.consoleRouter()

	// 1. Direct helper header checks (even overriding pre-set ACAO:* and missing nosniff).
	h1 := http.Header{"Access-Control-Allow-Origin": []string{"*"}}
	applyPreviewSiteHeaders(h1)
	assertSandboxedPreviewHeaders(t, "applyPreviewSiteHeaders", h1)

	h2 := http.Header{"Access-Control-Allow-Origin": []string{"*"}}
	applyWebBundlePreviewHeaders(h2)
	assertSandboxedPreviewHeaders(t, "applyWebBundlePreviewHeaders", h2)

	// 2. End-to-end HTTP preview responses for built-in portal and WebBundle.
	potTicket := api.mintPotPreviewTicket("http", time.Now())
	potRec := httptest.NewRecorder()
	router.ServeHTTP(potRec, httptest.NewRequest(http.MethodGet, "/api/v1/pot-services/http/preview-site/"+potTicket+"/index.html", nil))
	if potRec.Code != http.StatusOK {
		t.Fatalf("pot preview GET = %d: %s", potRec.Code, potRec.Body.String())
	}
	assertSandboxedPreviewHeaders(t, "pot preview GET", potRec.Header())

	bundleBytes, sha, err := webclone.PackBundle("sec-demo", "index.html", map[string][]byte{
		"index.html": []byte(`<!doctype html><html><body><form action="/login" method="post"><input name="u"></form></body></html>`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.writeWebBundleBlob(sha, bundleBytes); err != nil {
		t.Fatal(err)
	}
	bundle := store.WebBundle{
		Base:      store.NewBase(),
		SHA256:    sha,
		Name:      "sec-demo",
		SourceURL: "archive:zip",
		Revision:  1,
	}
	if err := api.db.Create(&bundle).Error; err != nil {
		t.Fatal(err)
	}
	wbTicket, _ := api.mintWebBundlePreviewTicket(bundle.ID, time.Now())
	wbRec := httptest.NewRecorder()
	router.ServeHTTP(wbRec, httptest.NewRequest(http.MethodGet, "/api/v1/web-bundles/preview/"+wbTicket+"/", nil))
	if wbRec.Code != http.StatusOK {
		t.Fatalf("web bundle preview GET = %d: %s", wbRec.Code, wbRec.Body.String())
	}
	assertSandboxedPreviewHeaders(t, "web bundle preview GET", wbRec.Header())
	// Opaque-origin CORS applies only after ticket verification.
	wbNullReq := httptest.NewRequest(http.MethodGet, "/api/v1/web-bundles/preview/"+wbTicket+"/", nil)
	wbNullReq.Header.Set("Origin", "null")
	wbNullRec := httptest.NewRecorder()
	router.ServeHTTP(wbNullRec, wbNullReq)
	if wbNullRec.Code != http.StatusOK || wbNullRec.Header().Get("Access-Control-Allow-Origin") != "null" || wbNullRec.Header().Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(wbNullRec.Header().Get("Vary"), "Origin") {
		t.Fatalf("web bundle Origin: null GET = %d headers=%v", wbNullRec.Code, wbNullRec.Header())
	}
	wbEvilReq := httptest.NewRequest(http.MethodGet, "/api/v1/web-bundles/preview/"+wbTicket+"/", nil)
	wbEvilReq.Header.Set("Origin", "https://evil.example")
	wbEvilRec := httptest.NewRecorder()
	router.ServeHTTP(wbEvilRec, wbEvilReq)
	if wbEvilRec.Code != http.StatusOK || wbEvilRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("web bundle evil Origin GET = %d headers=%v", wbEvilRec.Code, wbEvilRec.Header())
	}
	wbPreReq := httptest.NewRequest(http.MethodOptions, "/api/v1/web-bundles/preview/"+wbTicket+"/", nil)
	wbPreReq.Header.Set("Origin", "null")
	wbPreReq.Header.Set("Access-Control-Request-Headers", "x-requested-with")
	wbPreRec := httptest.NewRecorder()
	router.ServeHTTP(wbPreRec, wbPreReq)
	if wbPreRec.Code != http.StatusNoContent || wbPreRec.Header().Get("Access-Control-Allow-Origin") != "null" || wbPreRec.Header().Get("Access-Control-Allow-Headers") != "x-requested-with" || wbPreRec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("web bundle Origin: null OPTIONS = %d headers=%v", wbPreRec.Code, wbPreRec.Header())
	}
	wbLongPreReq := httptest.NewRequest(http.MethodOptions, "/api/v1/web-bundles/preview/"+wbTicket+"/", nil)
	wbLongPreReq.Header.Set("Origin", "null")
	wbLongPreReq.Header.Set("Access-Control-Request-Headers", strings.Repeat("x", 1025))
	wbLongPreRec := httptest.NewRecorder()
	router.ServeHTTP(wbLongPreRec, wbLongPreReq)
	if wbLongPreRec.Code != http.StatusNoContent || wbLongPreRec.Header().Get("Access-Control-Allow-Headers") != "" {
		t.Fatalf("web bundle oversized ACRH OPTIONS = %d headers=%v", wbLongPreRec.Code, wbLongPreRec.Header())
	}
	wbBadReq := httptest.NewRequest(http.MethodOptions, "/api/v1/web-bundles/preview/bad.1."+strings.Repeat("0", 32)+"/", nil)
	wbBadReq.Header.Set("Origin", "null")
	wbBadRec := httptest.NewRecorder()
	router.ServeHTTP(wbBadRec, wbBadReq)
	if wbBadRec.Code != http.StatusForbidden || wbBadRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("web bundle forged OPTIONS = %d headers=%v", wbBadRec.Code, wbBadRec.Header())
	}

	// 3. readWebBundleEntries rejects tar entry-count bombs (counting directories).
	var bombBuf bytes.Buffer
	zw, err := zstd.NewWriter(&bombBuf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	manifest, _ := json.Marshal(map[string]map[string]string{"demo": {"root": "root", "index": "index.html"}})
	_ = tw.WriteHeader(&tar.Header{Name: "config.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(manifest))})
	_, _ = tw.Write(manifest)
	for i := 0; i < webclone.MaxArchiveEntries+1; i++ {
		_ = tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("demo/root/d-%d/", i), Typeflag: tar.TypeDir, Mode: 0o755})
	}
	_ = tw.Close()
	_ = zw.Close()
	if _, _, _, err := readWebBundleEntries(bombBuf.Bytes()); err == nil || !strings.Contains(err.Error(), "max entry count") {
		t.Fatalf("expected readWebBundleEntries entry-count rejection, got %v", err)
	}

	// 4. readWebBundleEntries enforces bounded zstd decoder memory (16 MiB) by rejecting a 32 MiB window frame.
	// RFC 8878 frame: magic(28 b5 2f fd) + FHD(00: non-single-segment) + WD(78: 1<<(10+15)=32 MiB) + empty last raw block(01 00 00).
	oversizedWindowFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x78, 0x01, 0x00, 0x00}
	if _, _, _, err := readWebBundleEntries(oversizedWindowFrame); !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Fatalf("expected ErrWindowSizeExceeded from readWebBundleEntries for 32 MiB zstd window, got %v", err)
	}
}

func TestWave12SecurityRemovingLastEnabledAdminFailsClosed(t *testing.T) {
	db := authTestDB(t)
	api := &API{db: db}
	admin := store.User{Base: store.NewBase(), Username: "admin1", PasswordHash: "unused", Role: "admin", Enabled: true, TokenVersion: 1}
	second := store.User{Base: store.NewBase(), Username: "admin2", PasswordHash: "unused", Role: "admin", Enabled: true, TokenVersion: 1}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	// Sanity: with DB healthy and two admins, removing one is allowed.
	if api.removingLastEnabledAdmin(admin, "viewer", true) {
		t.Fatal("expected demoting one of two enabled admins to be allowed")
	}

	// Nil API / nil DB fails closed.
	var nilAPI *API
	if !nilAPI.removingLastEnabledAdmin(admin, "viewer", true) {
		t.Fatal("nil API must fail closed")
	}
	if !(&API{}).removingLastEnabledAdmin(admin, "admin", false) {
		t.Fatal("nil DB must fail closed")
	}

	// Closed DB (Count returns error) MUST fail closed and block removal/disable.
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if !api.removingLastEnabledAdmin(admin, "viewer", true) {
		t.Fatal("removingLastEnabledAdmin must fail closed on DB count error (role demotion)")
	}
	if !api.removingLastEnabledAdmin(admin, "", false) {
		t.Fatal("removingLastEnabledAdmin must fail closed on DB count error (delete/disable)")
	}
	// Non-admin or no-op changes still return false immediately without blocking.
	if api.removingLastEnabledAdmin(admin, "admin", true) {
		t.Fatal("no-op enabled admin update should not be blocked")
	}
}

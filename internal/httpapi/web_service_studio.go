package httpapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/webtemplate"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

const (
	potPreviewTicketTTL = 10 * time.Minute

	studioPreviewSiteCSP = "sandbox allow-scripts allow-forms; default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; font-src 'self' data:; frame-src 'self'; frame-ancestors 'self'; form-action 'self'; object-src 'none'"

	studioUnmatchedMutationJSON = `{"code":500,"status":false,"success":false,"msg":"用户名或密码错误","message":"Invalid username or password"}`

	studioAuthNoticeMarker = "<!--HONEYNET_AUTH_NOTICE-->"
	studioAuthNoticeZH     = `<div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">账号或密码错误，请核对后重新输入。</div>`
	studioAuthNoticeEN     = `<div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">Invalid username or password. Please try again.</div>`
)

type studioManifestEntry struct {
	Addr  string          `json:"addr"`
	HTTPS json.RawMessage `json:"https"`
	Index string          `json:"index"`
	Root  string          `json:"root"`
}

type studioPreviewRoute struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
}

func (a *API) mintPotPreviewTicket(code string, now time.Time) string {
	exp := now.UTC().Add(potPreviewTicketTTL).Unix()
	expStr := strconv.FormatInt(exp, 10)
	return expStr + "." + a.signPotPreviewTicket(code, expStr)
}

func (a *API) signPotPreviewTicket(code, expStr string) string {
	var key []byte
	if a != nil && a.tokens != nil {
		key = a.tokens.secret
	}
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, "pot-preview-v1|")
	_, _ = io.WriteString(mac, code)
	_, _ = io.WriteString(mac, "|")
	_, _ = io.WriteString(mac, expStr)
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func (a *API) verifyPotPreviewTicket(code, ticket string, now time.Time) bool {
	if a == nil || a.tokens == nil || len(a.tokens.secret) == 0 || code == "" || ticket == "" {
		return false
	}
	expStr, sigHex, ok := strings.Cut(strings.TrimSpace(ticket), ".")
	if !ok || expStr == "" || len(sigHex) != 32 {
		return false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.UTC().Unix() > expUnix {
		return false
	}
	expectedHex := a.signPotPreviewTicket(code, expStr)
	gotBytes, err1 := hex.DecodeString(sigHex)
	wantBytes, err2 := hex.DecodeString(expectedHex)
	if err1 != nil || err2 != nil || len(gotBytes) != len(wantBytes) {
		return false
	}
	return hmac.Equal(gotBytes, wantBytes)
}

func applyPreviewSiteHeaders(h http.Header) {
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Security-Policy", studioPreviewSiteCSP)
	h.Del("Access-Control-Allow-Origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

// allowOpaquePreviewOrigin permits CORS-mode subresources (webfonts, XHRs, and
// preflights) solely from opaque-origin sandboxed preview iframes ("Origin:
// null") after the caller has verified the preview ticket. Never emits "*" or
// Allow-Credentials.
func allowOpaquePreviewOrigin(c *gin.Context) {
	h := c.Writer.Header()
	h.Add("Vary", "Origin")
	if strings.TrimSpace(c.GetHeader("Origin")) == "null" {
		h.Set("Access-Control-Allow-Origin", "null")
	}
}

func studioTemplatePackExists(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "config.json"))
	return err == nil && !info.IsDir()
}

// resolveServerWebTemplatesDir resolves the built-in Web persona template pack
// root automatically on the Server:
//  1. HONEYPOT_WEB_TEMPLATES_DIR env (or HONEYPOT_TEMPLATE_ROOT fallback)
//  2. <executable_dir>/../templates/web/services
//  3. /opt/honeynet/templates/web/services
//  4. ./honeypot-templates-server/services (walking up to repo root for tests)
func resolveServerWebTemplatesDir() string {
	for _, key := range []string{"HONEYPOT_WEB_TEMPLATES_DIR", "HONEYPOT_TEMPLATE_ROOT"} {
		if configured := strings.TrimSpace(os.Getenv(key)); configured != "" && studioTemplatePackExists(configured) {
			return configured
		}
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "templates", "web", "services"))
		if studioTemplatePackExists(candidate) {
			return candidate
		}
	}
	if studioTemplatePackExists("/opt/honeynet/templates/web/services") {
		return "/opt/honeynet/templates/web/services"
	}
	if wd, err := os.Getwd(); err == nil {
		current := wd
		for range 8 {
			candidate := filepath.Join(current, "honeypot-templates-server", "services")
			if studioTemplatePackExists(candidate) {
				return candidate
			}
			parent := filepath.Dir(current)
			if parent == current {
				break
			}
			current = parent
		}
	}
	return ""
}

func studioTemplateBool(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && strings.EqualFold(strings.TrimSpace(s), "true")
}

func studioSafeRelative(value string) bool {
	if value == "" || filepath.IsAbs(value) || strings.ContainsRune(value, '\x00') {
		return false
	}
	cleaned := path.Clean(strings.ReplaceAll(value, "\\", "/"))
	return cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}

func studioIsBlockedPath(rawPath string) bool {
	if strings.ContainsRune(rawPath, '\x00') {
		return true
	}
	normalized := strings.ReplaceAll(rawPath, "\\", "/")
	cleaned := path.Clean("/" + normalized)
	lower := strings.ToLower(cleaned)
	if strings.HasSuffix(lower, ".req") || strings.HasSuffix(lower, ".res") {
		return true
	}
	for part := range strings.SplitSeq(strings.Trim(cleaned, "/"), "/") {
		switch strings.ToLower(part) {
		case "meta.json", "web-inf", "meta-inf", ".ds_store":
			return true
		}
	}
	return false
}

func studioIsChineseHTML(raw []byte) bool {
	head := string(raw)
	if len(head) > 1024 {
		head = head[:1024]
	}
	lower := strings.ToLower(head)
	if strings.Contains(lower, `lang="zh`) || strings.Contains(lower, `lang='zh`) || strings.Contains(lower, "lang=zh") {
		return true
	}
	for _, r := range string(raw) {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

var (
	reStudioFormOpen     = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	reStudioFormFull     = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reStudioActionAttr   = regexp.MustCompile(`(?is)\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reStudioMethodAttr   = regexp.MustCompile(`(?is)\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reStudioPasswordType = regexp.MustCompile(`(?is)\btype\s*=\s*(?:"password"|'password'|password\b)`)
	reStudioFieldTag     = regexp.MustCompile(`(?is)<(input|select|textarea)\b([^>]*)>`)
	reStudioFieldAttr    = regexp.MustCompile(`(?is)\b(name|type)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

func studioSelectPrimaryLoginForm(doc string) (formAttrs, formInner string, found bool) {
	matches := reStudioFormFull.FindAllStringSubmatch(doc, -1)
	if len(matches) == 0 {
		return "", "", false
	}
	for _, m := range matches {
		if len(m) >= 3 && reStudioPasswordType.MatchString(m[2]) {
			return m[1], m[2], true
		}
	}
	for _, m := range matches {
		if len(m) >= 3 {
			if mm := reStudioMethodAttr.FindStringSubmatch(m[1]); len(mm) >= 4 {
				if strings.EqualFold(strings.TrimSpace(firstNonEmptyString(mm[1], mm[2], mm[3])), "post") {
					return m[1], m[2], true
				}
			}
		}
	}
	return matches[0][1], matches[0][2], true
}

func studioDetectFormCaptureFields(doc string) []string {
	scope := doc
	if _, inner, ok := studioSelectPrimaryLoginForm(doc); ok {
		scope = inner
	}
	fields := studioExtractVisibleFieldNames(scope)
	if len(fields) == 0 && scope != doc {
		fields = studioExtractVisibleFieldNames(doc)
	}
	if len(fields) == 0 {
		return []string{"username", "password"}
	}
	return fields
}

func studioExtractVisibleFieldNames(scope string) []string {
	seen := make(map[string]bool)
	var fields []string
	for _, m := range reStudioFieldTag.FindAllStringSubmatch(scope, -1) {
		if len(m) < 3 {
			continue
		}
		tag := strings.ToLower(m[1])
		var fieldName, fieldType string
		for _, attr := range reStudioFieldAttr.FindAllStringSubmatch(m[2], -1) {
			if len(attr) < 5 {
				continue
			}
			val := strings.TrimSpace(firstNonEmptyString(attr[2], attr[3], attr[4]))
			switch strings.ToLower(attr[1]) {
			case "name":
				fieldName = val
			case "type":
				fieldType = strings.ToLower(val)
			}
		}
		if fieldName == "" || seen[fieldName] {
			continue
		}
		if tag == "input" {
			switch fieldType {
			case "submit", "button", "reset", "image", "checkbox", "radio", "hidden", "file":
				continue
			}
		}
		seen[fieldName] = true
		fields = append(fields, fieldName)
	}
	return fields
}

func studioRenderErrorPreviewHTML(raw []byte) string {
	notice := studioAuthNoticeEN
	if studioIsChineseHTML(raw) {
		notice = studioAuthNoticeZH
	}
	marker := []byte(studioAuthNoticeMarker)
	if bytes.Contains(raw, marker) {
		return string(bytes.Replace(raw, marker, []byte(notice), 1))
	}
	doc := string(raw)
	if loc := reStudioFormOpen.FindStringIndex(doc); loc != nil {
		return doc[:loc[1]] + "\n" + notice + doc[loc[1]:]
	}
	if idx := strings.LastIndex(strings.ToLower(doc), "</main>"); idx >= 0 {
		return doc[:idx] + notice + doc[idx:]
	}
	if idx := strings.LastIndex(strings.ToLower(doc), "</body>"); idx >= 0 {
		return doc[:idx] + notice + doc[idx:]
	}
	return doc + "\n" + notice
}

func studioCompactCloneErrorHTML(chinese bool) string {
	if chinese {
		return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>认证失败</title></head><body style="font-family:system-ui,sans-serif;padding:24px">` + studioAuthNoticeZH + `</body></html>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Authentication Failed</title></head><body style="font-family:system-ui,sans-serif;padding:24px">` + studioAuthNoticeEN + `</body></html>`
}

func studioDetectFormAction(doc string) string {
	attrs, _, ok := studioSelectPrimaryLoginForm(doc)
	if !ok {
		return ""
	}
	m := reStudioActionAttr.FindStringSubmatch(attrs)
	if len(m) < 4 {
		return ""
	}
	action := strings.TrimSpace(firstNonEmptyString(m[1], m[2], m[3]))
	if action == "" || action == "#" || strings.HasPrefix(strings.ToLower(action), "javascript:") ||
		strings.HasPrefix(strings.ToLower(action), "http://") || strings.HasPrefix(strings.ToLower(action), "https://") ||
		strings.HasPrefix(action, "//") {
		return ""
	}
	if q := strings.IndexAny(action, "?#"); q >= 0 {
		action = action[:q]
	}
	if !strings.HasPrefix(action, "/") {
		action = "/" + action
	}
	cleaned := path.Clean(action)
	if cleaned == "." || cleaned == "" {
		return "/"
	}
	return cleaned
}

func studioReadResMeta(resPath string) (int, string, string) {
	status := http.StatusOK
	contentType := ""
	location := ""
	raw, err := os.ReadFile(resPath)
	if err != nil {
		return status, contentType, location
	}
	values := map[string]any{}
	if json.Unmarshal(raw, &values) != nil {
		return status, contentType, location
	}
	for k, v := range values {
		switch strings.ToLower(k) {
		case "status-code":
			if parsed, convErr := strconv.Atoi(fmt.Sprint(v)); convErr == nil && parsed >= 200 && parsed <= 599 {
				status = parsed
			}
		case "content-type":
			contentType = fmt.Sprint(v)
		case "location":
			location = strings.TrimSpace(fmt.Sprint(v))
		}
	}
	return status, contentType, location
}

// studioResolveContainedAsset resolves candidate beneath rootDir, falling back
// to a case-insensitive segment match when the exact path does not exist.
func studioResolveContainedAsset(rootDir, candidate string) (string, bool) {
	if resolved, ok := studioResolveContainedAssetExact(rootDir, candidate); ok {
		return resolved, true
	}
	if !studioSafeRelative(candidate) || studioIsBlockedPath(candidate) {
		return "", false
	}
	folded, ok := studioResolveCaseInsensitive(rootDir, candidate)
	if !ok {
		return "", false
	}
	return studioResolveContainedAssetExact(rootDir, folded)
}

func studioResolveContainedAssetExact(rootDir, candidate string) (string, bool) {
	if !studioSafeRelative(candidate) || studioIsBlockedPath(candidate) {
		return "", false
	}
	resolved := filepath.Join(rootDir, filepath.FromSlash(candidate))
	resolved, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(rootDir, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if studioIsBlockedPath(filepath.ToSlash(rel)) {
		return "", false
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", false
	}
	return resolved, true
}

func normalizeStudioRedirectLocation(location string) (string, bool) {
	loc := strings.TrimSpace(location)
	if loc == "" || strings.HasPrefix(loc, "//") {
		return "", false
	}
	if parsed, err := url.Parse(loc); err == nil && parsed.IsAbs() {
		if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
			return "", false
		}
		uri := parsed.RequestURI()
		if uri == "" {
			uri = "/"
		}
		if parsed.Fragment != "" {
			uri += "#" + parsed.Fragment
		}
		return uri, true
	}
	return loc, true
}

func studioResolveRedirectTarget(rootDir, location string) (string, string, bool) {
	normLoc, ok := normalizeStudioRedirectLocation(location)
	if !ok {
		return "", "", false
	}
	pathPart, queryPart, _ := strings.Cut(normLoc, "?")
	if hash := strings.IndexByte(queryPart, '#'); hash >= 0 {
		queryPart = queryPart[:hash]
	}
	if hash := strings.IndexByte(pathPart, '#'); hash >= 0 {
		pathPart = pathPart[:hash]
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(pathPart, "\\", "/")), "/")
	if cleaned == "" || cleaned == "." {
		return "", "", false
	}
	var candidates []string
	if queryPart != "" {
		for _, qCand := range studioQueryAssetCandidates(cleaned, path.Dir(cleaned), path.Base(cleaned), queryPart) {
			if !studioIsBlockedPath(qCand) {
				candidates = append(candidates, qCand)
			}
		}
	}
	candidates = append(candidates, cleaned)
	routePath := "/" + cleaned
	if queryPart != "" {
		routePath += "?" + queryPart
	}
	for _, rel := range candidates {
		if targetFile, found := studioResolveContainedAsset(rootDir, rel); found {
			return targetFile, routePath, true
		}
		if targetFile, found := studioResolveContainedAsset(rootDir, path.Join(rel, "index.html")); found {
			return targetFile, routePath, true
		}
	}
	return "", "", false
}

func studioResolvePackService(code string) (rootDir string, entry studioManifestEntry, ok bool) {
	packDir := resolveServerWebTemplatesDir()
	if packDir == "" {
		return "", studioManifestEntry{}, false
	}
	manifestBytes, err := os.ReadFile(filepath.Join(packDir, "config.json"))
	if err != nil {
		return "", studioManifestEntry{}, false
	}
	manifest := map[string]studioManifestEntry{}
	if json.Unmarshal(manifestBytes, &manifest) != nil {
		return "", studioManifestEntry{}, false
	}
	entry, exists := manifest[code]
	if !exists || !studioSafeRelative(entry.Root) || !studioSafeRelative(entry.Index) {
		return "", studioManifestEntry{}, false
	}
	resolvedRoot := filepath.Join(packDir, code, filepath.FromSlash(entry.Root))
	resolvedRoot, err = filepath.EvalSymlinks(resolvedRoot)
	if err != nil {
		return "", studioManifestEntry{}, false
	}
	if _, found := studioResolveContainedAsset(resolvedRoot, entry.Index); !found {
		return "", studioManifestEntry{}, false
	}
	return resolvedRoot, entry, true
}

func studioIsHTTPMethodToken(token string) bool {
	switch strings.ToUpper(token) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

type studioPortalMeta struct {
	IndexHTML     string
	ErrorHTML     string
	HTTPS         bool
	EntryPath     string
	AssetCount    int
	Routes        []studioPreviewRoute
	CaptureFields []string
}

func studioBuiltinPortalMeta(svc store.PotService) (studioPortalMeta, bool) {
	if svc.Code == "http" || svc.Code == "https" {
		title := "Enterprise Management Portal"
		raw := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6f8;color:#1d2129;font:14px/1.55 system-ui,-apple-system,sans-serif}
.card{width:360px;background:#fff;padding:32px;border-radius:8px;box-shadow:0 8px 30px rgba(15,23,42,.1);border:1px solid #e5e6eb}
h2{margin:0 0 18px;font-size:20px}
input{width:100%%;padding:10px 12px;margin:8px 0;border:1px solid #d1d5db;border-radius:6px}
button{width:100%%;padding:11px;margin-top:8px;background:#177ddc;color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer}
small{display:block;margin-top:14px;color:#6b7280}
</style>
</head>
<body>
<div class="card">
  <h2>%s</h2>
  %s
  <form method="post" action="/login">
    <input name="username" placeholder="Username" autocomplete="username">
    <input name="password" type="password" placeholder="Password" autocomplete="current-password">
    <button type="submit">Sign in</button>
  </form>
  <small>Secure enterprise access</small>
</div>
</body>
</html>`, html.EscapeString(title), html.EscapeString(title), studioAuthNoticeMarker)
		return studioPortalMeta{
			IndexHTML:  raw,
			ErrorHTML:  studioRenderErrorPreviewHTML([]byte(raw)),
			HTTPS:      svc.Code == "https",
			EntryPath:  "/",
			AssetCount: 1,
			Routes: []studioPreviewRoute{
				{Method: http.MethodGet, Path: "/", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
				{Method: http.MethodGet, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
				{Method: http.MethodPost, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
			},
			CaptureFields: []string{"username", "password"},
		}, true
	}

	if svc.Code == "web-template" {
		raw := `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>自定义 Web 蜜罐门户</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f5f8;color:#1d2129;font:14px/1.55 "PingFang SC","Microsoft YaHei",system-ui,sans-serif}
.card{width:380px;background:#fff;padding:30px;border-radius:10px;border:1px solid #e5e6eb;box-shadow:0 12px 32px rgba(15,23,42,.08)}
h2{margin:0 0 14px;font-size:19px}
input{width:100%;padding:10px 12px;margin:8px 0;border:1px solid #d1d5db;border-radius:6px}
button{width:100%;padding:11px;margin-top:10px;background:#165dff;color:#fff;border:0;border-radius:6px;font-weight:600}
</style>
</head>
<body>
<div class="card">
  <h2>企业单点登录门户</h2>
  <!--HONEYNET_AUTH_NOTICE-->
  <form method="post" action="/login">
    <input name="username" placeholder="企业账号">
    <input name="password" type="password" placeholder="登录密码">
    <button type="submit">登 录</button>
  </form>
</div>
</body>
</html>`
		return studioPortalMeta{
			IndexHTML:  raw,
			ErrorHTML:  studioRenderErrorPreviewHTML([]byte(raw)),
			HTTPS:      false,
			EntryPath:  "/login",
			AssetCount: 1,
			Routes: []studioPreviewRoute{
				{Method: http.MethodGet, Path: "/", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
				{Method: http.MethodGet, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
				{Method: http.MethodPost, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
			},
			CaptureFields: []string{"username", "password"},
		}, true
	}

	rootDir, entry, found := studioResolvePackService(svc.Code)
	if !found {
		return studioPortalMeta{}, false
	}
	indexFile := filepath.Join(rootDir, filepath.FromSlash(entry.Index))
	indexBytes, err := os.ReadFile(indexFile)
	if err != nil {
		return studioPortalMeta{}, false
	}
	idxStatus, idxCT, idxLoc := studioReadResMeta(indexFile + ".res")
	if idxCT == "" {
		head := indexBytes
		if len(head) > 512 {
			head = head[:512]
		}
		idxCT = studioInferWebAssetContentType(entry.Index, head)
	}

	discovered := []studioPreviewRoute{
		{Method: http.MethodGet, Path: "/", Status: idxStatus, ContentType: idxCT},
	}
	seenRoute := map[string]bool{"GET /": true}

	portalBytes := indexBytes
	if idxStatus >= 300 && idxStatus < 400 && idxLoc != "" {
		if targetFile, targetRoute, ok := studioResolveRedirectTarget(rootDir, idxLoc); ok {
			if targetRaw, readErr := os.ReadFile(targetFile); readErr == nil {
				portalBytes = targetRaw
				tStatus, tCT, _ := studioReadResMeta(targetFile + ".res")
				if tCT == "" {
					tHead := targetRaw
					if len(tHead) > 512 {
						tHead = tHead[:512]
					}
					tCT = studioInferWebAssetContentType(targetFile, tHead)
				}
				tKey := "GET " + targetRoute
				if !seenRoute[tKey] {
					seenRoute[tKey] = true
					discovered = append(discovered, studioPreviewRoute{
						Method:      http.MethodGet,
						Path:        targetRoute,
						Status:      tStatus,
						ContentType: tCT,
					})
				}
			}
		}
	}

	assetCount := 0
	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(rootDir, p)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if studioIsBlockedPath(relSlash) {
			return nil
		}
		assetCount++
		if len(discovered) >= 16 || relSlash == filepath.ToSlash(entry.Index) {
			return nil
		}
		name := d.Name()
		dirPart := path.Dir(relSlash)
		parentBase := path.Base(dirPart)
		if name == "index.html" && strings.Contains(parentBase, "__") {
			method, ep, hasSep := strings.Cut(parentBase, "__")
			if hasSep && studioIsHTTPMethodToken(method) && ep != "" {
				routePath := path.Join("/", path.Dir(dirPart), ep)
				if !strings.HasPrefix(routePath, "/") {
					routePath = "/" + routePath
				}
				key := strings.ToUpper(method) + " " + routePath
				if !seenRoute[key] {
					seenRoute[key] = true
					st, ct, _ := studioReadResMeta(p + ".res")
					if ct == "" {
						ct = "text/html; charset=utf-8"
					}
					discovered = append(discovered, studioPreviewRoute{
						Method:      strings.ToUpper(method),
						Path:        routePath,
						Status:      st,
						ContentType: ct,
					})
				}
			}
		}
		return nil
	})
	if assetCount == 0 {
		assetCount = 1
	}

	postPath := studioDetectFormAction(string(portalBytes))
	if postPath == "" {
		postPath = "/login"
	}
	postKey := "POST " + postPath
	if !seenRoute[postKey] {
		seenRoute[postKey] = true
		discovered = append(discovered, studioPreviewRoute{
			Method:      http.MethodPost,
			Path:        postPath,
			Status:      http.StatusOK,
			ContentType: "text/html; charset=utf-8",
		})
	}

	fields := studioDetectFormCaptureFields(string(portalBytes))
	entryRel := filepath.ToSlash(entry.Index)
	return studioPortalMeta{
		IndexHTML:     string(portalBytes),
		ErrorHTML:     studioRenderErrorPreviewHTML(portalBytes),
		HTTPS:         studioTemplateBool(entry.HTTPS),
		EntryPath:     entryRel,
		AssetCount:    assetCount,
		Routes:        discovered,
		CaptureFields: fields,
	}, true
}

func nonWebServiceMetadata(svc store.PotService) (string, []string) {
	switch svc.Code {
	case "ssh":
		return "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", []string{"交互式口令与公钥指纹捕获", "追踪令牌泄露源定位", "独立会话沙箱与模拟终端"}
	case "telnet", "cisco-router", "huawei-switch", "h3c-switch":
		return "Ubuntu 22.04.4 LTS\r\nlogin: ", []string{"交互式登录与命令会话捕获", "追踪令牌泄露源定位", "支持模拟终端与设备提示符仿真"}
	case "redis":
		return "+PONG\r\n-NOAUTH Authentication required.", []string{"AUTH / ACL 凭据捕获", "独立会话沙箱", "追踪令牌泄露源定位"}
	case "mysql":
		return "5.7.44-log (MySQL Native Auth Handshake v10)", []string{"握手与身份认证捕获", "SQL 探测查询记录", "追踪令牌泄露源定位"}
	case "postgresql":
		return "PostgreSQL 15.6 (AuthenticationMD5Password)", []string{"启动参数与口令捕获", "查询审计记录", "追踪令牌泄露源定位"}
	case "mssql":
		return "Microsoft SQL Server 2019 (TDS 7.4 Prelogin)", []string{"TDS 预登录与登录凭据捕获", "追踪令牌泄露源定位"}
	case "ftp":
		return "220 (vsFTPd 3.0.5)", []string{"USER/PASS 凭据捕获", "目录浏览与上传意图记录"}
	case "smb":
		return "SMB2/3 Negotiate Dialect 0x0311 (NTLM Challenge)", []string{"NTLM 握手与账户捕获", "共享枚举探测记录"}
	case "rdp":
		return "RDP X.224 Connection Confirm (TLS/CredSSP)", []string{"连接指纹与路由令牌捕获", "横向远程桌面探测告警"}
	case "smtp", "smtps":
		return "220 mail.corp.local ESMTP Postfix", []string{"SMTP AUTH 凭据捕获", "受限发信探测记录"}
	case "imap", "imaps":
		return "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] Dovecot ready.", []string{"IMAP 登录凭据捕获", "邮箱枚举探测记录"}
	case "pop3", "pop3s":
		return "+OK Dovecot ready.", []string{"POP3 USER/PASS 凭据捕获", "认证探测审计"}
	case "ldap", "ldaps":
		return "LDAPv3 BindResponse (DC=corp,DC=local)", []string{"Simple Bind DN 与口令捕获", "目录搜索探测审计"}
	case "dns":
		return "DNS UDP/53 Authoritative & Recursion Decoy", []string{"域名查询与隧道载荷记录", "高危外联意图分析"}
	case "modbus", "s7comm", "bacnet", "mqtt", "coap":
		return fmt.Sprintf("%s Industrial / IoT Protocol Listener (%s/%d)", svc.Name, strings.ToUpper(svc.Protocol), svc.DefaultPort),
			[]string{"工控与物联网协议握手仿真", "功能码与寄存器访问审计"}
	default:
		return fmt.Sprintf("%s (%s/%d)", svc.Name, strings.ToUpper(svc.Protocol), svc.DefaultPort),
			[]string{"原生协议握手与连接取证", "事件采集与告警联动"}
	}
}

func (a *API) previewPotService(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var svc store.PotService
	if err := a.db.First(&svc, "code = ?", code).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "SERVICE_NOT_FOUND", "蜜罐服务不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "QUERY_FAILED", "查询蜜罐服务失败")
		return
	}

	if store.IsWebPotService(svc.Code) {
		meta, loaded := studioBuiltinPortalMeta(svc)
		if !loaded {
			fail(c, http.StatusServiceUnavailable, "TEMPLATE_PACK_UNAVAILABLE", "当前管理端未检测到内置 Web 模板资源包")
			return
		}
		ticket := a.mintPotPreviewTicket(svc.Code, time.Now())
		entryClean := strings.TrimPrefix(meta.EntryPath, "/")
		previewURL := fmt.Sprintf("/api/v1/pot-services/%s/preview-site/%s/%s", url.PathEscape(svc.Code), url.PathEscape(ticket), entryClean)
		ok(c, gin.H{
			"code":           svc.Code,
			"name":           svc.Name,
			"category":       svc.Category,
			"protocol":       svc.Protocol,
			"default_port":   svc.DefaultPort,
			"is_web":         true,
			"https":          meta.HTTPS,
			"entry_path":     meta.EntryPath,
			"index_path":     meta.EntryPath,
			"preview_url":    previewURL,
			"asset_count":    meta.AssetCount,
			"capture_fields": meta.CaptureFields,
			"routes":         meta.Routes,
			"html_preview":   meta.IndexHTML,
		})
		return
	}

	banner, capabilities := nonWebServiceMetadata(svc)
	ok(c, gin.H{
		"code":          svc.Code,
		"name":          svc.Name,
		"category":      svc.Category,
		"protocol":      svc.Protocol,
		"default_port":  svc.DefaultPort,
		"is_web":        false,
		"sample_banner": banner,
		"capabilities":  capabilities,
	})
}

// isPotServicePreviewSitePath reports whether urlPath addresses the
// ticket-scoped preview site (/api/v1/pot-services/:code/preview-site/...).
func isPotServicePreviewSitePath(urlPath string) bool {
	rest, ok := strings.CutPrefix(urlPath, "/api/v1/pot-services/")
	if !ok {
		return false
	}
	parts := strings.SplitN(rest, "/", 3)
	return len(parts) == 3 && parts[0] != "" && parts[1] == "preview-site"
}

// servePotServicePreviewPreflight answers CORS preflights from the opaque-origin
// preview iframe (e.g. jQuery adding X-Requested-With to template XHRs).
func (a *API) servePotServicePreviewPreflight(c *gin.Context) {
	applyPreviewSiteHeaders(c.Writer.Header())
	if !a.verifyPotPreviewTicket(strings.TrimSpace(c.Param("code")), strings.TrimSpace(c.Param("ticket")), time.Now()) {
		c.Status(http.StatusForbidden)
		return
	}
	allowOpaquePreviewOrigin(c)
	h := c.Writer.Header()
	h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST")
	if requested := strings.TrimSpace(c.GetHeader("Access-Control-Request-Headers")); requested != "" && len(requested) <= 1024 {
		h.Set("Access-Control-Allow-Headers", requested)
	}
	h.Set("Access-Control-Max-Age", "600")
	c.Status(http.StatusNoContent)
}

func (a *API) servePotServicePreviewSite(c *gin.Context) {
	applyPreviewSiteHeaders(c.Writer.Header())

	code := strings.TrimSpace(c.Param("code"))
	ticket := strings.TrimSpace(c.Param("ticket"))
	if !a.verifyPotPreviewTicket(code, ticket, time.Now()) {
		c.String(http.StatusForbidden, "preview ticket invalid or expired")
		return
	}
	allowOpaquePreviewOrigin(c)

	var svc store.PotService
	if err := a.db.First(&svc, "code = ?", code).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if !store.IsWebPotService(svc.Code) {
		c.Status(http.StatusBadRequest)
		return
	}

	prefix := fmt.Sprintf("/api/v1/pot-services/%s/preview-site/%s", url.PathEscape(svc.Code), url.PathEscape(ticket))
	isRead := c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead
	xhrJSON := !isRead && studioIsXHRJSONRequest(c.Request)

	if svc.Code == "http" || svc.Code == "https" || svc.Code == "web-template" {
		meta, loaded := studioBuiltinPortalMeta(svc)
		if !loaded {
			c.Status(http.StatusNotFound)
			return
		}
		if !isRead && xhrJSON {
			studioWriteUnmatchedXHRJSON(c)
			return
		}
		rawHTML := meta.IndexHTML
		if !isRead {
			rawHTML = meta.ErrorHTML
		}
		rendered := studioTransformPreviewHTML([]byte(rawHTML), prefix, "/")
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.Header("Content-Length", strconv.Itoa(len(rendered)))
		c.Writer.WriteHeader(http.StatusOK)
		if c.Request.Method != http.MethodHead {
			_, _ = c.Writer.Write(rendered)
		}
		return
	}

	rootDir, entry, found := studioResolvePackService(svc.Code)
	if !found {
		c.Status(http.StatusServiceUnavailable)
		return
	}

	requestPath := c.Param("filepath")
	if unescaped, unescapeErr := url.PathUnescape(requestPath); unescapeErr == nil {
		requestPath = unescaped
	}
	requestPath = strings.ReplaceAll(requestPath, "\\", "/")
	if studioIsBlockedPath(requestPath) {
		c.Status(http.StatusNotFound)
		return
	}
	// Template packs may keep literal percent sequences (e.g. "%20") in file
	// names, which only the raw escaped sub-path can address.
	rawSubPath := studioPreviewRawSubPath(c.Request.URL.EscapedPath())
	currentDir := studioPreviewCurrentDir(rawSubPath)
	if rawSubPath == "" {
		currentDir = studioPreviewCurrentDir(c.Param("filepath"))
	}

	assetFile, matched, foundAsset := studioResolvePreviewAsset(rootDir, entry.Index, c.Request.Method, studioRequestPathVariants(requestPath, rawSubPath), c.Request.URL.RawQuery, xhrJSON)
	if !foundAsset {
		if !isRead && xhrJSON {
			studioWriteUnmatchedXHRJSON(c)
			return
		}
		c.Status(http.StatusNotFound)
		return
	}
	if !matched && !isRead && xhrJSON {
		studioWriteUnmatchedXHRJSON(c)
		return
	}

	status, resCT, resLoc := studioReadResMeta(assetFile + ".res")
	if status >= 300 && status < 400 && resLoc != "" {
		if normLoc, ok := normalizeStudioRedirectLocation(resLoc); ok {
			if strings.HasPrefix(normLoc, "/") {
				c.Header("Location", prefix+normLoc)
			} else {
				c.Header("Location", normLoc)
			}
		}
		c.Status(status)
		return
	}

	file, err := os.Open(assetFile)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	defer file.Close()

	info, statErr := file.Stat()
	var headBuf [512]byte
	n, readErr := io.ReadFull(file, headBuf[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		c.Status(http.StatusNotFound)
		return
	}
	head := headBuf[:n]

	contentType := strings.TrimSpace(resCT)
	if contentType == "" {
		contentType = studioInferWebAssetContentType(assetFile, head)
		if strings.Contains(strings.ToLower(contentType), "charset=utf-8") {
			head = studioReadCharsetSample(file, head)
			complete := len(head) < studioCharsetSniffLimit || (statErr == nil && int64(len(head)) >= info.Size())
			contentType = studioApplyLegacyCharset(contentType, head, complete)
		}
	}
	lowerCT := strings.ToLower(contentType)
	isBinaryImage := studioDetectBinaryImageMagic(head) != ""
	isHTML := !isBinaryImage && strings.HasPrefix(lowerCT, "text/html")
	isCSS := !isBinaryImage && strings.HasPrefix(lowerCT, "text/css")
	isJS := !isBinaryImage && (strings.Contains(lowerCT, "javascript") || strings.Contains(lowerCT, "ecmascript"))

	if isHTML || isCSS || isJS {
		rest, err := io.ReadAll(file)
		if err != nil {
			c.Status(http.StatusInternalServerError)
			return
		}
		raw := make([]byte, 0, len(head)+len(rest))
		raw = append(raw, head...)
		raw = append(raw, rest...)

		var transformed []byte
		switch {
		case isHTML:
			transformed = studioTransformPreviewHTML(raw, prefix, currentDir)
		case isCSS:
			transformed = studioTransformPreviewCSS(raw, prefix, currentDir)
		default:
			transformed = studioTransformPreviewJS(raw, prefix)
		}
		c.Header("Content-Type", contentType)
		c.Header("Content-Length", strconv.Itoa(len(transformed)))
		c.Writer.WriteHeader(status)
		if c.Request.Method != http.MethodHead {
			_, _ = c.Writer.Write(transformed)
		}
		return
	}

	c.Header("Content-Type", contentType)
	if statErr == nil {
		c.Header("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	c.Writer.WriteHeader(status)
	if c.Request.Method != http.MethodHead {
		if len(head) > 0 {
			_, _ = c.Writer.Write(head)
		}
		_, _ = io.Copy(c.Writer, file)
	}
}

func studioResolvePreviewAsset(rootDir, indexRel, method string, requestPaths []string, rawQuery string, xhrJSON bool) (string, bool, bool) {
	isRead := method == http.MethodGet || method == http.MethodHead

	var candidates []string
	seen := make(map[string]bool)
	for _, requestPath := range requestPaths {
		if studioIsBlockedPath(requestPath) {
			continue
		}
		cleaned := strings.TrimPrefix(path.Clean("/"+requestPath), "/")
		for _, candidate := range studioPathCandidates(cleaned, method, rawQuery, indexRel, isRead, xhrJSON) {
			if !seen[candidate] {
				seen[candidate] = true
				candidates = append(candidates, candidate)
			}
		}
	}
	var nested []string
	for _, ancestor := range studioIndexAncestorDirs(indexRel) {
		for _, candidate := range candidates {
			if candidate == indexRel {
				continue
			}
			if joined := path.Join(ancestor, candidate); !seen[joined] {
				seen[joined] = true
				nested = append(nested, joined)
			}
		}
	}
	for _, lookup := range []func(string, string) (string, bool){studioResolveContainedAssetExact, studioResolveContainedAsset} {
		for _, group := range [][]string{candidates, nested} {
			for _, candidate := range group {
				if resolved, ok := lookup(rootDir, candidate); ok {
					return resolved, true, true
				}
				if resolved, ok := lookup(rootDir, path.Join(candidate, "index.html")); ok {
					return resolved, true, true
				}
			}
		}
	}
	if !isRead {
		resolved, ok := studioResolveContainedAsset(rootDir, indexRel)
		return resolved, false, ok
	}
	return "", false, false
}

func studioPathCandidates(cleaned, method, rawQuery, indexRel string, isRead, xhrJSON bool) []string {
	if cleaned == "." || cleaned == "" {
		if isRead {
			return []string{indexRel}
		}
		return nil
	}
	var out []string
	base := path.Base(cleaned)
	directory := path.Dir(cleaned)
	if isRead && rawQuery != "" {
		for _, qCand := range studioQueryAssetCandidates(cleaned, directory, base, rawQuery) {
			if !studioIsBlockedPath(qCand) {
				out = append(out, qCand)
			}
		}
	}
	out = append(out, path.Join(directory, method+"__"+base, "index.html"))
	if isRead || !xhrJSON {
		out = append(out, cleaned)
	}
	return out
}

func studioQueryAssetCandidates(cleaned, directory, base, rawQuery string) []string {
	variants := studioQueryVariants(rawQuery)
	out := make([]string, 0, 4*len(variants))
	for _, query := range variants {
		out = append(out, cleaned+"？"+query)
		if ext := path.Ext(base); ext != "" {
			stem := strings.TrimSuffix(base, ext)
			out = append(out, path.Join(directory, stem+"_"+query+ext))
		}
		out = append(out, cleaned+"_"+query, path.Join(cleaned, query+".html"))
	}
	return out
}

func studioIsXHRJSONRequest(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return false
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.Contains(accept, "application/json") || strings.Contains(contentType, "application/json")
}

func studioWriteUnmatchedXHRJSON(c *gin.Context) {
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Header("Content-Length", strconv.Itoa(len(studioUnmatchedMutationJSON)))
	c.Writer.WriteHeader(http.StatusOK)
	if c.Request.Method != http.MethodHead {
		_, _ = io.WriteString(c.Writer, studioUnmatchedMutationJSON)
	}
}

var (
	rePreviewQuotedAttr   = regexp.MustCompile(`(?i)\b(href|src|action|poster|background|data-src)(\s*=\s*)(["'])(/[^"']*)["']`)
	rePreviewUnquotedAttr = regexp.MustCompile(`(?i)\b(href|src|action|poster|background)(\s*=\s*)(/[^\s>"']+)`)
	rePreviewMetaRefresh  = regexp.MustCompile(`(?i)(;\s*url\s*=\s*)(["']?)(/[^/\s"'>][^"'>]*)`)
	rePreviewCSSURL       = regexp.MustCompile(`(?i)url\(\s*(["']?)(/[^*)\s"'][^)\s"']*)\s*(["']?)\s*\)`)
	rePreviewCSSImport    = regexp.MustCompile(`(?i)@import\s+(["'])(/[^/"'][^"']*)(["'])`)
	rePreviewHeadOpen     = regexp.MustCompile(`(?is)<head(?:\s[^>]*)?>`)
	rePreviewHTMLOpen     = regexp.MustCompile(`(?is)<html(?:\s[^>]*)?>`)

	// Dot-relative references ("./x", "../x") clamp at the site root on a
	// deployed pot but would climb out of /preview-site/{ticket}/ in preview.
	rePreviewRelQuotedAttr   = regexp.MustCompile(`(?i)\b(href|src|action|poster|background|data-src)(\s*=\s*)(?:"(\.{1,2}(?:/[^"]*)?)"|'(\.{1,2}(?:/[^']*)?)')`)
	rePreviewRelUnquotedAttr = regexp.MustCompile(`(?i)\b(href|src|action|poster|background)(\s*=\s*)(\.{1,2}/[^\s>"']*)`)
	rePreviewRelCSSURL       = regexp.MustCompile(`(?i)url\(\s*(["']?)(\.{1,2}/[^)\s"']*)\s*(["']?)\s*\)`)
	rePreviewRelCSSImport    = regexp.MustCompile(`(?i)@import\s+(["'])(\.{1,2}/[^"']*)(["'])`)

	reFrameObjTopLoc    = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\.top\.location\b`)
	reFrameObjParentLoc = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\.parent\.location\b`)
	reFrameWinTopParent = regexp.MustCompile(`\bwindow\.(?:top|parent)\b`)
	reFrameLocCompare   = regexp.MustCompile(`\b(?:top|parent)\.location(?:\.href)?\s*!==?\s*(?:window\.|self\.)?location(?:\.href)?\b`)
	reFrameLocEqual     = regexp.MustCompile(`\b(?:top|parent)\.location(?:\.href)?\s*===?\s*(?:window\.|self\.)?location(?:\.href)?\b`)
	reFrameTopLoc       = regexp.MustCompile(`\btop\.location\b`)
	reFrameParentLoc    = regexp.MustCompile(`\bparent\.location\b`)
	reFrameTopFrames    = regexp.MustCompile(`\btop\.frames\b`)
	reFrameLocAssign    = regexp.MustCompile(`(\blocation(?:\.href)?\s*=\s*|\blocation\.(?:replace|assign)\(\s*)(["'])(/(?:[^/"'][^"']*)?)["']`)
	// Frame identity checks: a sandboxed preview must behave as the top-level
	// window, so "self == top" is true and "self != top" is false.
	reFrameTopEqSelf  = regexp.MustCompile(`(^|[^.\w$])(?:window\.)?(?:top|parent)\s*(?:===|==)\s*(?:window\.)?(?:self|window)([^.\w$]|$)`)
	reFrameSelfEqTop  = regexp.MustCompile(`(^|[^.\w$])(?:window\.)?(?:self|window)\s*(?:===|==)\s*(?:window\.)?(?:top|parent)([^.\w$]|$)`)
	reFrameTopNeSelf  = regexp.MustCompile(`(^|[^.\w$])(?:window\.)?(?:top|parent)\s*(?:!==|!=)\s*(?:window\.)?(?:self|window)([^.\w$]|$)`)
	reFrameSelfNeTop  = regexp.MustCompile(`(^|[^.\w$])(?:window\.)?(?:self|window)\s*(?:!==|!=)\s*(?:window\.)?(?:top|parent)([^.\w$]|$)`)
	reFrameBareLoc    = regexp.MustCompile(`(^|[^.\w$])(?:top|parent)\.location\b`)
	reFrameBareMember = regexp.MustCompile("(^|[^.\\w$/\\-@#\"'`])(top|parent)\\.([A-Za-z_$][\\w$]*)")
	// Local bindings named top/parent (var parent = node.parentNode, function
	// (elem, parent) {...}) disable the bare member rewrite for that name.
	reFrameLocalTop    = regexp.MustCompile(`(?:\b(?:var|let|const|function)\s+|[(,]\s*)top\s*(?:[=,;)]|$)|(?:^|[^.\w$])top\s*=[^=]`)
	reJSStringLiteral  = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'`)
	reFrameLocalParent = regexp.MustCompile(`(?:\b(?:var|let|const|function)\s+|[(,]\s*)parent\s*(?:[=,;)]|$)|(?:^|[^.\w$])parent\s*=[^=]`)
)

// studioFrameMemberSkip lists member names that indicate a file name or path
// ("images/top.gif", "parent.html") rather than a window property access.
var studioFrameMemberSkip = map[string]bool{
	"png": true, "gif": true, "jpg": true, "jpeg": true, "bmp": true, "webp": true, "svg": true, "ico": true,
	"css": true, "js": true, "html": true, "htm": true, "php": true, "jsp": true, "asp": true, "aspx": true,
	"do": true, "action": true, "cgi": true, "json": true, "xml": true, "txt": true,
}

func studioPrefixRootPath(rawPath, prefix []byte) []byte {
	if len(rawPath) == 0 || rawPath[0] != '/' {
		return rawPath
	}
	if len(rawPath) >= 2 && rawPath[1] == '/' {
		return rawPath
	}
	if bytes.HasPrefix(rawPath, prefix) && (len(rawPath) == len(prefix) || rawPath[len(prefix)] == '/') {
		return rawPath
	}
	out := make([]byte, 0, len(prefix)+len(rawPath))
	out = append(out, prefix...)
	out = append(out, rawPath...)
	return out
}

func studioTransformPreviewCSS(raw []byte, prefix, currentDir string) []byte {
	pref := []byte(prefix)
	out := rePreviewRelCSSURL.ReplaceAllFunc(raw, func(match []byte) []byte {
		sub := rePreviewRelCSSURL.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		return []byte("url(" + string(sub[1]) + studioClampRelativeRef(string(sub[2]), prefix, currentDir) + string(sub[3]) + ")")
	})
	out = rePreviewRelCSSImport.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewRelCSSImport.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		return []byte("@import " + string(sub[1]) + studioClampRelativeRef(string(sub[2]), prefix, currentDir) + string(sub[3]))
	})
	out = rePreviewCSSURL.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewCSSURL.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		rewritten := studioPrefixRootPath(sub[2], pref)
		if bytes.Equal(rewritten, sub[2]) {
			return match
		}
		var buf bytes.Buffer
		buf.WriteString("url(")
		buf.Write(sub[1])
		buf.Write(rewritten)
		buf.Write(sub[3])
		buf.WriteByte(')')
		return buf.Bytes()
	})
	out = rePreviewCSSImport.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewCSSImport.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		rewritten := studioPrefixRootPath(sub[2], pref)
		if bytes.Equal(rewritten, sub[2]) {
			return match
		}
		var buf bytes.Buffer
		buf.WriteString("@import ")
		buf.Write(sub[1])
		buf.Write(rewritten)
		buf.Write(sub[3])
		return buf.Bytes()
	})
	return out
}

func studioTransformPreviewJS(raw []byte, prefix string) []byte {
	out := reFrameObjTopLoc.ReplaceAll(raw, []byte("${1}.self.location"))
	// Root-relative navigation literals stay inside the preview ticket.
	if prefix != "" {
		out = reFrameLocAssign.ReplaceAllFunc(out, func(match []byte) []byte {
			sub := reFrameLocAssign.FindSubmatch(match)
			if len(sub) < 4 {
				return match
			}
			return []byte(string(sub[1]) + string(sub[2]) + string(studioPrefixRootPath(sub[3], []byte(prefix))) + string(sub[2]))
		})
	}
	out = reFrameObjParentLoc.ReplaceAll(out, []byte("${1}.self.location"))
	out = reFrameLocCompare.ReplaceAll(out, []byte("false"))
	out = reFrameLocEqual.ReplaceAll(out, []byte("true"))
	// Each identity pattern consumes one trailing delimiter, so a second pass
	// catches adjacent comparisons such as "top==self&&self==top".
	for range 2 {
		out = reFrameTopEqSelf.ReplaceAll(out, []byte("${1}true${2}"))
		out = reFrameSelfEqTop.ReplaceAll(out, []byte("${1}true${2}"))
		out = reFrameTopNeSelf.ReplaceAll(out, []byte("${1}false${2}"))
		out = reFrameSelfNeTop.ReplaceAll(out, []byte("${1}false${2}"))
	}
	out = reFrameWinTopParent.ReplaceAll(out, []byte("window.self"))
	out = reFrameTopLoc.ReplaceAll(out, []byte("self.location"))
	out = reFrameParentLoc.ReplaceAll(out, []byte("self.location"))
	out = reFrameBareLoc.ReplaceAll(out, []byte("${1}self.location"))
	out = reFrameTopFrames.ReplaceAll(out, []byte("self.frames"))
	// String literals (e.g. window.open features "width=1,top=2") are blanked
	// before looking for local bindings.
	code := reJSStringLiteral.ReplaceAll(out, []byte(`""`))
	skipTop := reFrameLocalTop.Match(code)
	skipParent := reFrameLocalParent.Match(code)
	if skipTop && skipParent {
		return out
	}
	return reFrameBareMember.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := reFrameBareMember.FindSubmatch(match)
		if len(sub) < 4 || studioFrameMemberSkip[strings.ToLower(string(sub[3]))] {
			return match
		}
		if (string(sub[2]) == "top" && skipTop) || (string(sub[2]) == "parent" && skipParent) {
			return match
		}
		return []byte(string(sub[1]) + "self." + string(sub[3]))
	})
}

// studioPreviewShimRewriter defines rw(u): root paths ("/x") gain the preview
// prefix P, and dot-relative paths ("../x") are resolved against the current
// virtual directory and clamped at the template root, as on a deployed pot.
const studioPreviewShimRewriter = `var norm=function(p){var o=[];p.split("/").forEach(function(s){if(s===""||s===".")return;if(s===".."){o.pop();return}o.push(s)});return "/"+o.join("/")};` +
	`var rw=function(u){if(typeof u!=="string"||u.length===0)return u;` +
	`if(u.charCodeAt(0)===47){return u.charCodeAt(1)===47||u.indexOf(P)===0?u:P+u}` +
	`if(u==="."||u===".."||u.indexOf("./")===0||u.indexOf("../")===0){var c=u.search(/[?#]/),pp=c<0?u:u.slice(0,c),sf=c<0?"":u.slice(c);` +
	`var cur=String(location.pathname||"");cur=cur.indexOf(P)===0?cur.slice(P.length):"/";var d=cur.slice(0,cur.lastIndexOf("/")+1)||"/";` +
	`var r=norm(d+pp);if(r!=="/"&&(pp==="."||pp===".."||pp.charAt(pp.length-1)==="/"))r+="/";return P+r+sf}return u};`

// studioPreviewShimCookieJar replaces document.cookie with an in-memory jar
// when the opaque sandbox origin makes cookie access throw SecurityError.
const studioPreviewShimCookieJar = `try{void document.cookie}catch(e){var jar=Object.create(null);var cd={configurable:true,enumerable:true,` +
	`get:function(){return Object.keys(jar).map(function(k){return k?k+"="+jar[k]:jar[k]}).join("; ")},` +
	`set:function(v){var s=String(v),f=s.split(";")[0],i=f.indexOf("="),k=(i<0?"":f.slice(0,i)).trim(),val=(i<0?f:f.slice(i+1)).trim();` +
	`var ma=/;\s*max-age\s*=\s*(-?\d+)/i.exec(s),ex=/;\s*expires\s*=\s*([^;]+)/i.exec(s);` +
	`if((ma&&+ma[1]<=0)||(ex&&Date.parse(ex[1])<Date.now())){delete jar[k]}else{jar[k]=val}}};` +
	`try{Object.defineProperty(Document.prototype,"cookie",cd)}catch(_){}try{Object.defineProperty(document,"cookie",cd)}catch(_){}}`

// studioPreviewShimElements routes dynamically assigned src/href/action/poster
// values (e.g. webpack chunk <script src="/static/js/1.js">) through rw.
const studioPreviewShimElements = `try{window.parent=window}catch(_){}try{var RA={src:1,href:1,action:1,poster:1};var sa=Element.prototype.setAttribute;` +
	`Element.prototype.setAttribute=function(n,v){if(typeof n==="string"&&RA[n.toLowerCase()]===1&&typeof v==="string")v=rw(v);return sa.call(this,n,v)}}catch(_){}` +
	`[["HTMLScriptElement","src"],["HTMLLinkElement","href"],["HTMLImageElement","src"],["HTMLIFrameElement","src"],["HTMLFormElement","action"],["HTMLMediaElement","src"],["HTMLVideoElement","poster"]].forEach(function(e){` +
	`try{var C=window[e[0]],pr=C&&C.prototype,d=pr&&Object.getOwnPropertyDescriptor(pr,e[1]);if(!d||!d.set||!d.configurable)return;` +
	`Object.defineProperty(pr,e[1],{configurable:true,enumerable:d.enumerable,get:d.get,set:function(v){return d.set.call(this,typeof v==="string"?rw(v):v)}})}catch(_){}});`

func studioBuildPreviewSandboxShim(prefix string) []byte {
	jsPrefix, _ := json.Marshal(prefix)
	shim := `<script>(function(P){try{window.localStorage.getItem("_")}catch(e){var mk=function(){var s=Object.create(null);return{getItem:function(k){return Object.prototype.hasOwnProperty.call(s,k)?s[k]:null},setItem:function(k,v){s[k]=String(v)},removeItem:function(k){delete s[k]},clear:function(){s=Object.create(null)},key:function(i){return Object.keys(s)[i]||null},get length(){return Object.keys(s).length}}};try{Object.defineProperty(window,"localStorage",{value:mk(),configurable:true});Object.defineProperty(window,"sessionStorage",{value:mk(),configurable:true})}catch(_){}}try{if(window.history){var ps=history.pushState,rs=history.replaceState;history.pushState=function(){try{return ps.apply(this,arguments)}catch(_){}};history.replaceState=function(){try{return rs.apply(this,arguments)}catch(_){}}}}catch(_){}` + studioPreviewShimRewriter + studioPreviewShimCookieJar + studioPreviewShimElements + `if(window.fetch){var of=window.fetch;window.fetch=function(i,init){return of.call(this,typeof i==="string"?rw(i):i,init)}}if(window.XMLHttpRequest){var oo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(){if(arguments.length>1)arguments[1]=rw(arguments[1]);return oo.apply(this,arguments)}}})(` + string(jsPrefix) + `);</script>`
	return []byte(shim)
}

func studioTransformPreviewHTML(raw []byte, prefix, currentDir string) []byte {
	pref := []byte(prefix)

	out := rePreviewRelQuotedAttr.ReplaceAllFunc(raw, func(match []byte) []byte {
		sub := rePreviewRelQuotedAttr.FindSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		quote, ref := "\"", string(sub[3])
		if sub[3] == nil {
			quote, ref = "'", string(sub[4])
		}
		return []byte(string(sub[1]) + string(sub[2]) + quote + studioClampRelativeRef(ref, prefix, currentDir) + quote)
	})
	out = rePreviewRelUnquotedAttr.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewRelUnquotedAttr.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		return []byte(string(sub[1]) + string(sub[2]) + studioClampRelativeRef(string(sub[3]), prefix, currentDir))
	})

	out = rePreviewQuotedAttr.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewQuotedAttr.FindSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		rewritten := studioPrefixRootPath(sub[4], pref)
		if bytes.Equal(rewritten, sub[4]) {
			return match
		}
		var buf bytes.Buffer
		buf.Write(sub[1])
		buf.Write(sub[2])
		buf.Write(sub[3])
		buf.Write(rewritten)
		buf.Write(sub[3])
		return buf.Bytes()
	})

	out = rePreviewUnquotedAttr.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewUnquotedAttr.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		// Leave self-closing tag endings (e.g. attr=/>) untouched.
		if bytes.Equal(sub[3], []byte("/>")) {
			return match
		}
		rewritten := studioPrefixRootPath(sub[3], pref)
		if bytes.Equal(rewritten, sub[3]) {
			return match
		}
		var buf bytes.Buffer
		buf.Write(sub[1])
		buf.Write(sub[2])
		buf.Write(rewritten)
		return buf.Bytes()
	})

	out = rePreviewMetaRefresh.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := rePreviewMetaRefresh.FindSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		rewritten := studioPrefixRootPath(sub[3], pref)
		var buf bytes.Buffer
		buf.Write(sub[1])
		buf.Write(sub[2])
		buf.Write(rewritten)
		return buf.Bytes()
	})

	out = studioTransformPreviewCSS(out, prefix, currentDir)
	out = studioTransformPreviewJS(out, prefix)

	shim := studioBuildPreviewSandboxShim(prefix)
	if loc := rePreviewHeadOpen.FindIndex(out); loc != nil {
		injected := make([]byte, 0, len(out)+len(shim))
		injected = append(injected, out[:loc[1]]...)
		injected = append(injected, shim...)
		injected = append(injected, out[loc[1]:]...)
		return injected
	}
	if loc := rePreviewHTMLOpen.FindIndex(out); loc != nil {
		headWrap := append(append([]byte("<head>"), shim...), []byte("</head>")...)
		injected := make([]byte, 0, len(out)+len(headWrap))
		injected = append(injected, out[:loc[1]]...)
		injected = append(injected, headWrap...)
		injected = append(injected, out[loc[1]:]...)
		return injected
	}
	injected := make([]byte, 0, len(shim)+len(out))
	injected = append(injected, shim...)
	injected = append(injected, out...)
	return injected
}

func studioInferWebAssetContentType(assetPath string, head []byte) string {
	if ct := studioDetectBinaryImageMagic(head); ct != "" {
		return ct
	}
	cleanPath := strings.SplitN(filepath.ToSlash(assetPath), "？", 2)[0]
	cleanPath = strings.SplitN(cleanPath, "?", 2)[0]
	baseName := strings.ToLower(path.Base(cleanPath))
	ext := strings.ToLower(path.Ext(baseName))

	switch {
	case strings.HasSuffix(baseName, ".css.php"), strings.HasSuffix(baseName, ".css.jsp"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(baseName, ".js.php"), strings.HasSuffix(baseName, ".js.jsp"), baseName == "js.jsp", ext == ".csp" && strings.HasPrefix(baseName, "js"):
		return "application/javascript; charset=utf-8"
	case (ext == ".cgi" || strings.Contains(baseName, "jsi18n")) && studioHeadLooksLikeJS(head):
		return "application/javascript; charset=utf-8"
	}

	switch ext {
	case ".html", ".htm", ".xhtml", ".jsp", ".jspx", ".php", ".asp", ".aspx":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".ico":
		return "image/x-icon"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".bmp":
		return "image/bmp"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	case ".ttf":
		return "font/ttf"
	case ".otf":
		return "font/otf"
	case ".eot":
		return "application/vnd.ms-fontobject"
	case ".xml":
		return "application/xml; charset=utf-8"
	case ".txt":
		return "text/plain; charset=utf-8"
	}

	if ext == "" && studioHeadLooksLikeJS(head) {
		return "application/javascript; charset=utf-8"
	}
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	if len(head) > 0 {
		return http.DetectContentType(head)
	}
	return "application/octet-stream"
}

func studioDetectBinaryImageMagic(head []byte) string {
	switch {
	case len(head) >= 8 && bytes.Equal(head[:8], []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	case len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff:
		return "image/jpeg"
	case len(head) >= 6 && (bytes.Equal(head[:6], []byte("GIF87a")) || bytes.Equal(head[:6], []byte("GIF89a"))):
		return "image/gif"
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x00, 0x00, 0x01, 0x00}):
		return "image/x-icon"
	case len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")):
		return "image/webp"
	case len(head) >= 6 && head[0] == 'B' && head[1] == 'M' && (len(head) < 10 || (head[6] == 0 && head[7] == 0 && head[8] == 0 && head[9] == 0)) && bytes.IndexByte(head[:min(len(head), 14)], 0) >= 0:
		return "image/bmp"
	default:
		return ""
	}
}

func studioHeadLooksLikeJS(head []byte) bool {
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) == 0 || trimmed[0] == '<' {
		return false
	}
	sample := string(trimmed)
	for _, prefix := range []string{"(function", "!function", "function ", "function(", "var ", "let ", "const ", "window.", "/*", "//", `"use strict"`, `'use strict'`} {
		if strings.HasPrefix(sample, prefix) {
			return true
		}
	}
	return strings.Contains(sample, "function ") || strings.Contains(sample, "function(") || strings.Contains(sample, "=>{")
}

func (a *API) clonePotServiceTemplate(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var svc store.PotService
	if err := a.db.First(&svc, "code = ?", code).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "SERVICE_NOT_FOUND", "蜜罐服务不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "QUERY_FAILED", "查询蜜罐服务失败")
		return
	}
	if !store.IsWebPotService(svc.Code) {
		fail(c, http.StatusBadRequest, "NOT_WEB_SERVICE", "仅 Web 蜜罐服务支持派生自定义 Web 模板")
		return
	}

	var req struct {
		Name string `json:"name"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "派生模板请求格式无效")
			return
		}
	}

	meta, loaded := studioBuiltinPortalMeta(svc)
	if !loaded {
		fail(c, http.StatusServiceUnavailable, "TEMPLATE_PACK_UNAVAILABLE", "当前管理端未检测到内置 Web 模板资源包")
		return
	}
	indexHTML := meta.IndexHTML
	if len(indexHTML) > webtemplate.MaxBodyBytes {
		fail(c, http.StatusBadRequest, "TEMPLATE_TOO_LARGE_FOR_YAML",
			fmt.Sprintf("「%s」属于多 MB 级静态单页应用（入口页面 %.2f MiB），请直接作为内置蜜罐服务部署运行，不支持派生为单文件 YAML 模板",
				svc.Name, float64(len(indexHTML))/(1024*1024)))
		return
	}

	requestedName := strings.TrimSpace(req.Name)
	tplName := requestedName
	if tplName == "" {
		baseName := svc.Code + "-custom"
		tplName = baseName
		for suffix := 2; suffix <= 99; suffix++ {
			var count int64
			if err := a.db.Model(&store.PotTemplate{}).Where("name = ?", tplName).Count(&count).Error; err == nil && count == 0 {
				break
			}
			tplName = fmt.Sprintf("%s-%d", baseName, suffix)
		}
	}
	if len(tplName) == 0 || len(tplName) > 128 {
		fail(c, http.StatusBadRequest, "INVALID_TEMPLATE", "模板名称须为 1-128 个字符")
		return
	}

	listenPort := svc.DefaultPort
	if listenPort < 1 || listenPort > 65535 {
		listenPort = 8080
	}

	largePortal := len(indexHTML) > 200<<10
	postErrorBody := meta.ErrorHTML
	if largePortal || len(postErrorBody) > webtemplate.MaxBodyBytes {
		postErrorBody = studioCompactCloneErrorHTML(studioIsChineseHTML([]byte(indexHTML)))
	}

	pages := []webtemplate.Page{
		{
			Path:   "/",
			Method: http.MethodGet,
			Response: webtemplate.Response{
				Status:  http.StatusOK,
				Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
				Body:    indexHTML,
			},
		},
	}
	if !largePortal {
		pages = append(pages, webtemplate.Page{
			Path:   "/login",
			Method: http.MethodGet,
			Response: webtemplate.Response{
				Status:  http.StatusOK,
				Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
				Body:    indexHTML,
			},
		})
	}
	pages = append(pages, webtemplate.Page{
		Path:   "/login",
		Method: http.MethodPost,
		Capture: webtemplate.Capture{
			Fields:    meta.CaptureFields,
			EventType: "web.credential",
		},
		Response: webtemplate.Response{
			Status:  http.StatusOK,
			Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
			Body:    postErrorBody,
		},
	})

	if action := studioDetectFormAction(indexHTML); action != "" && action != "/login" {
		pages = append(pages, webtemplate.Page{
			Path:   action,
			Method: http.MethodPost,
			Capture: webtemplate.Capture{
				Fields:    meta.CaptureFields,
				EventType: "web.credential",
			},
			Response: webtemplate.Response{
				Status:  http.StatusOK,
				Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
				Body:    postErrorBody,
			},
		})
	}

	doc := webtemplate.Document{
		Name:  tplName,
		Pages: pages,
	}
	doc.Listen.Port = listenPort

	yamlBytes, err := yaml.Marshal(&doc)
	if err != nil {
		fail(c, http.StatusInternalServerError, "ENCODE_FAILED", "生成自定义模板 YAML 失败")
		return
	}
	yamlContent := string(yamlBytes)
	if len(yamlContent) > webtemplate.MaxTemplateBytes {
		fail(c, http.StatusBadRequest, "TEMPLATE_TOO_LARGE_FOR_YAML",
			fmt.Sprintf("「%s」页面资源体积超出单文件 YAML 模板上限（1 MiB），请直接作为内置蜜罐服务部署运行", svc.Name))
		return
	}
	if _, err := webtemplate.Parse(yamlContent); err != nil {
		fail(c, http.StatusInternalServerError, "INVALID_TEMPLATE", "生成的模板未通过校验")
		return
	}

	item := store.PotTemplate{
		Base:      store.NewBase(),
		Name:      tplName,
		YAML:      yamlContent,
		Version:   1,
		CreatedBy: currentUser(c).ID,
	}
	if err := a.db.Create(&item).Error; err != nil {
		fail(c, http.StatusConflict, "TEMPLATE_EXISTS", "模板名称已存在")
		return
	}
	setAuditChange(c, "pot_template", item.ID, nil, gin.H{"name": item.Name, "source_service": svc.Code, "version": item.Version})
	created(c, item)
}

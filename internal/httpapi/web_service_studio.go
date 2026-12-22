package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/webtemplate"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

const (
	canarySecretHashesConfigKey = "canary_secret_hashes"
	maxWireCanarySecretHashes   = 512

	studioAuthNoticeMarker = "<!--HONEYNET_AUTH_NOTICE-->"
	studioAuthNoticeZH     = `<div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">账号或密码错误，请核对后重新输入。</div>`
	studioAuthNoticeEN     = `<div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">Invalid username or password. Please try again.</div>`
)

// injectWireCanaryHashes attaches active CanaryBreadcrumb.SecretHash digests
// targeting this node, pot, or network domain onto the transient mTLS wire
// PotTarget.Config["canary_secret_hashes"] without ever transmitting or storing
// plaintext secrets.
func injectWireCanaryHashes(tx *gorm.DB, pot store.PotInstance, target *protocol.PotTarget) {
	if tx == nil || target == nil || !store.IsWebPotService(pot.ServiceCode) {
		return
	}
	now := time.Now().UTC()
	var breadcrumbs []store.CanaryBreadcrumb
	if err := tx.Where("status IN ? AND secret_hash <> '' AND (expires_at IS NULL OR expires_at > ?)",
		[]string{"active", "triggered"}, now).Find(&breadcrumbs).Error; err != nil || len(breadcrumbs) == 0 {
		return
	}

	nodeDomains := map[string]bool{}
	var node store.Node
	if tx.Select("id", "primary_domain_id").First(&node, "id = ?", pot.NodeID).Error == nil {
		nodeDomains[store.EffectiveDomainID(node.PrimaryDomainID)] = true
	} else {
		nodeDomains[store.DefaultNetworkDomainID] = true
	}
	var bindings []store.NodeDomainBinding
	if tx.Select("domain_id").Where("node_id = ?", pot.NodeID).Find(&bindings).Error == nil {
		for _, b := range bindings {
			if b.DomainID != "" {
				nodeDomains[b.DomainID] = true
			}
		}
	}

	seen := make(map[string]struct{})
	hashes := make([]string, 0, len(breadcrumbs))
	for _, bc := range breadcrumbs {
		h := strings.ToLower(strings.TrimSpace(bc.SecretHash))
		if len(h) != 64 {
			continue
		}
		matched := false
		if bc.TargetPotID != "" {
			matched = bc.TargetPotID == pot.ID
		} else {
			bcDomain := store.EffectiveDomainID(bc.DomainID)
			matched = bc.SourceNodeID == pot.NodeID || nodeDomains[bcDomain] || strings.TrimSpace(bc.DomainID) == ""
		}
		if !matched {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		hashes = append(hashes, h)
	}
	if len(hashes) == 0 {
		return
	}
	sort.Strings(hashes)
	if len(hashes) > maxWireCanarySecretHashes {
		hashes = hashes[:maxWireCanarySecretHashes]
	}

	if target.Config == nil {
		target.Config = map[string]any{}
	} else {
		cloned := make(map[string]any, len(target.Config)+1)
		for k, v := range target.Config {
			cloned[k] = v
		}
		target.Config = cloned
	}
	target.Config[canarySecretHashesConfigKey] = hashes
}

// syncCanaryPotsForBreadcrumb advances pot revisions and pushes mTLS pot apply
// updates to nodes hosting active Web pots affected by a Canary breadcrumb
// creation, revocation, or deletion.
func (a *API) syncCanaryPotsForBreadcrumb(bc store.CanaryBreadcrumb) {
	if a == nil || a.db == nil || a.agents == nil {
		return
	}
	var nodeIDs []string
	if bc.TargetPotID != "" {
		var pot store.PotInstance
		if err := a.db.Select("id", "node_id", "service_code").First(&pot, "id = ?", bc.TargetPotID).Error; err == nil && store.IsWebPotService(pot.ServiceCode) {
			nodeIDs = append(nodeIDs, pot.NodeID)
		}
	} else {
		var pots []store.PotInstance
		if err := a.db.Select("node_id", "service_code").Where("desired_status = ?", "running").Find(&pots).Error; err == nil {
			bcDomain := store.EffectiveDomainID(bc.DomainID)
			candidateNodes := map[string]bool{}
			for _, pot := range pots {
				if store.IsWebPotService(pot.ServiceCode) {
					candidateNodes[pot.NodeID] = true
				}
			}
			for nodeID := range candidateNodes {
				if bc.SourceNodeID == nodeID || strings.TrimSpace(bc.DomainID) == "" {
					nodeIDs = append(nodeIDs, nodeID)
					continue
				}
				var node store.Node
				if a.db.Select("id", "primary_domain_id").First(&node, "id = ?", nodeID).Error == nil {
					if nodeBelongsToDomain(a.db, node, bcDomain) {
						nodeIDs = append(nodeIDs, nodeID)
					}
				}
			}
		}
	}
	if len(nodeIDs) == 0 {
		return
	}
	sort.Strings(nodeIDs)
	for _, nodeID := range nodeIDs {
		_ = a.db.Transaction(func(tx *gorm.DB) error {
			return store.AdvancePotRevision(tx, nodeID)
		})
		_ = a.agents.SendPotApply(nodeID)
	}
}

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
	reStudioFormOpen   = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	reStudioFormBlock  = regexp.MustCompile(`(?is)<form\b[^>]*>(.*?)</form>`)
	reStudioFormAction = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reStudioFieldTag   = regexp.MustCompile(`(?is)<(input|select|textarea)\b([^>]*)>`)
	reStudioFieldAttr  = regexp.MustCompile(`(?is)\b(name|type)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

func studioDetectFormCaptureFields(doc string) []string {
	scope := doc
	if m := reStudioFormBlock.FindStringSubmatch(doc); len(m) > 1 {
		scope = m[1]
	}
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
	if len(fields) == 0 {
		return []string{"username", "password"}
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

func studioDetectFormAction(doc string) string {
	m := reStudioFormAction.FindStringSubmatch(doc)
	if len(m) == 0 {
		return ""
	}
	action := firstNonEmptyString(m[1], m[2], m[3])
	action = strings.TrimSpace(action)
	if action == "" || strings.HasPrefix(strings.ToLower(action), "http://") || strings.HasPrefix(strings.ToLower(action), "https://") {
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

func studioResolveContainedAsset(rootDir, candidate string) (string, bool) {
	if !studioSafeRelative(candidate) {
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
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", false
	}
	return resolved, true
}

func studioResolveRedirectTarget(rootDir, location string) (string, string, bool) {
	loc := strings.TrimSpace(location)
	if loc == "" || strings.HasPrefix(strings.ToLower(loc), "http://") || strings.HasPrefix(strings.ToLower(loc), "https://") || strings.HasPrefix(loc, "//") {
		return "", "", false
	}
	pathPart, queryPart, _ := strings.Cut(loc, "?")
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
		candidates = append(candidates, cleaned+"？"+queryPart)
	}
	candidates = append(candidates, cleaned, path.Join(cleaned, "index.html"))
	routePath := "/" + cleaned
	if queryPart != "" {
		routePath += "?" + queryPart
	}
	for _, rel := range candidates {
		if targetFile, ok := studioResolveContainedAsset(rootDir, rel); ok {
			return targetFile, routePath, true
		}
	}
	return "", "", false
}

func studioBuiltinPortalHTML(svc store.PotService) (indexHTML string, errorHTML string, https bool, indexPath string, routes []studioPreviewRoute, captureFields []string, ok bool) {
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
		return raw, studioRenderErrorPreviewHTML([]byte(raw)), svc.Code == "https", "/", []studioPreviewRoute{
			{Method: http.MethodGet, Path: "/", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
			{Method: http.MethodGet, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
			{Method: http.MethodPost, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
		}, []string{"username", "password"}, true
	}

	if svc.Code == "web-template" {
		raw := `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>自定义 Web 诱捕门户</title>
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
		return raw, studioRenderErrorPreviewHTML([]byte(raw)), false, "/login", []studioPreviewRoute{
			{Method: http.MethodGet, Path: "/", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
			{Method: http.MethodGet, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
			{Method: http.MethodPost, Path: "/login", Status: http.StatusOK, ContentType: "text/html; charset=utf-8"},
		}, []string{"username", "password"}, true
	}

	packDir := resolveServerWebTemplatesDir()
	if packDir == "" {
		return "", "", false, "", nil, nil, false
	}
	manifestBytes, err := os.ReadFile(filepath.Join(packDir, "config.json"))
	if err != nil {
		return "", "", false, "", nil, nil, false
	}
	manifest := map[string]studioManifestEntry{}
	if json.Unmarshal(manifestBytes, &manifest) != nil {
		return "", "", false, "", nil, nil, false
	}
	entry, exists := manifest[svc.Code]
	if !exists || !studioSafeRelative(entry.Root) || !studioSafeRelative(entry.Index) {
		return "", "", false, "", nil, nil, false
	}
	rootDir := filepath.Join(packDir, svc.Code, filepath.FromSlash(entry.Root))
	rootDir, err = filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", "", false, "", nil, nil, false
	}
	indexFile := filepath.Join(rootDir, filepath.FromSlash(entry.Index))
	indexBytes, err := os.ReadFile(indexFile)
	if err != nil {
		return "", "", false, "", nil, nil, false
	}
	idxStatus, idxCT, idxLoc := studioReadResMeta(indexFile + ".res")
	if idxCT == "" {
		idxCT = mime.TypeByExtension(filepath.Ext(entry.Index))
		if idxCT == "" {
			idxCT = "text/html; charset=utf-8"
		}
	}

	discovered := []studioPreviewRoute{
		{Method: http.MethodGet, Path: "/", Status: idxStatus, ContentType: idxCT},
	}
	seenRoute := map[string]bool{"GET /": true}

	portalBytes := indexBytes
	if idxStatus >= 300 && idxStatus < 400 && idxLoc != "" {
		if targetFile, targetRoute, found := studioResolveRedirectTarget(rootDir, idxLoc); found {
			if targetRaw, readErr := os.ReadFile(targetFile); readErr == nil {
				portalBytes = targetRaw
				tStatus, tCT, _ := studioReadResMeta(targetFile + ".res")
				if tCT == "" {
					tCT = "text/html; charset=utf-8"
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

	// Scan static method routes (METHOD__endpoint/index.html) and top-level HTML routes.
	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || len(discovered) >= 16 {
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".res") || strings.HasSuffix(name, ".req") {
			return nil
		}
		rel, relErr := filepath.Rel(rootDir, p)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == filepath.ToSlash(entry.Index) {
			return nil
		}
		dirPart := path.Dir(relSlash)
		parentBase := path.Base(dirPart)
		if name == "index.html" && strings.Contains(parentBase, "__") {
			method, ep, hasSep := strings.Cut(parentBase, "__")
			if hasSep && method != "" && ep != "" {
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
	return string(portalBytes), studioRenderErrorPreviewHTML(portalBytes), studioTemplateBool(entry.HTTPS), filepath.ToSlash(entry.Index), discovered, fields, true
}

func nonWebServiceMetadata(svc store.PotService) (string, []string) {
	switch svc.Code {
	case "ssh":
		return "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", []string{"交互式口令与公钥指纹捕获", "染色凭据失陷源溯源", "有界状态沙箱与模拟终端"}
	case "telnet", "cisco-router", "huawei-switch", "h3c-switch":
		return "Ubuntu 22.04.4 LTS\r\nlogin: ", []string{"交互式登录与命令会话捕获", "染色凭据失陷源溯源", "支持模拟终端与设备提示符仿真"}
	case "redis":
		return "+PONG\r\n-NOAUTH Authentication required.", []string{"AUTH / ACL 凭据捕获", "有界写时复制状态沙箱", "染色凭据失陷源溯源"}
	case "mysql":
		return "5.7.44-log (MySQL Native Auth Handshake v10)", []string{"握手与身份认证捕获", "SQL 探测查询记录", "染色凭据失陷源溯源"}
	case "postgresql":
		return "PostgreSQL 15.6 (AuthenticationMD5Password)", []string{"启动参数与口令捕获", "查询审计记录", "染色凭据失陷源溯源"}
	case "mssql":
		return "Microsoft SQL Server 2019 (TDS 7.4 Prelogin)", []string{"TDS 预登录与登录凭据捕获", "染色凭据失陷源溯源"}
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
		indexHTML, errorHTML, https, indexPath, routes, captureFields, loaded := studioBuiltinPortalHTML(svc)
		if !loaded {
			fail(c, http.StatusServiceUnavailable, "TEMPLATE_PACK_UNAVAILABLE", "当前管理端未检测到内置 Web 模板资源包")
			return
		}
		ok(c, gin.H{
			"code":           svc.Code,
			"name":           svc.Name,
			"category":       svc.Category,
			"protocol":       svc.Protocol,
			"default_port":   svc.DefaultPort,
			"is_web":         true,
			"https":          https,
			"index_path":     indexPath,
			"csp_enforced":   true,
			"canary_gated":   true,
			"capture_fields": captureFields,
			"routes":         routes,
			"html_preview":   indexHTML,
			"error_preview":  errorHTML,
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
		fail(c, http.StatusBadRequest, "NOT_WEB_SERVICE", "仅 Web 诱捕服务支持派生自定义 Web 模板")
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

	indexHTML, errorHTML, _, _, _, captureFields, loaded := studioBuiltinPortalHTML(svc)
	if !loaded {
		fail(c, http.StatusServiceUnavailable, "TEMPLATE_PACK_UNAVAILABLE", "当前管理端未检测到内置 Web 模板资源包")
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

	doc := webtemplate.Document{
		Name: tplName,
		Pages: []webtemplate.Page{
			{
				Path:   "/",
				Method: http.MethodGet,
				Response: webtemplate.Response{
					Status:  http.StatusOK,
					Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
					Body:    indexHTML,
				},
			},
			{
				Path:   "/login",
				Method: http.MethodGet,
				Response: webtemplate.Response{
					Status:  http.StatusOK,
					Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
					Body:    indexHTML,
				},
			},
			{
				Path:   "/login",
				Method: http.MethodPost,
				Capture: webtemplate.Capture{
					Fields:    captureFields,
					EventType: "web.credential",
				},
				Response: webtemplate.Response{
					Status:  http.StatusOK,
					Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
					Body:    errorHTML,
				},
			},
		},
	}
	doc.Listen.Port = listenPort

	// If the portal's form action posts to a custom route (other than /login),
	// include that POST route too so cloned pages work seamlessly out of the box.
	if action := studioDetectFormAction(indexHTML); action != "" && action != "/login" {
		doc.Pages = append(doc.Pages, webtemplate.Page{
			Path:   action,
			Method: http.MethodPost,
			Capture: webtemplate.Capture{
				Fields:    captureFields,
				EventType: "web.credential",
			},
			Response: webtemplate.Response{
				Status:  http.StatusOK,
				Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
				Body:    errorHTML,
			},
		})
	}

	yamlBytes, err := yaml.Marshal(&doc)
	if err != nil {
		fail(c, http.StatusInternalServerError, "ENCODE_FAILED", "生成自定义模板 YAML 失败")
		return
	}
	yamlContent := string(yamlBytes)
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

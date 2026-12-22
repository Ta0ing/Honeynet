package pots

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// This list mirrors every static Web entry in
// honeypot-templates-server/services/config.json. The configuration file and
// files on disk remain authoritative at runtime; the list only makes the
// service codes available to the Agent factory before a pack is loaded.
var webStaticTemplateList = []string{
	"ac-sangfor", "baota", "canal", "cisco-vpn", "cloudreve", "confluence", "coremail", "cpanel",
	"edr-sangfor", "electric", "esxi", "exchange", "filebrowser", "fw-360", "fw-haofeng", "fw-nsfocus",
	"fw-topsec", "fw-zkww", "gitlab", "gophish", "huorong-zd", "iis", "intel-am", "iot-hikcam",
	"isport", "jenkins", "jira", "joomla", "jspspy", "jumpserver", "kelai-qll", "kibana", "mailu",
	"nagios", "nas-qnap", "nginx", "oa", "oa-gov", "oa-tongda", "oa-yy", "phpadmin", "portainer",
	"poste", "printer-dell", "qzsec", "router-aruba", "router-cmcc", "router-h3c", "router-ikuai",
	"router-openwrt", "router-ruijie", "router-tplink", "routos", "ruoyi", "sangfor-fcg", "sangfor-vpn",
	"synology-nas", "tdp", "thinkphp", "tomcat", "uniaccess-lr", "weblogic", "webmin", "websphere",
	"wordpress", "zabbix", "zhongke-kongzhi", "zimbra",
}

var webTemplateCodes = func() map[string]struct{} {
	items := make(map[string]struct{}, len(webStaticTemplateList))
	for _, code := range webStaticTemplateList {
		items[code] = struct{}{}
	}
	return items
}()

func init() {
	for _, item := range webStaticTemplateList {
		code := item
		if _, exists := factories[code]; exists {
			panic("Web template conflicts with native service: " + code)
		}
		factories[code] = func(provider TLSProvider) Service {
			root := ""
			if source, ok := provider.(TemplateRootProvider); ok {
				root = source.TemplateRoot()
			}
			return &WebTemplateService{code: code, templateRoot: root, tlsProvider: provider}
		}
	}
}

type webTemplateConfig struct {
	Addr  string          `json:"addr"`
	HTTPS json.RawMessage `json:"https"`
	Index string          `json:"index"`
	Root  string          `json:"root"`
}

type resolvedWebTemplate struct {
	Code       string
	Root       string
	Index      string
	Secure     bool
	Configured string
}

func loadWebTemplateManifest(templateRoot string) (map[string]webTemplateConfig, error) {
	templateRoot = strings.TrimSpace(templateRoot)
	if templateRoot == "" {
		return nil, errors.New("Web template root is not configured")
	}
	raw, err := os.ReadFile(filepath.Join(templateRoot, "config.json"))
	if err != nil {
		return nil, fmt.Errorf("read Web template manifest: %w", err)
	}
	manifest := make(map[string]webTemplateConfig)
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse Web template manifest: %w", err)
	}
	return manifest, nil
}

func resolveWebTemplate(templateRoot, code string) (resolvedWebTemplate, error) {
	manifest, err := loadWebTemplateManifest(templateRoot)
	if err != nil {
		return resolvedWebTemplate{}, err
	}
	entry, exists := manifest[code]
	if !exists || entry.Root == "" || entry.Index == "" {
		return resolvedWebTemplate{}, fmt.Errorf("Web template %q is not configured", code)
	}
	if !safeRelative(entry.Root) || !safeRelative(entry.Index) {
		return resolvedWebTemplate{}, fmt.Errorf("Web template %q contains an unsafe root or index", code)
	}
	root := filepath.Join(templateRoot, code, filepath.FromSlash(entry.Root))
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return resolvedWebTemplate{}, fmt.Errorf("Web template %q root is unavailable", code)
	}
	index := filepath.Join(root, filepath.FromSlash(entry.Index))
	rootInfo, rootErr := os.Stat(root)
	indexInfo, indexErr := os.Stat(index)
	if rootErr != nil || !rootInfo.IsDir() || indexErr != nil || indexInfo.IsDir() {
		return resolvedWebTemplate{}, fmt.Errorf("Web template %q resources are incomplete", code)
	}
	return resolvedWebTemplate{Code: code, Root: root, Index: filepath.ToSlash(entry.Index), Secure: templateBool(entry.HTTPS), Configured: entry.Addr}, nil
}

func safeRelative(value string) bool {
	if value == "" || filepath.IsAbs(value) || strings.ContainsRune(value, '\x00') {
		return false
	}
	cleaned := path.Clean(strings.ReplaceAll(value, "\\", "/"))
	return cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}

func templateBool(raw json.RawMessage) bool {
	var value bool
	if json.Unmarshal(raw, &value) == nil {
		return value
	}
	var text string
	return json.Unmarshal(raw, &text) == nil && strings.EqualFold(strings.TrimSpace(text), "true")
}

func availableWebTemplates(templateRoot string) map[string]bool {
	available := make(map[string]bool)
	manifest, err := loadWebTemplateManifest(templateRoot)
	if err != nil {
		return available
	}
	for code, entry := range manifest {
		if entry.Root == "" || entry.Index == "" {
			continue
		}
		if _, known := webTemplateCodes[code]; !known {
			continue
		}
		if _, err := resolveWebTemplateEntry(templateRoot, code, entry); err == nil {
			available[code] = true
		}
	}
	return available
}

func resolveWebTemplateEntry(templateRoot, code string, entry webTemplateConfig) (resolvedWebTemplate, error) {
	if !safeRelative(entry.Root) || !safeRelative(entry.Index) {
		return resolvedWebTemplate{}, errors.New("unsafe root or index")
	}
	root := filepath.Join(templateRoot, code, filepath.FromSlash(entry.Root))
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return resolvedWebTemplate{}, errors.New("unavailable root")
	}
	index := filepath.Join(root, filepath.FromSlash(entry.Index))
	rootInfo, rootErr := os.Stat(root)
	indexInfo, indexErr := os.Stat(index)
	if rootErr != nil || !rootInfo.IsDir() || indexErr != nil || indexInfo.IsDir() {
		return resolvedWebTemplate{}, errors.New("incomplete resources")
	}
	return resolvedWebTemplate{Code: code, Root: root, Index: filepath.ToSlash(entry.Index), Secure: templateBool(entry.HTTPS), Configured: entry.Addr}, nil
}

type WebTemplateService struct {
	httpListener
	code         string
	templateRoot string
	tlsProvider  TLSProvider
	template     resolvedWebTemplate
	canaryHashes map[string]struct{}
	sessions     *portalSessionStore
	brandMeta    portalBrandMeta
}

func (s *WebTemplateService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	template, err := resolveWebTemplate(s.templateRoot, s.code)
	if err != nil {
		return err
	}
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	if template.Secure {
		listener, err = wrapTLSListenerForTarget(listener, s.tlsProvider, target.Config)
		if err != nil {
			return err
		}
	}
	s.template = template
	s.canaryHashes = parseCanarySecretHashes(target.Config)
	s.sessions = newPortalSessionStore()
	if indexRaw, readErr := loadWebTemplateBrandBytes(template); readErr == nil {
		s.brandMeta = extractPortalBrandMeta(s.code, indexRaw)
	} else {
		s.brandMeta = portalBrandMeta{Title: s.code + " Console", BrandColor: "#165dff"}
	}
	s.traction = newTractionResolver(target.Config)
	defense := newAIDefense(target.Config)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, sinkForRequest(r, sink), defense)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

func (s *WebTemplateService) matchesCanarySecret(password, token string) bool {
	if len(s.canaryHashes) == 0 {
		return false
	}
	if password != "" {
		if _, ok := s.canaryHashes[sha256HexLower(password)]; ok {
			return true
		}
	}
	if token != "" {
		if _, ok := s.canaryHashes[sha256HexLower(token)]; ok {
			return true
		}
	}
	return false
}

func (s *WebTemplateService) activePortalSession(r *http.Request) (string, portalSession, bool) {
	cookie, err := r.Cookie(portalSessionCookieName)
	if err != nil || cookie == nil || strings.TrimSpace(cookie.Value) == "" {
		return "", portalSession{}, false
	}
	sess, ok := s.sessions.lookup(cookie.Value)
	return cookie.Value, sess, ok
}

func (s *WebTemplateService) handle(w http.ResponseWriter, r *http.Request, sink Sink, defense *aiDefense) {
	defer r.Body.Close()
	r, raw := readEvidence(w, r, 64<<10+1)
	if r == nil {
		return
	}
	truncated := len(raw) > 64<<10
	if truncated {
		raw = raw[:64<<10]
	}
	values := webRequestValues(r, raw)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	rawRequest, bodyBase64 := httpRequestSnapshot(r, raw, truncated)
	payload := map[string]any{
		"method": r.Method, "path": r.URL.RequestURI(), "host": r.Host, "scheme": scheme,
		"user_agent": r.UserAgent(), "headers": r.Header, "body": string(raw), "body_truncated": truncated,
		"template_code": s.code, "template_source": "honeypot-templates-server",
		"raw_request": rawRequest,
	}
	if bodyBase64 != "" {
		payload["body"] = "[binary body]"
		payload["body_base64"] = bodyBase64
	}
	attachArtifacts(payload, scheme, r.URL.RequestURI(), string(raw))
	username, password, token, mechanism := extractHTTPAuth(r, values)
	if username != "" || password != "" || token != "" {
		extras := map[string]any{"path": r.URL.Path}
		if token != "" {
			extras["token"] = token
		}
		attachAuthAttempt(payload, scheme, mechanism, username, password, extras)
	}

	canaryMatch := s.matchesCanarySecret(password, token)
	cookieToken, activeSess, hasActiveSess := s.activePortalSession(r)
	if canaryMatch || hasActiveSess {
		payload["canary_portal_session"] = true
	}

	sink(protocol.NewEvent("web.request", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), payload, "http", s.code, "web-template"))

	if username != "" || password != "" {
		credPayload := map[string]any{
			"username": username, "password": password, "mechanism": mechanism, "path": r.URL.Path,
			"template_code": s.code, "template_source": "honeypot-templates-server",
		}
		attachAuthAttempt(credPayload, scheme, mechanism, username, password, map[string]any{"path": r.URL.Path})
		sink(protocol.NewEvent("web.credential", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), credPayload, "credential", s.code, "web-template"))
	}

	if defense.limit(w, r, raw, sink) {
		return
	}

	// Logout clears any ephemeral Canary portal session and returns to login.
	if r.URL.Path == "/logout" && (hasActiveSess || cookieToken != "") {
		s.sessions.revoke(cookieToken)
		clearPortalSessionCookie(w)
		applyWebTemplateSecurityHeaders(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", "/")
		w.WriteHeader(http.StatusFound)
		return
	}

	// Case A: Canary credential match or active Canary portal session -> render
	// category-matched read-only authenticated admin workspace.
	if canaryMatch || hasActiveSess {
		portalUser := activeSess.username
		if canaryMatch {
			portalUser = username
			if strings.TrimSpace(portalUser) == "" {
				portalUser = "operator"
			}
			newToken := s.sessions.create(portalUser)
			setPortalSessionCookie(w, newToken)
		}
		workspaceHTML := renderCanaryPortalWorkspace(s.code, s.brandMeta, portalUser, r.URL.Query().Get("tab"))
		applyWebTemplateSecurityHeaders(w.Header())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(workspaceHTML)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, workspaceHTML)
		}
		return
	}

	asset, explicitMethodMatch, err := s.resolveRequestAsset(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	response := readWebTemplateResponse(asset + ".res")
	copyWebTemplateHeaders(w.Header(), response.Headers, r)
	applyWebTemplateSecurityHeaders(w.Header())

	// Case B: Non-Canary credential POST that did not match an explicit POST__ static
	// route -> if index contains <!--HONEYNET_AUTH_NOTICE-->, inject native inline alert.
	if r.Method == http.MethodPost && (username != "" || password != "") && !explicitMethodMatch {
		if indexBytes, readErr := os.ReadFile(asset); readErr == nil {
			if rendered, injected := injectInlineAuthNotice(indexBytes); injected {
				if w.Header().Get("Content-Type") == "" {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Length", strconv.Itoa(len(rendered)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(rendered)
				return
			}
		}
	}

	if w.Header().Get("Content-Type") == "" {
		extensionPath := strings.SplitN(filepath.ToSlash(asset), "？", 2)[0]
		contentType := mime.TypeByExtension(filepath.Ext(extensionPath))
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		w.Header().Set("Content-Type", contentType)
	}
	file, err := os.Open(asset)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	status := response.Status
	if status < 200 || status > 599 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, file)
	}
}

func (s *WebTemplateService) resolveRequestAsset(r *http.Request) (string, bool, error) {
	requestPath := strings.ReplaceAll(r.URL.Path, "\\", "/")
	if strings.ContainsRune(requestPath, '\x00') || strings.HasSuffix(requestPath, ".req") || strings.HasSuffix(requestPath, ".res") {
		return "", false, os.ErrNotExist
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+requestPath), "/")
	type assetCandidate struct {
		rel            string
		explicitMethod bool
	}
	candidates := make([]assetCandidate, 0, 6)
	if cleaned == "." || cleaned == "" {
		candidates = append(candidates, assetCandidate{rel: s.template.Index})
	} else {
		if r.URL.RawQuery != "" {
			candidates = append(candidates, assetCandidate{rel: cleaned + "？" + r.URL.RawQuery})
		}
		base := path.Base(cleaned)
		directory := path.Dir(cleaned)
		methodPath := path.Join(directory, r.Method+"__"+base, "index.html")
		candidates = append(candidates,
			assetCandidate{rel: methodPath, explicitMethod: true},
			assetCandidate{rel: cleaned},
		)
	}
	for _, candidate := range candidates {
		resolved, err := containedFile(s.template.Root, candidate.rel)
		if err == nil {
			return resolved, candidate.explicitMethod, nil
		}
		resolved, err = containedFile(s.template.Root, path.Join(candidate.rel, "index.html"))
		if err == nil {
			return resolved, candidate.explicitMethod, nil
		}
	}
	// Web templates frequently post credentials or bootstrap requests to a
	// dynamic endpoint without shipping a matching static response. Keep any
	// explicit METHOD__ route authoritative, then preserve the decoy page for
	// unmatched mutations instead of navigating the visitor to a bare 404.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		resolved, err := containedFile(s.template.Root, s.template.Index)
		return resolved, false, err
	}
	return "", false, os.ErrNotExist
}

func containedFile(root, candidate string) (string, error) {
	if !safeRelative(candidate) {
		return "", os.ErrPermission
	}
	resolved := filepath.Join(root, filepath.FromSlash(candidate))
	resolved, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", os.ErrNotExist
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", os.ErrPermission
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", os.ErrNotExist
	}
	return resolved, nil
}

type webTemplateResponse struct {
	Status  int
	Headers map[string]string
}

func readWebTemplateResponse(file string) webTemplateResponse {
	raw, err := os.ReadFile(file)
	if err != nil {
		return webTemplateResponse{}
	}
	values := make(map[string]any)
	if json.Unmarshal(raw, &values) != nil {
		return webTemplateResponse{}
	}
	result := webTemplateResponse{Headers: make(map[string]string)}
	for key, value := range values {
		text := fmt.Sprint(value)
		if strings.EqualFold(key, "status-code") {
			result.Status, _ = strconv.Atoi(text)
			continue
		}
		result.Headers[key] = text
	}
	return result
}

func loadWebTemplateBrandBytes(template resolvedWebTemplate) ([]byte, error) {
	indexPath := filepath.Join(template.Root, filepath.FromSlash(template.Index))
	res := readWebTemplateResponse(indexPath + ".res")
	if res.Status >= 300 && res.Status < 400 {
		for k, v := range res.Headers {
			if strings.EqualFold(k, "location") {
				if parsed, err := url.Parse(strings.TrimSpace(v)); err == nil {
					cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(parsed.Path, "\\", "/")), "/")
					var candidates []string
					if cleaned != "" && cleaned != "." {
						if parsed.RawQuery != "" {
							candidates = append(candidates, cleaned+"？"+parsed.RawQuery)
						}
						candidates = append(candidates, cleaned, path.Join(cleaned, "index.html"))
					}
					for _, rel := range candidates {
						if targetFile, err := containedFile(template.Root, rel); err == nil {
							if targetRaw, readErr := os.ReadFile(targetFile); readErr == nil {
								return targetRaw, nil
							}
						}
					}
				}
				break
			}
		}
	}
	return os.ReadFile(indexPath)
}

func copyWebTemplateHeaders(destination http.Header, source map[string]string, request *http.Request) {
	for name, value := range source {
		switch strings.ToLower(name) {
		case "content-length", "content-encoding", "transfer-encoding", "connection", "date":
			continue
		case "location":
			if parsed, err := url.Parse(value); err == nil && parsed.IsAbs() {
				value = parsed.RequestURI()
			}
		}
		destination.Set(name, value)
	}
}

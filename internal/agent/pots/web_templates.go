package pots

import (
	"bytes"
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

const unmatchedWebMutationJSON = `{"code":500,"status":false,"success":false,"msg":"用户名或密码错误","message":"Invalid username or password"}`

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
	s.traction = newTractionResolver(target.Config)
	defense := newAIDefense(target.Config)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, sinkForRequest(r, sink), defense)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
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

	sink(protocol.NewEvent("web.request", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), payload, "http", s.code, "web-template"))

	if username != "" || password != "" {
		credPayload := map[string]any{
			"username": username, "password": password, "mechanism": mechanism, "path": r.URL.Path,
			"template_code": s.code, "template_source": "honeypot-templates-server",
		}
		extras := map[string]any{"path": r.URL.Path}
		if token != "" {
			extras["token"] = token
		}
		attachAuthAttempt(credPayload, scheme, mechanism, username, password, extras)
		sink(protocol.NewEvent("web.credential", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), credPayload, "credential", s.code, "web-template"))
	}

	if defense.limit(w, r, raw, sink) {
		return
	}

	asset, matched, err := s.resolveRequestAsset(r)
	if err != nil {
		if !matched && r.Method != http.MethodGet && r.Method != http.MethodHead && isXHRJSONRequest(r) {
			writeUnmatchedXHRJSON(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	if !matched && r.Method != http.MethodGet && r.Method != http.MethodHead && isXHRJSONRequest(r) {
		writeUnmatchedXHRJSON(w, r)
		return
	}

	file, err := os.Open(asset)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()

	info, statErr := file.Stat()
	var headBuf [512]byte
	n, readErr := io.ReadFull(file, headBuf[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		http.NotFound(w, r)
		return
	}
	head := headBuf[:n]

	response := readWebTemplateResponse(asset + ".res")
	copyWebTemplateHeaders(w.Header(), response.Headers, r)
	if w.Header().Get("Content-Type") == "" {
		contentType := inferWebAssetContentType(asset, head)
		if strings.Contains(strings.ToLower(contentType), "charset=utf-8") {
			head = readCharsetSample(file, head)
			complete := len(head) < webCharsetSniffLimit || (statErr == nil && int64(len(head)) >= info.Size())
			contentType = applyLegacyCharset(contentType, head, complete)
		}
		w.Header().Set("Content-Type", contentType)
	}
	if statErr == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	status := response.Status
	if status < 200 || status > 599 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		if len(head) > 0 {
			_, _ = w.Write(head)
		}
		_, _ = io.Copy(w, file)
	}
}

func isXHRJSONRequest(r *http.Request) bool {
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

func writeUnmatchedXHRJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(unmatchedWebMutationJSON)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, unmatchedWebMutationJSON)
	}
}

func isBlockedWebTemplatePath(rawPath string) bool {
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
		case "meta.json", "web-inf", "meta-inf":
			return true
		}
	}
	return false
}

func (s *WebTemplateService) resolveRequestAsset(r *http.Request) (string, bool, error) {
	variants := webRequestPathVariants(r.URL.Path, r.URL.EscapedPath())
	if isBlockedWebTemplatePath(variants[0]) {
		return "", false, os.ErrNotExist
	}
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead
	xhrJSON := !isRead && isXHRJSONRequest(r)

	var candidates []string
	seen := make(map[string]bool)
	for _, requestPath := range variants {
		if isBlockedWebTemplatePath(requestPath) {
			continue
		}
		cleaned := strings.TrimPrefix(path.Clean("/"+requestPath), "/")
		for _, candidate := range webPathCandidates(cleaned, r.Method, r.URL.RawQuery, s.template.Index, isRead, xhrJSON) {
			if !seen[candidate] {
				seen[candidate] = true
				candidates = append(candidates, candidate)
			}
		}
	}
	// Relative references inside a nested index (for example
	// core/auth/login/index.html requesting ../../jsi18n) resolve above the
	// served root; retry misses beneath each ancestor of the index.
	var nested []string
	for _, ancestor := range indexAncestorDirs(s.template.Index) {
		for _, candidate := range candidates {
			if candidate == s.template.Index {
				continue
			}
			if joined := path.Join(ancestor, candidate); !seen[joined] {
				seen[joined] = true
				nested = append(nested, joined)
			}
		}
	}
	// Exact matches always win; the case-insensitive directory scan only runs
	// once every exact candidate has missed.
	for _, lookup := range []func(string, string) (string, error){containedFileExact, containedFile} {
		for _, group := range [][]string{candidates, nested} {
			for _, candidate := range group {
				if resolved, err := lookup(s.template.Root, candidate); err == nil {
					return resolved, true, nil
				}
				if resolved, err := lookup(s.template.Root, path.Join(candidate, "index.html")); err == nil {
					return resolved, true, nil
				}
			}
		}
	}
	// Web templates frequently post credentials or bootstrap requests to a
	// dynamic endpoint without shipping a matching static response. Keep any
	// explicit METHOD__ route authoritative, return structured JSON on unmatched
	// XHR/JSON mutations, and preserve the decoy index page for browser form POSTs.
	if !isRead {
		resolved, err := containedFile(s.template.Root, s.template.Index)
		return resolved, false, err
	}
	return "", false, os.ErrNotExist
}

// webPathCandidates lists the on-disk candidates for one cleaned request path
// in priority order: query-addressed captures, METHOD__ routes, then the path.
func webPathCandidates(cleaned, method, rawQuery, index string, isRead, xhrJSON bool) []string {
	if cleaned == "." || cleaned == "" {
		if isRead {
			return []string{index}
		}
		return nil
	}
	var out []string
	base := path.Base(cleaned)
	directory := path.Dir(cleaned)
	if isRead && rawQuery != "" {
		for _, qCand := range queryAssetCandidates(cleaned, directory, base, rawQuery) {
			if !isBlockedWebTemplatePath(qCand) {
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

func queryAssetCandidates(cleaned, directory, base, rawQuery string) []string {
	variants := webQueryVariants(rawQuery)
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

// containedFile resolves candidate beneath root, falling back to a
// case-insensitive segment match when the exact path does not exist.
func containedFile(root, candidate string) (string, error) {
	resolved, err := containedFileExact(root, candidate)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return resolved, err
	}
	folded, ok := resolveCaseInsensitive(root, candidate)
	if !ok {
		return "", os.ErrNotExist
	}
	return containedFileExact(root, folded)
}

func containedFileExact(root, candidate string) (string, error) {
	if !safeRelative(candidate) || isBlockedWebTemplatePath(candidate) {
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
	if isBlockedWebTemplatePath(filepath.ToSlash(relative)) {
		return "", os.ErrPermission
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", os.ErrNotExist
	}
	return resolved, nil
}

func inferWebAssetContentType(assetPath string, head []byte) string {
	if ct := detectBinaryImageMagic(head); ct != "" {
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
	case (ext == ".cgi" || strings.Contains(baseName, "jsi18n")) && headLooksLikeJS(head):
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

	if ext == "" && headLooksLikeJS(head) {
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

func detectBinaryImageMagic(head []byte) string {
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

func headLooksLikeJS(head []byte) bool {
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

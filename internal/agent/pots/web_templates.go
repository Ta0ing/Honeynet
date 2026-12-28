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

	agentconfig "github.com/honeynet/honeynet/internal/agent/config"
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
			return &WebTemplateService{
				code:         code,
				templateRoot: resolveTemplateRoot(provider),
				bundleRoot:   resolveWebBundleRoot(provider),
				tlsProvider:  provider,
			}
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
	code           string
	templateRoot   string
	bundleRoot     string
	tlsProvider    TLSProvider
	template       resolvedWebTemplate
	isWebBundle    bool
	webBundleSHA   string
	stripPoweredBy bool
}

func (s *WebTemplateService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	var (
		template resolvedWebTemplate
		err      error
	)
	if bundleDir := strings.TrimSpace(configString(target.Config, "web_bundle_dir", "")); bundleDir != "" {
		template, err = resolveWebBundle(s.bundleRoot, s.code, bundleDir, target.Config)
		if err != nil {
			return err
		}
		s.isWebBundle = true
		s.webBundleSHA = strings.TrimSpace(configString(target.Config, "web_bundle_sha256", ""))
	} else {
		template, err = resolveWebTemplate(s.templateRoot, s.code)
		if err != nil {
			return err
		}
		s.isWebBundle = false
		s.webBundleSHA = ""
	}
	s.stripPoweredBy = s.isWebBundle || target.Config["strip_powered_by"] == true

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
	customServer := sanitizeHeaderOrSubject(configString(target.Config, "server_header", ""), "")
	faviconMMH3 := readTemplateFaviconMMH3(template.Root)
	classifier := newWebActorClassifier(target, template.Secure && profileOffersH2(target.Config), customServer, faviconMMH3)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, sinkForRequest(r, sink), defense, classifier, customServer)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

func resolveWebBundle(configuredRoot, code, rawBundleDir string, cfg map[string]any) (resolvedWebTemplate, error) {
	if rawBundleDir == "" || strings.ContainsRune(rawBundleDir, '\x00') || !filepath.IsAbs(rawBundleDir) {
		return resolvedWebTemplate{}, errors.New("web_bundle_dir must be a non-empty absolute directory path")
	}
	cleanBundle := filepath.Clean(rawBundleDir)

	var candidateRoots []string
	if strings.TrimSpace(configuredRoot) != "" {
		candidateRoots = []string{filepath.Clean(configuredRoot)}
	} else {
		stateDir := agentconfig.DefaultStateDir()
		candidateRoots = []string{
			filepath.Join(stateDir, "web-bundles"),
			filepath.Join(stateDir, "bundles"),
		}
	}

	resolvedBundle, err := verifyContainedDirNoSymlinkEscape(candidateRoots, cleanBundle)
	if err != nil {
		return resolvedWebTemplate{}, fmt.Errorf("invalid web_bundle_dir: %w", err)
	}

	indexName := "index.html"
	rootRel := ""
	subDir := ""
	secure := cfg["https"] == true || cfg["tls"] == true || strings.TrimSpace(configString(cfg, "tls_profile", "")) != ""

	for _, manifestName := range []string{"config.json", "manifest.json"} {
		manifestPath := filepath.Join(resolvedBundle, manifestName)
		if info, statErr := os.Lstat(manifestPath); statErr == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			if raw, readErr := os.ReadFile(manifestPath); readErr == nil {
				var entry webTemplateConfig
				if json.Unmarshal(raw, &entry) == nil && (entry.Root != "" || entry.Index != "") {
					if entry.Root != "" && safeRelative(entry.Root) {
						rootRel = entry.Root
					}
					if entry.Index != "" && safeRelative(entry.Index) {
						indexName = entry.Index
					}
					if templateBool(entry.HTTPS) {
						secure = true
					}
				} else {
					// Also support honeypot-templates-server / webclone manifest format:
					// { "<svc>": { "root": "root", "index": "index.html", "https": ... } }
					var keyed map[string]webTemplateConfig
					if json.Unmarshal(raw, &keyed) == nil && len(keyed) > 0 {
						var chosenKey string
						var chosen webTemplateConfig
						if candidate, ok := keyed[code]; ok {
							chosenKey, chosen = code, candidate
						} else if len(keyed) == 1 {
							for k, v := range keyed {
								chosenKey, chosen = k, v
							}
						}
						if chosenKey != "" && safeRelative(chosenKey) {
							subDir = chosenKey
							if chosen.Root != "" && safeRelative(chosen.Root) {
								rootRel = chosen.Root
							}
							if chosen.Index != "" && safeRelative(chosen.Index) {
								indexName = chosen.Index
							}
							if templateBool(chosen.HTTPS) {
								secure = true
							}
						}
					}
				}
			}
			break
		}
	}

	var serveRoot string
	if rootRel != "" {
		base := resolvedBundle
		if subDir != "" {
			base = filepath.Join(resolvedBundle, filepath.FromSlash(subDir))
		}
		candidate := filepath.Join(base, filepath.FromSlash(rootRel))
		if verified, err := verifyContainedDirNoSymlinkEscape([]string{resolvedBundle}, candidate); err == nil {
			serveRoot = verified
		} else {
			return resolvedWebTemplate{}, fmt.Errorf("web_bundle_dir manifest root escape rejected: %w", err)
		}
	} else if info, statErr := os.Lstat(filepath.Join(resolvedBundle, "root")); statErr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		serveRoot = filepath.Join(resolvedBundle, "root")
	} else {
		serveRoot = resolvedBundle
	}

	resolvedIndex, err := containedFileExact(serveRoot, indexName)
	if err != nil {
		return resolvedWebTemplate{}, fmt.Errorf("web_bundle_dir index %q unavailable: %w", indexName, err)
	}
	indexInfo, lstatErr := os.Lstat(resolvedIndex)
	if lstatErr != nil || indexInfo.Mode()&os.ModeSymlink != 0 || !indexInfo.Mode().IsRegular() {
		return resolvedWebTemplate{}, errors.New("web_bundle_dir index cannot be a symlink")
	}

	return resolvedWebTemplate{
		Code:   code,
		Root:   serveRoot,
		Index:  filepath.ToSlash(indexName),
		Secure: secure,
	}, nil
}

func verifyContainedDirNoSymlinkEscape(allowedRoots []string, targetDir string) (string, error) {
	for _, root := range allowedRoots {
		if root == "" || !filepath.IsAbs(root) {
			continue
		}
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		rootInfo, err := os.Stat(resolvedRoot)
		if err != nil || !rootInfo.IsDir() {
			continue
		}
		resolvedTarget, err := filepath.EvalSymlinks(targetDir)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(resolvedRoot, resolvedTarget)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		// Walk each relative path component under resolvedRoot to ensure no symlink
		// was traversed inside the bundles directory itself.
		cursor := resolvedRoot
		symlinkClean := true
		for _, segment := range strings.Split(rel, string(filepath.Separator)) {
			if segment == "" || segment == "." {
				continue
			}
			cursor = filepath.Join(cursor, segment)
			info, lstatErr := os.Lstat(cursor)
			if lstatErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				symlinkClean = false
				break
			}
		}
		if !symlinkClean {
			continue
		}
		return resolvedTarget, nil
	}
	return "", errors.New("directory must be a symlink-free subdirectory under the agent web-bundles root")
}

func readTemplateFaviconMMH3(root string) int32 {
	favPath, err := containedFileExact(root, "favicon.ico")
	if err != nil {
		return 0
	}
	f, err := os.Open(favPath)
	if err != nil {
		return 0
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil || len(raw) == 0 || len(raw) > 256<<10 {
		return 0
	}
	return ComputeFaviconMMH3(raw)
}

func (s *WebTemplateService) handle(w http.ResponseWriter, r *http.Request, sink Sink, defense *aiDefense, classifier *webActorClassifier, customServer string) {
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
	templateSource := "honeypot-templates-server"
	if s.isWebBundle {
		templateSource = "web_bundle"
	}
	rawRequest, bodyBase64 := httpRequestSnapshot(r, raw, truncated)
	emitRequest := func(assessment protocol.ClientAssessment) (string, string, string, string) {
		payload := map[string]any{
			"method": r.Method, "path": r.URL.RequestURI(), "host": r.Host, "scheme": scheme,
			"user_agent": r.UserAgent(), "headers": r.Header, "body": string(raw), "body_truncated": truncated,
			"template_code": s.code, "template_source": templateSource,
			"raw_request": rawRequest,
		}
		if s.webBundleSHA != "" {
			payload["web_bundle_sha256"] = s.webBundleSHA
		}
		if bodyBase64 != "" {
			payload["body"] = "[binary body]"
			payload["body_base64"] = bodyBase64
		}
		attachHTTPForwardedAudit(r, payload)
		attachArtifacts(payload, scheme, r.URL.RequestURI(), string(raw))
		username, password, token, mechanism := extractHTTPAuth(r, values)
		if username != "" || password != "" || token != "" {
			extras := map[string]any{"path": r.URL.Path}
			if token != "" {
				extras["token"] = token
			}
			attachAuthAttempt(payload, scheme, mechanism, username, password, extras)
		}

		ev := protocol.NewEvent("web.request", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), payload, "http", s.code, "web-template")
		protocol.AttachClientAssessment(&ev, assessment)
		sink(ev)

		if username != "" || password != "" {
			credPayload := map[string]any{
				"username": username, "password": password, "mechanism": mechanism, "path": r.URL.Path,
				"template_code": s.code, "template_source": templateSource,
			}
			if s.webBundleSHA != "" {
				credPayload["web_bundle_sha256"] = s.webBundleSHA
			}
			extras := map[string]any{"path": r.URL.Path}
			if token != "" {
				extras["token"] = token
			}
			attachAuthAttempt(credPayload, scheme, mechanism, username, password, extras)
			sink(protocol.NewEvent("web.credential", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), credPayload, "credential", s.code, "web-template"))
		}
		return username, password, token, mechanism
	}

	if classifier.HandleControlRoute(w, r, raw, sink, func(ca protocol.ClientAssessment) {
		_, _, _, _ = emitRequest(ca)
	}) {
		return
	}

	assessment := classifier.AssessRequest(r)
	username, password, token, _ := emitRequest(assessment)

	if defense.limit(w, r, raw, sink) {
		return
	}

	if classifier != nil && classifier.enableCrawlerTrap && r.URL.Path == "/robots.txt" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		var existingRobots []byte
		if robotsFile, err := containedFileExact(s.template.Root, "robots.txt"); err == nil {
			existingRobots, _ = os.ReadFile(robotsFile)
		}
		if classifier.ServeRobotsTxt(w, r, existingRobots) {
			return
		}
	}

	hasAuth := username != "" || password != "" || token != ""
	asset, matched, err := s.resolveRequestAsset(r)
	if err != nil {
		if !matched && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if isWebAuthMutation(r, hasAuth) {
				writeWebTemplateAuthFailure(w, r, s.code)
			} else {
				writeWebTemplateProbeError(w, r, s.code)
			}
			return
		}
		writeWebTemplateProbeError(w, r, s.code)
		return
	}
	if !matched && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !isWebAuthMutation(r, hasAuth) {
			writeWebTemplateProbeError(w, r, s.code)
			return
		}
		if isStructuredMutationRequest(r) {
			writeWebTemplateAuthFailure(w, r, s.code)
			return
		}
	}

	file, err := os.Open(asset)
	if err != nil {
		writeWebTemplateProbeError(w, r, s.code)
		return
	}
	defer file.Close()

	info, statErr := file.Stat()
	var headBuf [512]byte
	n, readErr := io.ReadFull(file, headBuf[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		writeWebTemplateProbeError(w, r, s.code)
		return
	}
	head := headBuf[:n]

	response := readWebTemplateResponse(asset + ".res")
	copyWebTemplateHeaders(w.Header(), response.Headers, r, s.stripPoweredBy)
	if customServer != "" && w.Header().Get("Server") == "" {
		w.Header().Set("Server", customServer)
	}
	if w.Header().Get("Content-Type") == "" {
		contentType := inferWebAssetContentType(asset, head)
		if strings.Contains(strings.ToLower(contentType), "charset=utf-8") {
			head = readCharsetSample(file, head)
			complete := len(head) < webCharsetSniffLimit || (statErr == nil && int64(len(head)) >= info.Size())
			contentType = applyLegacyCharset(contentType, head, complete)
		}
		w.Header().Set("Content-Type", contentType)
	}
	status := response.Status
	if status < 200 || status > 599 {
		status = http.StatusOK
	}

	contentTypeLower := strings.ToLower(w.Header().Get("Content-Type"))
	if classifier.EnabledHTMLInjection() && status == http.StatusOK && strings.Contains(contentTypeLower, "text/html") && (statErr != nil || info.Size() <= maxHTMLInjectBytes) {
		rest, _ := io.ReadAll(io.LimitReader(file, maxHTMLInjectBytes))
		fullBody := make([]byte, 0, len(head)+len(rest))
		fullBody = append(fullBody, head...)
		fullBody = append(fullBody, rest...)
		injected := classifier.InjectHTML(fullBody)
		w.Header().Set("Content-Length", strconv.Itoa(len(injected)))
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(injected)
		}
		return
	}

	if statErr == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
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

func isBlockedWebTemplatePath(rawPath string) bool {
	if strings.ContainsRune(rawPath, '\x00') {
		return true
	}
	normalized := strings.ReplaceAll(rawPath, "\\", "/")
	cleaned := path.Clean("/" + normalized)
	lower := strings.ToLower(cleaned)
	for _, suffix := range []string{".req", ".res", ".readme", ".md", ".bak", ".old", ".swp", ".orig", ".tmp"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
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
	xhrJSON := !isRead && isStructuredMutationRequest(r)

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

func copyWebTemplateHeaders(destination http.Header, source map[string]string, request *http.Request, stripPoweredBy bool) {
	for name, value := range source {
		switch strings.ToLower(name) {
		case "content-length", "content-encoding", "transfer-encoding", "connection", "date":
			continue
		case "x-powered-by":
			if stripPoweredBy {
				continue
			}
		case "location":
			if parsed, err := url.Parse(value); err == nil && parsed.IsAbs() {
				value = parsed.RequestURI()
			}
		}
		destination.Set(name, value)
	}
}

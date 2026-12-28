package webclone

import (
	"bytes"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// BannedBeaconPatterns enumerates third-party analytics, tracking beacons, and
// browser save comments that must be stripped and rejected by ValidateBundle.
var BannedBeaconPatterns = []string{
	"pv.sohu.com",
	"zhugeio",
	"hm.baidu.com",
	"baidu.com/hm.js",
	"cnzz.com",
	"google-analytics.com",
	"googletagmanager.com",
	"gtag/js",
	"connect.facebook.net",
	"doubleclick.net",
	"sentry.io",
	"cdn.ravenjs.com",
	"hotjar.com",
	"mixpanel.com",
	"segment.io",
	"amplitude.com",
	"matomo",
	"statcounter.com",
	"growingio",
	"sensorsdata",
	"umeng.com",
	"51.la",
	"clarity.ms",
	"saved from url=",
}

var (
	reSourceMapJS    = regexp.MustCompile(`(?im)//[#@]\s*sourceMappingURL=[^\r\n]*`)
	reSourceMapCSS   = regexp.MustCompile(`(?is)/\*[#@]\s*sourceMappingURL=.*?\*/`)
	reCSSURL         = regexp.MustCompile(`(?i)url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)`)
	reCSSImport      = regexp.MustCompile(`(?i)@import\s+(?:url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)|"([^"]*)"|'([^']*)')\s*;?`)
	reHeaderName     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	reIPv4Literal    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reJSONLoginPath  = regexp.MustCompile(`["'](/[a-zA-Z0-9_./-]*(?:login|signin|auth|session|token)[a-zA-Z0-9_./-]*)["']`)
	reExtURLAttr     = regexp.MustCompile(`(?i)^(?:https?:)?//`)
	reTokenFieldName = regexp.MustCompile(`(?i)(csrf|xsrf|token|nonce|authenticity|captcha|verify|otp|mfa)`)
	reUserFieldName  = regexp.MustCompile(`(?i)(user|uname|account|email|mail|login|uid|phone|mobile|name)`)
	rePassFieldName  = regexp.MustCompile(`(?i)(pass|pwd|passwd|secret)`)
	reMapRefSuffix   = regexp.MustCompile(`(?i)\.(?:js|css)\.map(?:$|[?#\s"'])`)
	reSavedFromURL   = regexp.MustCompile(`(?is)saved\s+from\s+url=`)
)

// FormCaptureProfile describes the detected login form and JSON login hints.
type FormCaptureProfile struct {
	ActionPath         string   `json:"action_path"`
	Method             string   `json:"method"`
	UsernameFields     []string `json:"username_fields"`
	PasswordFields     []string `json:"password_fields"`
	TokenFields        []string `json:"token_fields"`
	CaptureFields      []string `json:"capture_fields"`
	JSONLoginEndpoints []string `json:"json_login_endpoints,omitempty"`
}

// ErrorProfile describes the heterogeneous authentication-failure response metadata.
type ErrorProfile struct {
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Language    string `json:"language"`
	Body        string `json:"body"`
}

// HasResidualBeacon returns the matched banned beacon/tracking substring if present.
func HasResidualBeacon(raw []byte) (string, bool) {
	lower := strings.ToLower(string(raw))
	for _, pat := range BannedBeaconPatterns {
		if strings.Contains(lower, pat) {
			return pat, true
		}
	}
	return "", false
}

func isBeaconURL(raw string) bool {
	lower := strings.ToLower(raw)
	for _, pat := range BannedBeaconPatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func normalizeURISchemePrefix(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), 40))
	for _, r := range raw {
		if r <= 0x20 || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		if b.Len() >= 40 {
			break
		}
	}
	return b.String()
}

func isDangerousURI(raw string, allowSafeDataMedia bool) bool {
	norm := normalizeURISchemePrefix(raw)
	if strings.HasPrefix(norm, "javascript:") || strings.HasPrefix(norm, "vbscript:") {
		return true
	}
	if strings.HasPrefix(norm, "data:") {
		if !allowSafeDataMedia {
			return true
		}
		for _, pfx := range []string{
			"data:image/png",
			"data:image/jpeg",
			"data:image/jpg",
			"data:image/gif",
			"data:image/webp",
			"data:image/x-icon",
			"data:image/vnd.microsoft.icon",
			"data:image/bmp",
			"data:font/woff",
			"data:font/woff2",
			"data:font/ttf",
			"data:font/otf",
			"data:application/font-woff",
			"data:application/font-woff2",
			"data:application/x-font-woff",
			"data:application/x-font-ttf",
		} {
			if strings.HasPrefix(norm, pfx) && (len(norm) == len(pfx) || norm[len(pfx)] == ';' || norm[len(pfx)] == ',') {
				return false
			}
		}
		return true
	}
	return false
}

func hasDangerousSrcsetURI(val string) bool {
	norm := normalizeURISchemePrefix(val)
	if strings.Contains(norm, "javascript:") || strings.Contains(norm, "vbscript:") {
		return true
	}
	for rest := val; rest != ""; {
		trimmed := strings.TrimSpace(rest)
		if strings.HasPrefix(normalizeURISchemePrefix(trimmed), "data:") {
			// Check the MIME prefix of this data URI candidate, then skip past its payload comma and next descriptor separator.
			if isDangerousURI(trimmed, true) {
				return true
			}
			comma := strings.IndexByte(trimmed, ',')
			if comma < 0 {
				return true
			}
			after := trimmed[comma+1:]
			nextComma := strings.IndexByte(after, ',')
			if nextComma < 0 {
				break
			}
			rest = after[nextComma+1:]
			continue
		}
		nextComma := strings.IndexByte(trimmed, ',')
		if nextComma < 0 {
			break
		}
		rest = trimmed[nextComma+1:]
	}
	return false
}

func isExternalURL(raw string, base *url.URL) bool {
	s := strings.TrimSpace(raw)
	norm := normalizeURISchemePrefix(s)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(norm, "data:") ||
		strings.HasPrefix(norm, "mailto:") || strings.HasPrefix(norm, "javascript:") || strings.HasPrefix(norm, "vbscript:") {
		return false
	}
	if reExtURLAttr.MatchString(s) {
		if base == nil {
			return true
		}
		ref, err := url.Parse(s)
		if err != nil {
			return true
		}
		resolved := base.ResolveReference(ref)
		return !SameOrigin(base, resolved)
	}
	if strings.Contains(s, "://") {
		if base == nil {
			return true
		}
		ref, err := url.Parse(s)
		if err != nil {
			return true
		}
		return !SameOrigin(base, ref)
	}
	return false
}

// StripSourceMaps removes JS/CSS sourceMappingURL comments.
func StripSourceMaps(raw []byte) []byte {
	out := reSourceMapJS.ReplaceAll(raw, nil)
	out = reSourceMapCSS.ReplaceAll(out, nil)
	return out
}

// SanitizeHTML parses HTML via golang.org/x/net/html, removes third-party beacons,
// external references, saved-from-url comments, .map references, CSP meta tags,
// and (by default) scripts; rewrites asset URLs via assetMap and form actions to
// local relative paths.
func SanitizeHTML(raw []byte, base *url.URL, allowSameOriginScripts bool, formAction string, assetMap map[string]string) ([]byte, []string) {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		// Fallback minimal cleaning on malformed bytes.
		cleaned := StripSourceMaps(raw)
		return cleaned, []string{"html_parse_fallback"}
	}
	var stripped []string
	sanitizeNode(doc, base, allowSameOriginScripts, formAction, assetMap, &stripped)
	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return StripSourceMaps(raw), append(stripped, "html_render_fallback")
	}
	out := StripSourceMaps(buf.Bytes())
	return out, uniqueSorted(stripped)
}

func sanitizeNode(n *html.Node, base *url.URL, allowScripts bool, formAction string, assetMap map[string]string, stripped *[]string) {
	for child := n.FirstChild; child != nil; {
		next := child.NextSibling

		switch child.Type {
		case html.CommentNode:
			low := strings.ToLower(child.Data)
			if reSavedFromURL.MatchString(low) || strings.Contains(low, "sourcemappingurl") || isBeaconURL(low) {
				*stripped = append(*stripped, "comment:tracking_or_saved_from_url")
				n.RemoveChild(child)
				child = next
				continue
			}

		case html.ElementNode:
			tag := strings.ToLower(child.Data)
			if shouldDropElement(child, tag, base, allowScripts, stripped) {
				n.RemoveChild(child)
				child = next
				continue
			}
			sanitizeElementAttrs(child, tag, base, formAction, assetMap, stripped)
			if tag == "style" {
				for tc := child.FirstChild; tc != nil; tc = tc.NextSibling {
					if tc.Type == html.TextNode {
						tc.Data = string(SanitizeCSS([]byte(tc.Data), base, assetMap, stripped))
					}
				}
			}
		}

		sanitizeNode(child, base, allowScripts, formAction, assetMap, stripped)
		child = next
	}
}

func shouldDropElement(n *html.Node, tag string, base *url.URL, allowScripts bool, stripped *[]string) bool {
	switch tag {
	case "meta":
		httpEquiv := strings.ToLower(strings.TrimSpace(getAttr(n, "http-equiv")))
		switch httpEquiv {
		case "content-security-policy", "content-security-policy-report-only", "x-frame-options":
			*stripped = append(*stripped, "meta:"+httpEquiv)
			return true
		case "refresh":
			content := getAttr(n, "content")
			if idx := strings.Index(strings.ToLower(content), "url="); idx >= 0 {
				target := strings.Trim(strings.TrimSpace(content[idx+4:]), `"'`)
				if isDangerousURI(target, false) || isExternalURL(target, base) || isBeaconURL(target) {
					*stripped = append(*stripped, "meta:refresh_external")
					return true
				}
			}
		}

	case "script":
		src := strings.TrimSpace(getAttr(n, "src"))
		if src != "" {
			if isBeaconURL(src) || isExternalURL(src, base) || reMapRefSuffix.MatchString(src) {
				*stripped = append(*stripped, "script:external_or_beacon:"+src)
				return true
			}
			if !allowScripts {
				*stripped = append(*stripped, "script:stripped_static:"+src)
				return true
			}
			return false
		}
		// Inline script.
		body := collectText(n)
		if !allowScripts || isBeaconURL(body) || reExtURLAttr.MatchString(body) || strings.Contains(strings.ToLower(body), "http://") || strings.Contains(strings.ToLower(body), "https://") {
			*stripped = append(*stripped, "script:inline_stripped")
			return true
		}

	case "link":
		rel := strings.ToLower(strings.TrimSpace(getAttr(n, "rel")))
		href := strings.TrimSpace(getAttr(n, "href"))
		if rel == "preconnect" || rel == "dns-prefetch" || rel == "sourcemap" {
			*stripped = append(*stripped, "link:"+rel)
			return true
		}
		if href != "" && (isDangerousURI(href, strings.Contains(rel, "icon")) || isBeaconURL(href) || isExternalURL(href, base) || reMapRefSuffix.MatchString(href)) {
			*stripped = append(*stripped, "link:external_or_beacon:"+href)
			return true
		}

	case "img", "iframe", "object", "embed", "source", "video", "audio":
		src := strings.TrimSpace(getAttr(n, "src"))
		if src == "" && tag == "object" {
			src = strings.TrimSpace(getAttr(n, "data"))
		}
		allowMediaData := tag == "img" || tag == "source" || tag == "video" || tag == "audio"
		if src != "" && (isDangerousURI(src, allowMediaData) || isBeaconURL(src) || isExternalURL(src, base)) {
			*stripped = append(*stripped, tag+":external_or_beacon:"+src)
			return true
		}

	case "noscript":
		// Drop noscript tracking pixels containing beacons/external URLs.
		if isBeaconURL(renderSubtree(n)) {
			*stripped = append(*stripped, "noscript:beacon")
			return true
		}
	}
	return false
}

func sanitizeElementAttrs(n *html.Node, tag string, base *url.URL, formAction string, assetMap map[string]string, stripped *[]string) {
	out := make([]html.Attribute, 0, len(n.Attr))
	for _, a := range n.Attr {
		key := strings.ToLower(a.Key)
		val := strings.TrimSpace(a.Val)

		// Drop SRI and crossorigin attributes so localized assets never fail integrity checks.
		if key == "integrity" || key == "crossorigin" {
			continue
		}

		// Drop inline event handlers when static/sanitized.
		if strings.HasPrefix(key, "on") && len(key) > 2 {
			*stripped = append(*stripped, "attr:"+key)
			continue
		}

		switch key {
		case "href", "xlink:href":
			if tag == "a" || tag == "area" {
				if isDangerousURI(val, false) {
					*stripped = append(*stripped, tag+":dangerous_href")
					a.Val = "#"
				} else if isBeaconURL(val) || isExternalURL(val, base) {
					*stripped = append(*stripped, "a:external_href:"+val)
					a.Val = "#"
				}
			} else if tag == "link" {
				allowIconData := strings.Contains(strings.ToLower(getAttr(n, "rel")), "icon")
				if isDangerousURI(val, allowIconData) {
					*stripped = append(*stripped, "link:dangerous_href")
					continue
				}
				a.Val = rewriteAssetURL(val, base, assetMap)
			} else if tag == "base" {
				*stripped = append(*stripped, "base:href")
				continue
			} else if isDangerousURI(val, false) {
				*stripped = append(*stripped, tag+":dangerous_href")
				continue
			}

		case "src", "data", "poster":
			allowMediaData := tag == "img" || tag == "source" || tag == "video" || tag == "audio" || key == "poster"
			if isDangerousURI(val, allowMediaData) {
				*stripped = append(*stripped, "attr:dangerous_"+key)
				continue
			}
			if isBeaconURL(val) || isExternalURL(val, base) {
				*stripped = append(*stripped, "attr:external_"+key+":"+val)
				continue
			}
			a.Val = rewriteAssetURL(val, base, assetMap)

		case "srcset":
			if hasDangerousSrcsetURI(val) || isBeaconURL(val) || isExternalURL(val, base) {
				*stripped = append(*stripped, "attr:srcset")
				continue
			}

		case "formaction":
			if isDangerousURI(val, false) {
				*stripped = append(*stripped, "attr:dangerous_formaction")
				continue
			}
			target := sanitizeLocalAction(val, base)
			if formAction != "" {
				target = formAction
			}
			if val != target {
				*stripped = append(*stripped, "form:action_rewritten")
			}
			a.Val = target

		case "action":
			if tag == "form" {
				target := sanitizeLocalAction(val, base)
				if formAction != "" {
					target = formAction
				}
				if val != target {
					*stripped = append(*stripped, "form:action_rewritten")
				}
				a.Val = target
			}

		case "style":
			a.Val = string(SanitizeCSS([]byte(val), base, assetMap, stripped))
		}
		out = append(out, a)
	}
	n.Attr = out
}

// SanitizeCSS strips source maps, external @import/url() references, and banned beacons,
// and rewrites localized asset references using assetMap.
func SanitizeCSS(raw []byte, base *url.URL, assetMap map[string]string, stripped *[]string) []byte {
	cleaned := StripSourceMaps(raw)
	cleaned = reCSSImport.ReplaceAllFunc(cleaned, func(match []byte) []byte {
		sub := reCSSImport.FindSubmatch(match)
		rawURL := firstSubmatch(sub[1:])
		if rawURL == "" {
			return match
		}
		if isDangerousURI(rawURL, false) || isBeaconURL(rawURL) || isExternalURL(rawURL, base) || reMapRefSuffix.MatchString(rawURL) {
			if stripped != nil {
				*stripped = append(*stripped, "css:import:"+rawURL)
			}
			return nil
		}
		rewritten := rewriteAssetURL(rawURL, base, assetMap)
		return []byte(`@import url("` + rewritten + `");`)
	})
	cleaned = reCSSURL.ReplaceAllFunc(cleaned, func(match []byte) []byte {
		sub := reCSSURL.FindSubmatch(match)
		rawURL := firstSubmatch(sub[1:])
		if rawURL == "" {
			return match
		}
		if strings.HasPrefix(normalizeURISchemePrefix(rawURL), "data:") {
			if isDangerousURI(rawURL, true) {
				if stripped != nil {
					*stripped = append(*stripped, "css:dangerous_data_url")
				}
				return []byte("none")
			}
			return match
		}
		if isDangerousURI(rawURL, false) || isBeaconURL(rawURL) || isExternalURL(rawURL, base) || reMapRefSuffix.MatchString(rawURL) {
			if stripped != nil {
				*stripped = append(*stripped, "css:url:"+rawURL)
			}
			return []byte("none")
		}
		rewritten := rewriteAssetURL(rawURL, base, assetMap)
		return []byte(`url("` + rewritten + `")`)
	})
	return cleaned
}

// SanitizeResponseHeaders converts HTTP response headers into safe .res metadata JSON
// matching scripts/lib/public-assets.py while stripping HSTS, CSP, Set-Cookie,
// proxy/backend headers, and internal IP leaks.
func SanitizeResponseHeaders(headers http.Header, statusCode int) map[string]any {
	if statusCode < 200 || statusCode > 599 {
		statusCode = 200
	}
	meta := map[string]any{
		"status-code": statusCode,
	}
	for name, vals := range headers {
		if len(vals) == 0 || !reHeaderName.MatchString(name) {
			continue
		}
		lower := strings.ToLower(name)
		if isStrippedHeader(lower) {
			continue
		}
		val := strings.TrimSpace(vals[0])
		if strings.ContainsAny(val, "\r\n\x00") {
			continue
		}
		if lower == "location" {
			rel, ok := toRelativeLocation(val)
			if !ok {
				continue
			}
			meta[name] = rel
			continue
		}
		if containsPrivateIPv4(val) || isBeaconURL(val) {
			continue
		}
		meta[name] = val
	}
	return meta
}

func isStrippedHeader(lower string) bool {
	switch lower {
	case "strict-transport-security",
		"content-security-policy",
		"content-security-policy-report-only",
		"public-key-pins",
		"public-key-pins-report-only",
		"set-cookie",
		"x-forwarded-for",
		"x-forwarded-host",
		"x-forwarded-proto",
		"x-real-ip",
		"x-server-ip",
		"via",
		"alt-svc",
		"report-to",
		"nel",
		"content-encoding", // Stored bodies are decoded plaintext.
		"content-length",   // Recomputed at serving time after sanitization.
		"transfer-encoding",
		"connection",
		"keep-alive",
		"proxy-authenticate",
		"proxy-authorization":
		return true
	}
	if strings.HasPrefix(lower, "x-backend-") ||
		strings.HasPrefix(lower, "x-upstream-") ||
		strings.HasPrefix(lower, "x-origin-") ||
		strings.HasPrefix(lower, "x-internal-") ||
		strings.HasPrefix(lower, "x-envoy-") {
		return true
	}
	return false
}

func containsPrivateIPv4(val string) bool {
	for _, m := range reIPv4Literal.FindAllString(val, -1) {
		addr, err := netip.ParseAddr(m)
		if err != nil {
			continue
		}
		if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func toRelativeLocation(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.Contains(s, "://") {
		return s, true
	}
	u, err := url.Parse(s)
	if err != nil || u.Path == "" {
		return "", false
	}
	rel := u.Path
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	if u.RawQuery != "" {
		rel += "?" + u.RawQuery
	}
	if strings.HasPrefix(rel, "//") || strings.Contains(rel, "://") {
		return "", false
	}
	return rel, true
}

// DetectLoginForm inspects raw HTML (prior to script stripping) to auto-detect
// the primary login <form>, classify username/password/token fields, and find
// JSON login endpoint hints, emitting matching FormCaptureProfile and ErrorProfile.
func DetectLoginForm(raw []byte) (FormCaptureProfile, ErrorProfile) {
	profile := FormCaptureProfile{
		ActionPath: "/login",
		Method:     "POST",
	}

	doc, err := html.Parse(bytes.NewReader(raw))
	if err == nil {
		forms := findNodes(doc, "form")
		chosen := selectPrimaryForm(forms)
		if chosen != nil {
			if act := strings.TrimSpace(getAttr(chosen, "action")); act != "" {
				profile.ActionPath = sanitizeLocalAction(act, nil)
			}
			if m := strings.ToUpper(strings.TrimSpace(getAttr(chosen, "method"))); m == "GET" || m == "POST" {
				profile.Method = m
			}
			classifyFormFields(chosen, &profile)
		}
	}

	// Detect JSON login endpoint hints from original HTML / inline script text.
	jsonSeen := make(map[string]struct{})
	for _, m := range reJSONLoginPath.FindAllStringSubmatch(string(raw), -1) {
		ep := m[1]
		if _, ok := jsonSeen[ep]; ok || strings.Contains(ep, "..") {
			continue
		}
		jsonSeen[ep] = struct{}{}
		profile.JSONLoginEndpoints = append(profile.JSONLoginEndpoints, ep)
	}
	slices.Sort(profile.JSONLoginEndpoints)

	if len(profile.UsernameFields) == 0 && len(profile.PasswordFields) == 0 {
		profile.UsernameFields = []string{"username"}
		profile.PasswordFields = []string{"password"}
	}
	profile.CaptureFields = uniqueSorted(append(append(append([]string(nil), profile.UsernameFields...), profile.PasswordFields...), profile.TokenFields...))

	errProfile := buildErrorProfile(raw, profile)
	return profile, errProfile
}

func selectPrimaryForm(forms []*html.Node) *html.Node {
	if len(forms) == 0 {
		return nil
	}
	for _, f := range forms {
		if formHasPasswordInput(f) {
			return f
		}
	}
	for _, f := range forms {
		if strings.EqualFold(strings.TrimSpace(getAttr(f, "method")), "post") {
			return f
		}
	}
	return forms[0]
}

func formHasPasswordInput(form *html.Node) bool {
	for _, inp := range findNodes(form, "input") {
		if strings.EqualFold(strings.TrimSpace(getAttr(inp, "type")), "password") {
			return true
		}
	}
	return false
}

func classifyFormFields(form *html.Node, profile *FormCaptureProfile) {
	seen := make(map[string]struct{})
	for _, tag := range []string{"input", "select", "textarea"} {
		for _, el := range findNodes(form, tag) {
			name := strings.TrimSpace(getAttr(el, "name"))
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			itype := strings.ToLower(strings.TrimSpace(getAttr(el, "type")))
			if tag == "input" {
				switch itype {
				case "submit", "button", "reset", "image", "checkbox", "radio", "file":
					continue
				}
			}
			seen[name] = struct{}{}

			switch {
			case itype == "password" || rePassFieldName.MatchString(name):
				profile.PasswordFields = append(profile.PasswordFields, name)
			case itype == "hidden" || reTokenFieldName.MatchString(name):
				profile.TokenFields = append(profile.TokenFields, name)
			case reUserFieldName.MatchString(name) || itype == "text" || itype == "email" || itype == "tel" || itype == "":
				profile.UsernameFields = append(profile.UsernameFields, name)
			}
		}
	}
}

func buildErrorProfile(raw []byte, profile FormCaptureProfile) ErrorProfile {
	zh := isChineseHTML(raw)
	lang := "en"
	if zh {
		lang = "zh-CN"
	}
	if len(profile.JSONLoginEndpoints) > 0 && len(profile.PasswordFields) == 0 {
		body := `{"code":401,"message":"Invalid username or password"}`
		if zh {
			body = `{"code":401,"message":"用户名或密码错误"}`
		}
		return ErrorProfile{
			StatusCode:  http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Language:    lang,
			Body:        body,
		}
	}
	body := `<div class="auth-error" role="alert">Invalid username or password.</div>`
	if zh {
		body = `<div class="auth-error" role="alert">用户名或密码错误，请重试。</div>`
	}
	return ErrorProfile{
		StatusCode:  http.StatusUnauthorized,
		ContentType: "text/html; charset=utf-8",
		Language:    lang,
		Body:        body,
	}
}

func sanitizeLocalAction(raw string, base *url.URL) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "#" || isDangerousURI(s, false) {
		return "/login"
	}
	u, err := url.Parse(s)
	if err != nil {
		return "/login"
	}
	if u.IsAbs() || strings.HasPrefix(s, "//") {
		if base != nil && SameOrigin(base, u) && u.Path != "" {
			return ensureLeadingSlash(u.Path)
		}
		if u.Path != "" && u.Path != "/" {
			return ensureLeadingSlash(u.Path)
		}
		return "/login"
	}
	if strings.HasPrefix(s, "/") {
		return s
	}
	return "/" + s
}

func rewriteAssetURL(raw string, base *url.URL, assetMap map[string]string) string {
	if len(assetMap) == 0 {
		return raw
	}
	if base != nil {
		if ref, err := url.Parse(raw); err == nil {
			abs := base.ResolveReference(ref).String()
			if mapped, ok := assetMap[abs]; ok {
				return mapped
			}
		}
	}
	if mapped, ok := assetMap[raw]; ok {
		return mapped
	}
	return raw
}

func ensureLeadingSlash(p string) string {
	if strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + p
}

func isChineseHTML(raw []byte) bool {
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

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func findNodes(root *html.Node, targetTag string) []*html.Node {
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, targetTag) {
			out = append(out, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return out
}

func collectText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func renderSubtree(n *html.Node) string {
	var b strings.Builder
	_ = html.Render(&b, n)
	return b.String()
}

func firstSubmatch(groups [][]byte) string {
	for _, g := range groups {
		if len(g) > 0 {
			return strings.TrimSpace(string(g))
		}
	}
	return ""
}

func uniqueSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	slices.Sort(out)
	return out
}

package httpapi

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/gin-gonic/gin"
)

type frontendAPICall struct {
	File   string
	Method string
	Path   string
}

// TestFrontendAPIRoutesMatchRegisteredServerContract scans ../../web/src/**/*.{ts,tsx}
// for all api.(get|post|put|delete|patch) calls and verifies every URL template
// resolves to a registered Gin route on the Server, preventing frontend/backend drift.
func TestFrontendAPIRoutesMatchRegisteredServerContract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api, _ := newAuthedConsoleTestEnv(t)
	router := api.consoleRouter()
	registered := router.Routes()

	// 1. Verify all locked v0.30.0 specification routes are registered on the Server.
	requiredV030Routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/canary/breadcrumbs"},
		{http.MethodPost, "/api/v1/canary/breadcrumbs"},
		{http.MethodPost, "/api/v1/canary/breadcrumbs/:id/revoke"},
		{http.MethodDelete, "/api/v1/canary/breadcrumbs/:id"},
		{http.MethodGet, "/api/v1/canary/graph"},
		{http.MethodGet, "/api/v1/events/artifacts"},
		{http.MethodGet, "/api/v1/personas"},
		{http.MethodPost, "/api/v1/personas/apply"},
		{http.MethodGet, "/api/v1/personas/coherence"},
		{http.MethodGet, "/api/v1/steering/bgp/peers"},
		{http.MethodPost, "/api/v1/steering/bgp/peers"},
		{http.MethodPut, "/api/v1/steering/bgp/peers/:id"},
		{http.MethodDelete, "/api/v1/steering/bgp/peers/:id"},
		{http.MethodPost, "/api/v1/steering/bgp/peers/:id/resync"},
		{http.MethodPost, "/api/v1/steering/bgp/peers/:id/withdraw-all"},
		{http.MethodGet, "/api/v1/pot-services/:code/preview"},
		{http.MethodGet, "/api/v1/pot-services/:code/preview-site/:ticket/*filepath"},
		{http.MethodHead, "/api/v1/pot-services/:code/preview-site/:ticket/*filepath"},
		{http.MethodPost, "/api/v1/pot-services/:code/preview-site/:ticket/*filepath"},
		{http.MethodPost, "/api/v1/pot-services/:code/clone-template"},
	}
	for _, req := range requiredV030Routes {
		if !matchesAnyGinRoute(req.method, req.path, registered) {
			t.Errorf("locked v0.30.0 route missing on Server: %s %s", req.method, req.path)
		}
	}

	// 2. Scan ../../web/src/**/*.{ts,tsx} if present in the workspace.
	webSrc := filepath.Clean("../../web/src")
	if info, err := os.Stat(webSrc); err != nil || !info.IsDir() {
		t.Skip("web/src directory not present in standalone package test")
	}

	var calls []frontendAPICall
	err := filepath.WalkDir(webSrc, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".ts") && !strings.HasSuffix(path, ".tsx") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		calls = append(calls, extractFrontendAPICalls(path, string(raw))...)
		return nil
	})
	if err != nil {
		t.Fatalf("walk web/src: %v", err)
	}
	if len(calls) == 0 {
		t.Fatal("expected to discover frontend api.<verb>(...) calls in web/src")
	}

	for _, call := range calls {
		fullPath := normalizeFrontendAPIPath(call.Path)
		if fullPath == "" {
			continue
		}
		if !matchesAnyGinRoute(call.Method, fullPath, registered) {
			t.Errorf("%s: frontend API call %s %q (resolved %q) does not match any registered Gin route", call.File, call.Method, call.Path, fullPath)
		}
	}
}

func extractFrontendAPICalls(filename, src string) []frontendAPICall {
	verbs := []string{"get", "post", "put", "delete", "patch"}
	var out []frontendAPICall
	for idx := 0; idx < len(src); idx++ {
		if !strings.HasPrefix(src[idx:], "api.") {
			continue
		}
		if idx > 0 && (unicode.IsLetter(rune(src[idx-1])) || unicode.IsDigit(rune(src[idx-1])) || src[idx-1] == '_' || src[idx-1] == '$') {
			continue
		}
		rest := src[idx+4:]
		matchedVerb := ""
		for _, v := range verbs {
			if strings.HasPrefix(rest, v) {
				after := rest[len(v):]
				if len(after) > 0 && !unicode.IsLetter(rune(after[0])) && !unicode.IsDigit(rune(after[0])) && after[0] != '_' {
					matchedVerb = v
					break
				}
			}
		}
		if matchedVerb == "" {
			continue
		}
		pos := idx + 4 + len(matchedVerb)
		pos = skipSpaces(src, pos)

		// Skip optional TypeScript generic type arguments: api.get<Foo, Bar<Baz>>(...)
		if pos < len(src) && src[pos] == '<' {
			depth := 0
			for pos < len(src) {
				ch := src[pos]
				if ch == '\'' || ch == '"' || ch == '`' {
					_, nextPos, ok := readJSStringOrTemplate(src, pos)
					if !ok {
						break
					}
					pos = nextPos
					continue
				}
				if ch == '<' {
					depth++
				} else if ch == '>' {
					depth--
					if depth == 0 {
						pos++
						break
					}
				}
				pos++
			}
		}
		pos = skipSpaces(src, pos)
		if pos >= len(src) || src[pos] != '(' {
			continue
		}
		pos = skipSpaces(src, pos+1)
		if pos >= len(src) || (src[pos] != '\'' && src[pos] != '"' && src[pos] != '`') {
			continue
		}
		parsedPath, nextPos, ok := readJSStringOrTemplate(src, pos)
		if !ok {
			continue
		}
		// If followed by binary '+' string concatenation (e.g. '/foo/' + bar), skip dynamic concatenation.
		afterArg := skipSpaces(src, nextPos)
		if afterArg < len(src) && src[afterArg] == '+' {
			continue
		}
		out = append(out, frontendAPICall{
			File:   filename,
			Method: strings.ToUpper(matchedVerb),
			Path:   parsedPath,
		})
	}
	return out
}

func skipSpaces(s string, pos int) int {
	for pos < len(s) && unicode.IsSpace(rune(s[pos])) {
		pos++
	}
	return pos
}

func readJSStringOrTemplate(s string, start int) (string, int, bool) {
	quote := s[start]
	var b strings.Builder
	i := start + 1
	for i < len(s) {
		ch := s[i]
		if ch == '\\' {
			if i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			return "", i, false
		}
		if ch == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && ch == '$' && i+1 < len(s) && s[i+1] == '{' {
			// Skip balanced ${...} expression and emit :param placeholder
			depth := 1
			i += 2
			for i < len(s) && depth > 0 {
				switch s[i] {
				case '{':
					depth++
				case '}':
					depth--
				case '\'', '"', '`':
					_, next, ok := readJSStringOrTemplate(s, i)
					if ok {
						i = next
						continue
					}
				}
				i++
			}
			b.WriteString(":param")
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return "", i, false
}

func normalizeFrontendAPIPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if qIdx := strings.IndexByte(p, '?'); qIdx >= 0 {
		p = p[:qIdx]
	}
	// Strip query interpolation suffix like `/nodes:param` when `${query}` was appended to `/nodes${qs}`
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	if strings.HasPrefix(p, "/api/v1/") || p == "/api/v1" {
		return p
	}
	if strings.HasPrefix(p, "/download/") || p == "/healthz" {
		return p
	}
	return "/api/v1" + p
}

func matchesAnyGinRoute(method, candidatePath string, routes gin.RoutesInfo) bool {
	cSegs := splitCleanSegments(candidatePath)
	for _, rt := range routes {
		if rt.Method != method {
			continue
		}
		if routeSegmentsMatch(cSegs, splitCleanSegments(rt.Path)) {
			return true
		}
	}
	return false
}

func splitCleanSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func routeSegmentsMatch(candidate, registered []string) bool {
	for i := 0; i < len(registered); i++ {
		reg := registered[i]
		if strings.HasPrefix(reg, "*") {
			return i <= len(candidate)
		}
		if i >= len(candidate) {
			return false
		}
		cand := candidate[i]
		if cand == ":param" || strings.HasPrefix(cand, ":") || strings.HasPrefix(reg, ":") {
			continue
		}
		// Handle suffix/prefix param interpolation inside a single segment (e.g. `known-assets:import` vs `:param:import`)
		if strings.Contains(cand, ":param") {
			prefix, suffix, _ := strings.Cut(cand, ":param")
			if strings.HasPrefix(reg, prefix) && strings.HasSuffix(reg, suffix) {
				continue
			}
		}
		// Handle Gin mid-segment colon action dispatch (e.g. `web-bundles:action` matching `web-bundles:clone-url`).
		if idx := strings.IndexByte(reg, ':'); idx > 0 {
			prefix := reg[:idx+1]
			if strings.HasPrefix(cand, prefix) && len(cand) > len(prefix) {
				continue
			}
		}
		if cand != reg {
			return false
		}
	}
	return len(candidate) == len(registered)
}

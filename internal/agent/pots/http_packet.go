package pots

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// Return nil for reads interrupted by replacement or for an old chat form.
// All HTTP collectors must use the same filtered request for both snapshots.
func readEvidence(w http.ResponseWriter, r *http.Request, limit int64) (*http.Request, []byte) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, limit))
	if r.Context().Err() != nil || expiredChat(w, r, raw) {
		return nil, nil
	}
	return evidenceRequest(r), raw
}

func hasReportCookie(r *http.Request) bool {
	for _, line := range r.Header.Values("Cookie") {
		for part := range strings.SplitSeq(line, ";") {
			if strings.HasPrefix(strings.TrimSpace(part), statusCookiePrefix) {
				return true
			}
		}
	}
	return false
}

// Cookies are shared across ports. Keep the session token and traction HMAC
// signature out of structured headers and packet snapshots, including on
// sibling template listeners. Preserve the untouched request for local state.
func evidenceRequest(r *http.Request) *http.Request {
	hasCookie := hasReportCookie(r)
	hasSig := r.Header.Get(protocol.TractionHeaderSig) != ""
	if !hasCookie && !hasSig {
		return r
	}
	clean := r.WithContext(r.Context())
	clean.Header = r.Header.Clone()
	if hasSig {
		clean.Header.Del(protocol.TractionHeaderSig)
	}
	if !hasCookie {
		return clean
	}
	clean.Header.Del("Cookie")
	for _, header := range r.Header.Values("Cookie") {
		var keep []string
		for part := range strings.SplitSeq(header, ";") {
			part = strings.TrimSpace(part)
			if part != "" && !strings.HasPrefix(part, statusCookiePrefix) {
				keep = append(keep, part)
			}
		}
		if len(keep) > 0 {
			clean.Header.Add("Cookie", strings.Join(keep, "; "))
		}
	}
	return clean
}

// An open form can outlive an instance replacement or a disabled chat.
// Discard its contents before the ordinary collector can see them.
func expiredChat(w http.ResponseWriter, r *http.Request, raw []byte) bool {
	if r.Method != http.MethodPost || !isChatPath(r.URL.Path) {
		return false
	}
	// Decode keys only. Even a malformed value or an expired cookie must
	// not send a previous form's contents into ordinary request evidence.
	var csrf, message bool
	for _, encoded := range []string{r.URL.RawQuery, string(raw)} {
		for field := range strings.SplitSeq(encoded, "&") {
			name, _, _ := strings.Cut(field, "=")
			key, _ := url.QueryUnescape(name)
			switch key {
			case "csrf":
				csrf = true
			case "message":
				message = true
			}
		}
	}
	complete := csrf && message
	partial := (csrf || message) && hasReportCookie(r)
	if !complete && !partial {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "This conversation has expired.", http.StatusGone)
	return true
}

// httpRequestSnapshot is a defender-friendly HTTP/1-style representation of
// the request received by the honeypot. net/http has already parsed the wire,
// so this is a normalized packet snapshot rather than a PCAP replacement.
func httpRequestSnapshot(request *http.Request, body []byte, truncated bool) (string, string) {
	var builder strings.Builder
	protocol := request.Proto
	if protocol == "" {
		protocol = "HTTP/1.1"
	}
	fmt.Fprintf(&builder, "%s %s %s\r\n", request.Method, request.URL.RequestURI(), protocol)
	if request.Host != "" {
		fmt.Fprintf(&builder, "Host: %s\r\n", request.Host)
	}
	keys := make([]string, 0, len(request.Header))
	for key := range request.Header {
		if !strings.EqualFold(key, "Host") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range request.Header.Values(key) {
			fmt.Fprintf(&builder, "%s: %s\r\n", key, value)
		}
	}
	builder.WriteString("\r\n")
	bodyBase64 := ""
	if utf8.Valid(body) {
		builder.Write(body)
	} else if len(body) > 0 {
		bodyBase64 = base64.StdEncoding.EncodeToString(body)
		builder.WriteString("[binary body retained as payload.body_base64]")
	}
	if truncated {
		builder.WriteString("\r\n[request body truncated at capture limit]")
	}
	return builder.String(), bodyBase64
}

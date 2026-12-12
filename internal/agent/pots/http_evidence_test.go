package pots

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func collectorTarget(service string, port int) protocol.PotTarget {
	p := target(service, port)
	if service == "web-template" {
		p.Template = &protocol.WebTemplate{YAML: "name: example\nlisten: {port: 9000}\npages:\n  - path: /\n    response: {body: ready}\n"}
	}
	return p
}

func collectorScheme(service string) string {
	if service == "https" || service == "tomcat" {
		return "https"
	}
	return "http"
}

func TestHTTPEvidencePreservesUnrelatedCookies(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Add("Cookie", "theme=light; report_sid_123=local-one; marker=report_sid_456")
	r.Header.Add("Cookie", "report_sid_456=local-two")
	r.Header.Add("Cookie", "other_report_sid_123=keep; lang=en")
	clean := evidenceRequest(r)
	want := []string{"theme=light; marker=report_sid_456", "other_report_sid_123=keep; lang=en"}
	if !slices.Equal(clean.Header.Values("Cookie"), want) {
		t.Fatal("failed to isolate local cookies from ordinary cookie fields")
	}
	if cookie, err := r.Cookie("report_sid_456"); err != nil || cookie.Value != "local-two" {
		t.Fatal("evidence filtering mutated the original session")
	}
	r.Header.Set("Cookie", "report_sid_456=local-two")
	if _, ok := evidenceRequest(r).Header["Cookie"]; ok {
		t.Fatal("empty cookie header retained")
	}
}

// Model a browser sharing its cookie jar with other ports on the same host.
func TestHTTPEvidenceAcrossPorts(t *testing.T) {
	setDecoyModel(t, "", "", "")
	origin := openStatusPortal(t, chatTarget("http", freePort(t)))
	resp, page := origin.request(t, "GET", chatPath, "", 200)
	first := origin.event(t, protocol.AIChatCapability)
	token, csrf := resp.Cookies()[0].Value, chatToken(t, page)
	origin.client.Jar.SetCookies(&url.URL{Scheme: "http", Host: "private.invalid", Path: "/"}, []*http.Cookie{
		{Name: "theme", Value: "compact"}, {Name: "report_sid_1234", Value: "other-local-token"},
	})
	check := func(t *testing.T, e protocol.Event) {
		t.Helper()
		raw, _ := json.Marshal(e)
		headers, ok := e.Payload["headers"].(http.Header)
		if !ok || headers.Get("Cookie") != "theme=compact" || !strings.Contains(e.RawPacket, "Cookie: theme=compact\r\n") ||
			e.Payload["raw_request"] != e.RawPacket || strings.Contains(string(raw), token) || strings.Contains(string(raw), statusCookiePrefix) ||
			strings.Contains(string(raw), "other-local-token") || strings.Contains(string(raw), csrf) {
			t.Fatal("session cookie entered evidence or ordinary cookie was removed")
		}
	}
	origin.request(t, "GET", "/status/details", "", 200)
	check(t, origin.event(t, "web.request"))
	if e := origin.event(t, protocol.AIInteractionCapability); e.Payload["turn"] != 2 || e.Payload["interaction_id"] != first.Payload["interaction_id"] {
		t.Fatal("the real session could not validate its cookie after filtering")
	}
	for _, service := range []string{"http", "https", "web-template", "tomcat", "elasticsearch"} {
		t.Run(service, func(t *testing.T) {
			port := freePort(t)
			p := openStatusPortal(t, collectorTarget(service, port))
			p.base = collectorScheme(service) + "://127.0.0.1:" + strconv.Itoa(port)
			p.client = origin.client
			eventType := "web.request"
			if service == "elasticsearch" {
				eventType = "elasticsearch.request"
			}
			p.request(t, "GET", "/", "", 200)
			check(t, p.event(t, eventType))
			for _, form := range []string{chatForm(csrf, "private-input"), "message=private-input", "csrf=" + csrf} {
				resp, body := p.request(t, "POST", chatPath, form, 410)
				if resp.Header.Get("Cache-Control") != "no-store" || len(p.events) != 0 || strings.Contains(body, csrf) || strings.Contains(body, "private-input") {
					t.Fatal("a stale chat form reached the replacement collector")
				}
			}
		})
	}
}

func TestExpiredChatWithoutCookie(t *testing.T) {
	setDecoyModel(t, "", "", "")
	p := openStatusPortal(t, target("http", freePort(t)))
	for _, tc := range []struct{ path, body string }{
		{chatPath, "message=private&csrf=expired"},
		{chatPath, "c%73rf=expired&%6Dessage=private%ZZ"},
		{"/status/%63hat?message=private", "csrf=expired"},
		{chatPath + "/", "message=private&extra=x&csrf=expired"},
	} {
		p.request(t, "POST", tc.path, tc.body, 410)
		if len(p.events) != 0 {
			t.Fatal("expired form was captured")
		}
	}
	for _, tc := range []struct{ path, body string }{
		{chatPath, "note=message=example+csrf=other"},
		{chatPath, "message=ordinary"},
		{"/feedback", "message=ordinary&csrf=other"},
	} {
		p.request(t, "POST", tc.path, tc.body, 200)
		if e := p.event(t, "web.request"); e.Payload["body"] != tc.body {
			t.Fatal("non-chat form behavior changed")
		}
	}
}

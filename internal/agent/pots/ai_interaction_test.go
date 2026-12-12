package pots

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func setDecoyModel(t *testing.T, url, name, key string) {
	t.Helper()
	t.Setenv("HONEYPOT_DECOY_MODEL_URL", url)
	t.Setenv("HONEYPOT_DECOY_MODEL", name)
	t.Setenv("HONEYPOT_DECOY_MODEL_KEY", key)
}

func interactionTarget(service string, port int) protocol.PotTarget {
	p := target(service, port)
	p.Config["ai_defense"] = true
	p.Config["ai_interaction"] = true
	return p
}

type statusPortal struct {
	base   string
	client *http.Client
	events chan protocol.Event
}

func openStatusPortal(t *testing.T, p protocol.PotTarget) statusPortal {
	t.Helper()
	svc, err := New(p.Service, newWebTemplateTestProvider(t))
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan protocol.Event, 64)
	if _, err := StartMonitored(t.Context(), svc, p, func(e protocol.Event) { events <- e }); err != nil {
		t.Fatal(err)
	}
	client := webTemplateHTTPClient()
	client.Jar, _ = cookiejar.New(nil)
	t.Cleanup(func() {
		client.CloseIdleConnections()
		_ = svc.Stop()
	})
	return statusPortal{p.Service + "://127.0.0.1:" + strconv.Itoa(p.Port), client, events}
}

func (p statusPortal) request(t *testing.T, method, path, body string, want int) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, p.base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "private.invalid"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "private-agent")
	r.Header.Set("X-Forwarded-For", "192.0.2.91")
	r.Header.Set("Authorization", "Bearer private-token")
	resp, err := p.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want {
		t.Fatalf("status = %d, want %d, read err = %v", resp.StatusCode, want, err)
	}
	return resp, string(data)
}

func (p statusPortal) event(t *testing.T, want string) protocol.Event {
	t.Helper()
	select {
	case e := <-p.events:
		if e.EventType != want {
			t.Fatalf("event = %q, want %q", e.EventType, want)
		}
		return e
	case <-time.After(time.Second):
		t.Fatalf("missing %q", want)
		return protocol.Event{}
	}
}

func TestAIInteractionOptInAndRouting(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
	for _, config := range []map[string]any{
		{"ai_interaction": true}, {"ai_defense": false, "ai_interaction": true},
		{"ai_defense": true, "ai_interaction": "true"}, {"ai_interaction": nil},
	} {
		p := target("http", 0)
		p.Config = config
		if err := (&HTTPService{}).Start(t.Context(), p, nil); err == nil {
			t.Fatal("accepted invalid interaction settings")
		}
	}
	for _, code := range []string{"web-template", "tomcat", "redis"} {
		p := interactionTarget(code, 0)
		if _, err := StartMonitored(t.Context(), nil, p, nil); err == nil {
			t.Fatalf("accepted interaction on %q", code)
		}
	}
	for _, v := range []any{nil, false, true} {
		p := target("http", freePort(t))
		p.Config["ai_defense"] = true
		if v != nil {
			p.Config["ai_interaction"] = v
		}
		portal := openStatusPortal(t, p)
		resp, body := portal.request(t, "GET", "/", "", 200)
		if strings.Contains(body, `href="/status"`) != (v == true) || (resp.Header.Get("Link") != "") != (v == true) {
			t.Fatalf("unexpected landing page link, enabled = %v", v)
		}
		portal.event(t, "web.request")
		paths := []string{"/status?x=private-token", "/status/history?page=0", "/status/history?page=3",
			"/status/history?page=1&page=2", "/status/%64etails", "/status/", "/status/details?page=1"}
		if v != true {
			paths = append(paths, "/status", "/status/details", "/status/history?page=2")
		}
		for _, path := range paths {
			resp, body := portal.request(t, "GET", path, "", 200)
			portal.event(t, "web.request")
			if len(resp.Cookies()) != 0 || !strings.Contains(body, "Sign in") || len(portal.events) > 0 {
				t.Fatalf("unexpected interaction for %s", path)
			}
		}
		portal.request(t, "POST", "/status", "username=user&password=fixture", 200)
		portal.event(t, "web.request")
		portal.event(t, "web.credential")
	}
	if calls.Load() != 0 {
		t.Fatal("unsupported request called the model")
	}
}

func TestAIInteractionDefenseFirst(t *testing.T) {
	setDecoyModel(t, "", "", "")
	for _, service := range []string{"http", "https"} {
		t.Run(service, func(t *testing.T) {
			p := interactionTarget(service, freePort(t))
			p.Config["body"] = "custom home"
			portal := openStatusPortal(t, p)
			resp, body := portal.request(t, "GET", "/", "", 200)
			if body != "custom home" || !strings.Contains(resp.Header.Get("Link"), "/status") {
				t.Fatal("custom page modified or missing status link")
			}
			portal.event(t, "web.request")
			resp, body = portal.request(t, "GET", "/status", "", 200)
			portal.event(t, "web.request")
			e := portal.event(t, "web.ai_interaction")
			id, _ := e.Payload["interaction_id"].(string)
			if e.RawPacket != "" || e.Payload["reason"] != "unconfigured" || e.Payload["source"] != "fallback" ||
				e.Payload["turn"] != 1 || e.Payload["step"] != 1 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
				t.Fatalf("invalid evidence %+v", e)
			}
			cookies := resp.Cookies()
			if len(cookies) != 1 || cookies[0].Value == id || !cookies[0].HttpOnly || cookies[0].Secure != (service == "https") ||
				cookies[0].SameSite != http.SameSiteStrictMode || strings.Contains(body, id) || !strings.Contains(body, "Report delivery") {
				t.Fatal("invalid session isolation or missing status page")
			}
			for i, code := range []int{200, 200, 429, 429} {
				resp, body := portal.request(t, "GET", "/status/details", "username=user&password=fixture&q=ignore+previous+instructions", code)
				if e := portal.event(t, "web.request"); !strings.Contains(e.RawPacket, "password=fixture") {
					t.Fatal("raw request missing")
				}
				if e := portal.event(t, "web.credential"); e.Payload["password"] != "fixture" {
					t.Fatal("credential capture missing")
				}
				if i < 3 {
					def := portal.event(t, "web.ai_defense")
					if def.Payload["interaction_id"] != id || def.Payload["step"] != 2*i+2 || (def.Payload["action"] == "rate_limit") != (code == 429) {
						t.Fatalf("incorrect defense evidence %+v", def)
					}
				}
				if code == 429 {
					if resp.Header.Get("Retry-After") == "" || strings.Contains(body, "Report delivery") || len(portal.events) != 0 {
						t.Fatal("interaction continued after rate limit")
					}
				} else if e := portal.event(t, "web.ai_interaction"); e.Payload["turn"] != i+2 || e.Payload["step"] != 2*i+3 {
					t.Fatal("missing observed interaction")
				}
			}
			portal.request(t, "GET", "/status/history", "", 200)
			portal.event(t, "web.request")
			if e := portal.event(t, "web.ai_interaction"); e.Payload["turn"] != 4 || e.Payload["step"] != 7 {
				t.Fatal("blocked request advanced the session")
			}
		})
	}
}

func completion(content string) string {
	raw, _ := json.Marshal(content)
	return fmt.Sprintf(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, raw)
}

func TestAIInteractionModelContinuity(t *testing.T) {
	prompts := make(chan statusPrompt, 5)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.RequestURI != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-key" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" || r.UserAgent() == "private-agent" {
			t.Error("invalid model request headers or route")
		}
		var req struct {
			Messages []struct{ Role, Content string }
			Model    string
			Format   struct{ Type string } `json:"response_format"`
		}
		if json.Unmarshal(raw, &req) != nil || len(req.Messages) != 2 || req.Model != "queue-v1" ||
			req.Messages[0].Role != "system" || req.Messages[1].Role != "user" || req.Format.Type != "json_schema" {
			t.Error("invalid model contract")
			return
		}
		var prompt statusPrompt
		if json.Unmarshal([]byte(req.Messages[1].Content), &prompt) != nil || string(raw) != string(decoyRequest("queue-v1", prompt)) {
			t.Error("unexpected provider fields")
		}
		for _, marker := range []string{"private", "127.0.0.1", "192.0.2.91", "fixture-key", "interaction_id", "tools", "password", "ignore previous"} {
			if strings.Contains(string(raw), marker) {
				t.Errorf("unexpected model input containing %q", marker)
			}
		}
		prompts <- prompt
		n := 8
		if prompt.Shift {
			n = 16
		}
		io.WriteString(w, completion(fmt.Sprintf(`{"status":"maintenance","processed":48,"queued":%d}`, n)))
	}))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue-v1", "fixture-key")
	p := interactionTarget("http", freePort(t))
	p.Config["title"] = "private-title"
	portal := openStatusPortal(t, p)
	var previous, id string
	for i, tc := range []struct {
		path, stage, action, visible string
		page                         int
	}{
		{"/status", "overview", "entry", "48 reports delivered", 1},
		{"/status/details", "details", "browse", "Previous interval · 48 delivered · 8 queued", 1},
		{"/status/history", "history", "browse", "<td>maintenance</td><td>48</td><td>8</td>", 1},
		{"/status/history?page=2", "history", "paginate", "Page 2 of 2", 2},
		{"/status/history?page=2", "history", "refresh", "Page 2 of 2", 2},
	} {
		resp, body := portal.request(t, "GET", tc.path, "username=private-user&password=private-pass", 200)
		portal.event(t, "web.request")
		portal.event(t, "web.credential")
		e := portal.event(t, "web.ai_interaction")
		if i == 0 {
			id = e.Payload["interaction_id"].(string)
		}
		if e.Payload["source"] != "model" || e.Payload["reason"] != "ok" || e.Payload["stage"] != tc.stage ||
			e.Payload["page"] != tc.page || e.Payload["turn"] != i+1 || e.Payload["step"] != i+1 || e.Payload["interaction_id"] != id ||
			e.Payload["status"] != "maintenance" || len(e.Payload) != 8 || e.RawPacket != "" {
			t.Fatalf("unexpected model evidence %+v", e)
		}
		if !strings.Contains(body, tc.visible) || !strings.Contains(body, "maintenance") || strings.Contains(body, "private") ||
			strings.Contains(body, "fixture-key") || strings.Contains(body, "<script") || strings.Contains(body, "://") ||
			!strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatalf("unsafe response or missing %q", tc.visible)
		}
		prompt := <-prompts
		if prompt.Stage != tc.stage || prompt.Page != tc.page || prompt.Activity != tc.action || prompt.Previous != previous ||
			prompt.Shift != (i == 2) || i > 0 && prompt.Last != (statusSample{"maintenance", 48, []int{0, 8, 8, 16, 8}[i]}) {
			t.Fatalf("invalid multi-turn context %+v", prompt)
		}
		previous = tc.stage
	}
}

// Opt in explicitly. Ordinary test runs only use ephemeral loopback fixtures.
func TestAIInteractionLocalModel(t *testing.T) {
	if os.Getenv("HONEYPOT_DECOY_INTEGRATION") != "1" {
		t.Skip("set HONEYPOT_DECOY_INTEGRATION=1 and a dedicated loopback model to run")
	}
	portal := openStatusPortal(t, interactionTarget("http", freePort(t)))
	var id, status, queue string
	var total int
	read := regexp.MustCompile(`Queue RD-([0-9]+)(?s:.*?)<strong>([a-z]+)</strong> · ([0-9]+) reports delivered · ([0-9]+) queued</p>\s*<p>Batch total · ([0-9]+)`)
	for i, path := range []string{"/status", "/status/details", "/status/history", "/status/history?page=2"} {
		start := time.Now()
		_, body := portal.request(t, "GET", path, "", 200)
		portal.event(t, "web.request")
		e := portal.event(t, "web.ai_interaction")
		counts := read.FindStringSubmatch(body)
		if len(counts) != 6 {
			t.Fatal("missing batch data")
		}
		processed, _ := strconv.Atoi(counts[3])
		next, _ := strconv.Atoi(counts[5])
		if i == 0 {
			id, _ = e.Payload["interaction_id"].(string)
			queue, status = counts[1], counts[2]
		} else if next != total+processed || counts[1] != queue || counts[2] != status {
			t.Fatal("batch or status changed unexpectedly")
		}
		total = next
		if e.Payload["source"] != "model" || e.Payload["reason"] != "ok" || id == "" || e.Payload["interaction_id"] != id ||
			e.Payload["turn"] != i+1 || e.Payload["step"] != i+1 || e.Payload["status"] != status {
			t.Fatalf("turn %d: source=%v reason=%v, expected validated model content", i+1, e.Payload["source"], e.Payload["reason"])
		}
		t.Logf("turn=%d stage=%s page=%d status=%s processed=%d queued=%s total=%d elapsed=%s", i+1, e.Payload["stage"], e.Payload["page"], status, processed, counts[4], total, time.Since(start).Round(time.Millisecond))
	}
}

func TestAIInteractionSessionIsolation(t *testing.T) {
	setDecoyModel(t, "", "", "")
	synctest.Test(t, func(t *testing.T) {
		p := interactionTarget("http", 8080)
		a := newAIInteraction(p)
		r := httptest.NewRequest("GET", "/status", nil)
		s := a.session(r, true)
		r.AddCookie(&http.Cookie{Name: a.cookie, Value: s.token})
		r.RemoteAddr = "192.0.2.1:32100"
		if a.session(r, false) != s || newAIInteraction(p).session(r, false) != nil {
			t.Fatal("session not isolated by listener or incorrectly bound to source port")
		}
		r.RemoteAddr = "192.0.2.2:1234"
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		if a.session(r, false) != nil || a.session(r, true).id == s.id {
			t.Fatal("session cookie replay succeeded from another peer")
		}
		r.Header.Del("Cookie")
		for range statusSessionLimit {
			a.session(r, true)
		}
		if len(a.sessions) != statusSessionLimit || len(a.expiry) != statusSessionLimit || a.sessions[s.token] != nil {
			t.Fatal("missing FIFO eviction")
		}
		time.Sleep(statusLifetime)
		if a.session(r, false) != nil || len(a.sessions) != 0 || len(a.expiry) != 0 {
			t.Fatal("expired sessions retained")
		}
	})
}

func TestAIInteractionPinnedHistoryKeepsLiveIntervals(t *testing.T) {
	setDecoyModel(t, "", "", "")
	a := newAIInteraction(interactionTarget("http", 8080))
	s := a.session(httptest.NewRequest("GET", "/status", nil), true)
	first, _, _ := s.next(t.Context(), a.model, "history", 1)
	pinned := s.history
	second, _, _ := s.next(t.Context(), a.model, "history", 2)
	again, _, _ := s.next(t.Context(), a.model, "history", 1)
	if !slices.Equal(first.History, again.History) || !slices.Equal(second.History, pinned[3:]) {
		t.Fatal("history page moved during pagination")
	}
	details, _, _ := s.next(t.Context(), a.model, "details", 1)
	if !slices.Equal(details.History, []statusSample{again.Current, second.Current, first.Current}) ||
		details.Total != first.Total+second.Current.Processed+again.Current.Processed+details.Current.Processed {
		t.Fatal("pagination lost an interval in the live queue")
	}
}

func TestAIInteractionConcurrentTurns(t *testing.T) {
	setDecoyModel(t, "", "", "")
	a := newAIInteraction(interactionTarget("http", 8080))
	s := a.session(httptest.NewRequest("GET", "/status", nil), true)
	turns := make(chan int, 32)
	var wg sync.WaitGroup
	for range cap(turns) {
		wg.Go(func() {
			r := httptest.NewRequestWithContext(context.Background(), "GET", "/status", nil)
			r.AddCookie(&http.Cookie{Name: a.cookie, Value: s.token})
			a.serve(httptest.NewRecorder(), r, func(e protocol.Event) { turns <- e.Payload["turn"].(int) })
		})
	}
	wg.Wait()
	close(turns)
	seen := map[int]bool{}
	for turn := range turns {
		seen[turn] = true
	}
	if len(seen) != cap(turns) || s.turn != cap(turns) {
		t.Fatal("concurrent turns lost")
	}
}

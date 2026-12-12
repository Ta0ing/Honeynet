package pots

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestAIInteractionProviderBoundary(t *testing.T) {
	const path = "/v1/chat/completions"
	const valid = "http://127.0.0.1:8081" + path
	for _, url := range []string{
		"", "http://localhost:8081" + path, "https://127.0.0.1:8081" + path,
		"http://127.0.0.2:8081" + path, "http://[::ffff:127.0.0.1]:8081" + path,
		"http://[::1%25lo0]:8081" + path, "http://127.0.0.1:8081@192.0.2.1:8081" + path,
		"http://user@127.0.0.1:8081" + path, "http://127.0.0.1" + path, "http://127.0.0.1:0" + path,
		"http://[::1]:65536" + path, "http://127.0.0.1:8080" + path, "http://127.0.0.1:8081/v1",
		valid + "?key=value", valid + "#", valid + "/", valid + "\n",
	} {
		setDecoyModel(t, url, "queue", "")
		if m := localDecoyModel(8080); m.client != nil || m.disabled != "invalid_config" {
			t.Errorf("accepted %q", url)
		}
	}
	for _, cfg := range [][2]string{{"", ""}, {"queue\r\n", ""}, {"queue", "bad\nheader"}, {"queue", strings.Repeat("x", 4097)}} {
		setDecoyModel(t, valid, cfg[0], cfg[1])
		if localDecoyModel(8080).disabled != "invalid_config" {
			t.Error("accepted malformed credentials or model name")
		}
	}
	for _, url := range []string{valid, "http://[::1]:8081" + path} {
		setDecoyModel(t, url, "local/queue:1", "")
		m := localDecoyModel(8080)
		if m.client == nil || m.client.Transport.(*http.Transport).Proxy != nil || m.client.Timeout != 2*time.Second {
			t.Fatalf("missing loopback-only client for %q", url)
		}
	}
}

func TestAIInteractionModelPortReservedAcrossListeners(t *testing.T) {
	port := freePort(t)
	setDecoyModel(t, "http://127.0.0.1:"+strconv.Itoa(port)+"/v1/chat/completions", "queue", "fixture-only")
	for _, service := range []string{"http", "elasticsearch", "web-template", "ssh"} {
		svc, err := New(service)
		if err != nil {
			t.Fatal(err)
		}
		ordinary := target(service, port)
		for _, bind := range []string{"127.0.0.1", "::ffff:127.0.0.1", "0.0.0.0", "::"} {
			ordinary.Config["bind"] = bind
			if _, err := StartMonitored(t.Context(), svc, ordinary, func(protocol.Event) {}); err == nil {
				svc.Stop()
				t.Fatalf("%s could record local model requests on %s", service, bind)
			} else if !strings.Contains(err.Error(), "dedicated local") || strings.Contains(err.Error(), "fixture-only") {
				t.Fatalf("expected a redacted model port conflict for %s", service)
			}
		}
		ordinary.Config["bind"] = "192.0.2.17"
		if modelPortConflict(ordinary) {
			t.Fatal("unrelated interface blocked")
		}
	}
	if modelPortConflict(target("dns", port)) {
		t.Fatal("UDP listener blocked")
	}
	setDecoyModel(t, "http://[::1]:"+strconv.Itoa(port)+"/v1/chat/completions", "queue", "")
	v6 := target("http", port)
	v6.Config["bind"] = "::1"
	if !modelPortConflict(v6) {
		t.Fatal("IPv6 model port exposed")
	}
	setDecoyModel(t, "", "", "")
	if modelPortConflict(v6) {
		t.Fatal("unconfigured model blocked an existing service")
	}
}

func TestAIInteractionRejectsUntrustedOutput(t *testing.T) {
	const sample = `{"status":"healthy","processed":64,"queued":0}`
	valid := completion(sample)
	if _, ok := parseDecoyResponse([]byte(valid), statusPrompt{}.options()); !ok {
		t.Fatal("refused valid zero queue")
	}
	for _, raw := range []string{
		"{}", "[]", valid + valid, valid + strings.Repeat(" ", maxDecoyResponse),
		strings.Replace(valid, "assistant", "user", 1), strings.Replace(valid, "stop", "length", 1),
		strings.Replace(valid, `"role":`, `"tool_calls":[{}],"role":`, 1),
		strings.Replace(valid, `"role":`, `"function_call":{},"role":`, 1),
		strings.Replace(valid, `"role":`, `"refusal":"no","role":`, 1),
		completion(sample + " trailing text"), completion("prefix " + sample),
		completion(`{"Status":"healthy","processed":64,"queued":0}`),
		completion(`{"status":"healthy","processed":64,"queued":null}`),
		completion(`{"status":"healthy","processed":64,"queued":1}`),
		completion(`{"status":"healthy","processed":-1,"queued":0}`),
		completion(`{"status":"healthy","processed":"64","queued":0}`),
		completion(`{"status":"healthy","processed":64}`),
		completion(`{"status":"healthy","processed":64,"queued":0,"queued":2}`),
		completion(`{"status":"healthy","processed":64,"queued":0,"url":"https://example.invalid"}`),
		completion(`{"status":"<script>","processed":64,"queued":0}`),
		completion(`{"status":"healthy","processed":64,"queued":0,"tool_calls":[]}`),
	} {
		if _, ok := parseDecoyResponse([]byte(raw), statusPrompt{}.options()); ok {
			t.Fatalf("accepted invalid completion %.150s", raw)
		}
	}
}

func TestAIInteractionModelFailureEvidence(t *testing.T) {
	var forwarded atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Add(1) }))
	defer other.Close()
	t.Setenv("HTTP_PROXY", other.URL)
	for _, test := range []struct {
		name, reason string
		reply        func(http.ResponseWriter, *http.Request)
	}{
		{"redirect", "unavailable", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		}},
		{"server error", "unavailable", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "private-provider-error", 503)
		}},
		{"oversize", "invalid_response", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, completion(`{"status":"healthy","processed":64,"queued":0}`)+strings.Repeat(" ", maxDecoyResponse))
		}},
		{"active content", "invalid_response", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, completion(`{"status":"<script>private</script>","processed":64,"queued":0}`))
		}},
		{"timeout", "timeout", func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(test.reply))
			defer srv.Close()
			setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "private-key")
			a := newAIInteraction(interactionTarget("http", 0))
			if test.name == "timeout" {
				a.model.client.Timeout = 100 * time.Millisecond
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/status", nil)
			var e protocol.Event
			a.serve(w, r, func(event protocol.Event) { e = event })
			if e.Payload["reason"] != test.reason || e.Payload["source"] != "fallback" || len(e.Payload) != 8 ||
				w.Code != 200 || !strings.Contains(w.Body.String(), "Report delivery") || strings.Contains(w.Body.String(), "private") ||
				strings.Contains(w.Body.String(), "<script") {
				t.Fatalf("unsafe fallback, reason %v", e.Payload["reason"])
			}
		})
	}
	if forwarded.Load() != 0 {
		t.Fatal("followed redirect or used proxy")
	}
}

func TestAIInteractionModelSaturationAndCancellation(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-release:
			io.WriteString(w, completion(`{"status":"maintenance","processed":64,"queued":0}`))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
	first := newAIInteraction(interactionTarget("http", 0))
	second := newAIInteraction(interactionTarget("http", 0))
	request := func() *http.Request { return httptest.NewRequest("GET", "/status", nil) }
	s := first.session(request(), true)
	withCookie := func() *http.Request {
		r := request()
		r.AddCookie(&http.Cookie{Name: first.cookie, Value: s.token})
		return r
	}
	events := make(chan protocol.Event, 4)
	collect := func(e protocol.Event) { events <- e }
	checkStart := func() {
		t.Helper()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("model did not start")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go first.serve(httptest.NewRecorder(), withCookie().WithContext(ctx), collect)
	checkStart()
	first.serve(httptest.NewRecorder(), withCookie(), collect)
	if e := <-events; e.Payload["reason"] != "busy" || e.Payload["turn"] != 1 {
		t.Fatal("same session queued behind in-flight model")
	}
	go second.serve(httptest.NewRecorder(), request().WithContext(ctx), collect)
	checkStart()
	first.serve(httptest.NewRecorder(), request(), collect)
	if e := <-events; e.Payload["reason"] != "busy" || e.Payload["turn"] != 1 {
		t.Fatal("listener bypassed process-wide limit")
	}
	cancel()
	for range 2 {
		if e := waitType(t, events, "web.ai_interaction"); e.Payload["reason"] != "canceled" || e.Payload["source"] != "fallback" {
			t.Fatal("canceled model request was not terminated")
		}
	}
	if len(decoySlots) != 0 {
		t.Fatal("model slots leaked")
	}
}

func TestAIInteractionOverlapCommitsOncePerResponse(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
			io.WriteString(w, completion(`{"status":"maintenance","processed":64,"queued":0}`))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
	portal := newAIInteraction(interactionTarget("http", 0))
	s := portal.session(httptest.NewRequest("GET", "/status", nil), true)
	initial := s.total
	late := make(chan statusView, 1)
	go func() {
		v, _, _ := s.next(t.Context(), portal.model, "overview", 1)
		late <- v
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("model did not start")
	}
	first, _, why := s.next(t.Context(), portal.model, "details", 1)
	close(release)
	second := <-late
	third, _, _ := s.next(t.Context(), &decoyModel{disabled: "unconfigured"}, "history", 1)
	if why != "busy" || first.Turn != 1 || second.Turn != 2 || third.Turn != 3 ||
		first.Total != initial+first.Current.Processed || second.Total != first.Total+second.Current.Processed ||
		third.Total != second.Total+third.Current.Processed || third.History[0] != second.Current ||
		third.History[1] != first.Current || second.Current.Status != first.Current.Status {
		t.Fatal("overlap caused stale history, a missing sample or a status change")
	}
}

func TestAIInteractionModelBudgetsAndHistory(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%2 == 0 {
			io.WriteString(w, completion(`{"status":"monitoring","processed":64,"queued":4}`))
		} else {
			io.WriteString(w, completion(`{"status":"monitoring","processed":64,"queued":8}`))
		}
	}))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
	a := newAIInteraction(interactionTarget("http", 0))
	newSession := func() *statusSession { return a.session(httptest.NewRequest("GET", "/status", nil), true) }
	s := newSession()
	total := s.total
	for turn := 1; turn <= statusModelTurns+1; turn++ {
		v, source, reason := s.next(t.Context(), a.model, "overview", 1)
		total += v.Current.Processed
		if v.Total != total || v.Current.Status != "monitoring" || v.Turn != turn {
			t.Fatalf("discontinuous batch at turn %d", turn)
		}
		if turn <= statusModelTurns && source != "model" || turn > statusModelTurns && reason != "budget" {
			t.Fatalf("turn %d unexpected outcome %s/%s", turn, source, reason)
		}
	}
	if calls.Load() != statusModelTurns {
		t.Fatal("session exceeded its model budget")
	}
	s.next(t.Context(), a.model, "history", 1)
	archive := s.pages
	s.next(t.Context(), a.model, "history", 2)
	s.next(t.Context(), a.model, "history", 1)
	if s.pages != archive {
		t.Fatal("page navigation shifted the archive")
	}
	for i := statusModelTurns; i < maxDecoyCallsPerMinute; i++ {
		if _, _, reason := newSession().next(t.Context(), a.model, "overview", 1); reason != "ok" {
			t.Fatalf("budget prematurely depleted: %s", reason)
		}
	}
	if _, _, reason := newSession().next(t.Context(), a.model, "overview", 1); reason != "budget" || calls.Load() != maxDecoyCallsPerMinute {
		t.Fatal("new cookies bypassed the listener budget")
	}
	a.model.reset = time.Now().Add(-time.Second)
	if _, _, reason := newSession().next(t.Context(), a.model, "overview", 1); reason != "ok" {
		t.Fatal("listener budget did not reset")
	}
}

func TestAIInteractionRejectsContradictoryFollowups(t *testing.T) {
	opts := statusPrompt{Previous: "overview", Last: statusSample{"healthy", 64, 8}}.options()
	for _, sample := range []string{
		`{"status":"maintenance","processed":64,"queued":8}`,
		`{"status":"healthy","processed":112,"queued":8}`,
		`{"status":"healthy","processed":64,"queued":0}`,
	} {
		if _, ok := parseDecoyResponse([]byte(completion(sample)), opts); ok {
			t.Fatalf("accepted inconsistent next interval %q", sample)
		}
	}
}

func TestAdaptiveQueueAndBoundedNarrative(t *testing.T) {
	const sample = `{"status":"healthy","processed":64,"queued":4,"note":"Totals include earlier deliveries."}`
	for _, p := range []statusPrompt{
		{Stage: "chat", Previous: "overview", Last: statusSample{"healthy", 64, 8}, Shift: true},
		{Terminal: true, Stage: "details", Previous: "overview", Last: statusSample{"healthy", 64, 8}, Shift: true},
	} {
		opts := p.options()
		if reply, ok := parseDecoyResponse([]byte(completion(sample)), opts); !ok || reply.Note != reportNotes[1] {
			t.Fatalf("validated note disappeared: %+v", reply)
		}
		for _, test := range []string{
			strings.Replace(sample, "Totals include earlier deliveries.", "unknown note", 1),
			strings.Replace(sample, `"queued":4`, `"queued":8`, 1),
			strings.Replace(sample, `"note":`, `"note":"invalid","note":`, 1),
			strings.Replace(sample, `,"note":"Totals include earlier deliveries."`, "", 1),
		} {
			if _, ok := parseDecoyResponse([]byte(completion(test)), opts); ok {
				t.Errorf("invalid queue or note accepted: %s", test)
			}
		}
	}
}

func TestAIInteractionListenerStop(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
	svc := &HTTPService{}
	events := make(chan protocol.Event, 4)
	if err := svc.Start(t.Context(), interactionTarget("http", 0), func(e protocol.Event) { events <- e }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := webTemplateHTTPClient().Get("http://" + svc.listener.Addr().String() + "/status")
		if err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("model did not start")
	}
	if err := svc.Stop(); err != nil {
		t.Fatal(err)
	}
	<-done
	if e := waitType(t, events, "web.ai_interaction"); e.Payload["reason"] != "canceled" {
		t.Fatalf("model outlived listener shutdown: %v", e.Payload["reason"])
	}
}

package pots_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	agentruntime "github.com/honeynet/honeynet/internal/agent/runtime"
)

// Apply must cancel the old model call and finish its synchronous event sink
// before acknowledging a different configuration on this port.
func TestHTTPSwitchDuringInference(t *testing.T) {
	started, canceled := make(chan struct{}), make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer model.Close()
	t.Setenv("HONEYPOT_DECOY_MODEL_URL", model.URL+"/v1/chat/completions")
	t.Setenv("HONEYPOT_DECOY_MODEL", "fixture")
	t.Setenv("HONEYPOT_DECOY_MODEL_KEY", "")

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	blocked := make(chan protocol.Event, 1)
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	events := make(chan string, 8)
	runtime := agentruntime.New(func(e protocol.Event) {
		if e.EventType == protocol.AIInteractionCapability {
			blocked <- e
			<-release
		}
		events <- e.EventType
	})
	defer runtime.Shutdown()
	defer resume()
	p := protocol.PotTarget{
		ID: "portal", Service: "http", Port: addr.Port, DesiredStatus: "running",
		Config: map[string]any{"bind": "127.0.0.1", "ai_defense": true, "ai_interaction": true},
	}
	if result := runtime.Apply(t.Context(), []protocol.PotTarget{p}); len(result) != 1 || !result[0].Success {
		t.Fatalf("could not start old portal: %+v", result)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second}
	url := "http://" + addr.String() + "/status"
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		if resp, err := client.Get(url); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("model call did not start")
	}
	p.Config = map[string]any{"bind": "127.0.0.1", "body": "replacement"}
	receipt := make(chan []protocol.PotResult, 1)
	go func() { receipt <- runtime.Apply(t.Context(), []protocol.PotTarget{p}) }()
	for _, done := range []<-chan struct{}{canceled, clientDone} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("service switch did not interrupt inference and close the old connection")
		}
	}
	select {
	case e := <-blocked:
		if e.Payload["reason"] != "canceled" || e.Payload["source"] != "fallback" {
			t.Fatal("unexpected inference outcome during replacement")
		}
	case <-time.After(time.Second):
		t.Fatal("missing cancellation event")
	}
	select {
	case <-receipt:
		t.Fatal("deployment acknowledged before the previous sink returned")
	case <-time.After(25 * time.Millisecond):
	}
	resume()
	select {
	case result := <-receipt:
		if len(result) != 1 || !result[0].Success || !runtime.Ready() {
			t.Fatalf("replacement failed: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("deployment still blocked after sink resumed")
	}
	if len(events) != 2 || <-events != "web.request" || <-events != protocol.AIInteractionCapability {
		t.Fatal("receipt preceded the last old event")
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "replacement" || len(events) != 1 || <-events != "web.request" {
		t.Fatal("old portal interfered with its replacement")
	}
}

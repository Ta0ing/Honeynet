package pots

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestDecoyModelCapability(t *testing.T) {
	const url = "unix://" + decoySocket
	want := protocol.DecoyModelInvalid
	if runtime.GOOS == "linux" {
		want = protocol.DecoyModelConfigured
	}
	for _, tc := range []struct{ url, alias, key, want string }{
		{"", "", "", protocol.DecoyModelUnconfigured},
		{"", "local", "", protocol.DecoyModelInvalid},
		{"http://127.0.0.1:8082/v1/chat/completions", "local", "", protocol.DecoyModelConfigured},
		{url, "hn-reports", "", want},
		{url + "?extra", "hn-reports", "", protocol.DecoyModelInvalid},
		{"unix:///tmp/model.sock", "hn-reports", "", protocol.DecoyModelInvalid},
		{url, "other", "", protocol.DecoyModelInvalid},
		{url, "hn-reports", "invalid", protocol.DecoyModelInvalid},
	} {
		setDecoyModel(t, tc.url, tc.alias, tc.key)
		if got := DecoyModelCapability(); got != tc.want {
			t.Errorf("state %s, want %s", got, tc.want)
		}
		m := localDecoyModel(12345)
		if (m.client != nil) != (tc.want == protocol.DecoyModelConfigured) {
			t.Error("capability does not match client")
		}
		if tc.url == url && m.client != nil && m.socket != decoySocket {
			t.Fatal("socket missing")
		}
	}
}

func TestCompactResponseIsBounded(t *testing.T) {
	for _, queued := range queuedValues {
		for _, processed := range processedValues {
			for _, shift := range []bool{false, true} {
				p := statusPrompt{Stage: "chat", Activity: "total", Previous: "details", Shift: shift, Last: statusSample{"monitoring", processed, queued}}
				opts := p.options()
				for _, trend := range []string{"fast", "slow", "up", "down", "flat"} {
					raw := fmt.Appendf(nil, `{"choices":[{"index":0,"text":%q,"finish_reason":"stop","logprobs":null}],"usage":{}}`, trend)
					a, ok := parseCompactResponse(raw, p)
					if !ok || a.Status != p.Last.Status || !slices.Contains(opts.processed, a.Processed) || !slices.Contains(opts.queued, a.Queued) || !slices.Contains(opts.notes, a.Note) {
						t.Fatalf("invalid transition: %v, %s => %v", p, trend, a)
					}
				}
			}
		}
	}
	p := statusPrompt{Stage: "overview", Last: statusSample{"healthy", 64, 8}}
	for _, bad := range []string{
		`{"text":"up","text":"down","finish_reason":"stop"}`,
		`{"text":"up","finish_reason":"length"}`,
		`{"text":"up ","finish_reason":"stop"}`,
		`{"text":"up","message":{},"finish_reason":"stop"}`,
		`{"text":"up","tool_calls":[],"finish_reason":"stop"}`,
		`{"text":"other","finish_reason":"stop"}`,
		`{"Text":"fast","finish_reason":"stop"}`,
		`{"text":"up","finish_reason":"stop"},{}`,
	} {
		if _, ok := parseCompactResponse([]byte(`{"choices":[`+bad+`]}`), p); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCompactTransport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	dir, err := os.MkdirTemp("/tmp", "hn-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "model.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	s := http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Prompt string
			Max    int `json:"max_tokens"`
		}
		if r.URL.Path != "/v1/completions" || r.Method != "POST" || r.Header.Get("Authorization") != "" || bytes.Contains(raw, []byte("sensitive")) || json.Unmarshal(raw, &req) != nil || req.Prompt != "Queue status 64/8 trend:" || req.Max != 6 {
			t.Error("unexpected model request")
		}
		fmt.Fprint(w, `{"choices":[{"text":"fast","finish_reason":"stop"}]}`)
	})}
	go s.Serve(ln)
	defer s.Close()
	m := &decoyModel{socket: socket, client: decoyClient(socket), url: "http://localhost/v1/completions"}
	p := statusPrompt{Stage: "chat", Activity: "sensitive", Previous: "sensitive", Last: statusSample{"healthy", 64, 8}}
	got, reason := m.generate(t.Context(), p, 1)
	if reason != "ok" || got.Processed != 80 || got.Queued != 4 {
		t.Fatalf("answer %v, %s", got, reason)
	}
	compactSlot <- struct{}{}
	_, reason = m.generate(t.Context(), p, 2)
	<-compactSlot
	if reason != "busy" {
		t.Fatal("single-slot provider did not shed load")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, reason = m.generate(ctx, p, 2); reason != "canceled" {
		t.Errorf("cancellation: %s", reason)
	}
	s.Close()
	if _, reason = m.generate(t.Context(), p, 2); reason != "unavailable" {
		t.Errorf("closed socket: %s", reason)
	}
}

package pots

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	gossh "golang.org/x/crypto/ssh"
)

type terminalFixture struct {
	service Service
	addr    string
	events  chan protocol.Event
	done    <-chan struct{}
	cancel  context.CancelFunc
}

func openTerminal(t *testing.T, code string, enabled bool) *terminalFixture {
	t.Helper()
	svc, err := New(code)
	if err != nil {
		t.Fatal(err)
	}
	p := target(code, 0)
	p.Config["ai_terminal"] = enabled
	p.Config["title"] = "private-title"
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	events := make(chan protocol.Event, terminalTurnLimit+8)
	done, err := StartMonitored(ctx, svc, p, func(e protocol.Event) { events <- e })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Stop() })
	var l net.Listener
	switch s := svc.(type) {
	case *SSHService:
		l = s.listener
	case *TelnetService:
		l = s.listener
	}
	return &terminalFixture{svc, l.Addr().String(), events, done, cancel}
}

func (f *terminalFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", f.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func (f *terminalFixture) ssh(t *testing.T) *gossh.Client {
	t.Helper()
	c, chans, reqs, err := gossh.NewClientConn(f.dial(t), f.addr, &gossh.ClientConfig{
		User: "private-name", ClientVersion: "SSH-2.0-private-client",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), // ephemeral loopback test only
	})
	if err != nil {
		t.Fatal(err)
	}
	client := gossh.NewClient(c, chans, reqs)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func (f *terminalFixture) console(t *testing.T) (*bufio.Reader, io.Writer) {
	t.Helper()
	if _, ok := f.service.(*TelnetService); ok {
		conn := f.dial(t)
		r := bufio.NewReader(conn)
		terminalPrompt(t, r, "/")
		return r, conn
	}
	s, err := f.ssh(t).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	w, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(out)
	terminalPrompt(t, r, "/")
	return r, w
}

func terminalWrite(t *testing.T, w io.Writer, line string) {
	t.Helper()
	if _, err := io.WriteString(w, line); err != nil {
		t.Fatal(err)
	}
}

func terminalPrompt(t *testing.T, r *bufio.Reader, dir string) string {
	t.Helper()
	out, err := r.ReadString('$')
	if err != nil {
		t.Fatal(err)
	}
	suffix := "reports:" + dir + "$"
	if b, err := r.ReadByte(); err != nil || b != ' ' || !strings.HasSuffix(out, suffix) || strings.Contains(out, "private") {
		t.Fatalf("invalid prompt or reflected data at directory %s", dir)
	}
	return strings.TrimSuffix(out, suffix)
}

func (f *terminalFixture) event(t *testing.T, turn int, intent, source, reason string) protocol.Event {
	t.Helper()
	select {
	case e := <-f.events:
		p := e.Payload
		id, _ := p["interaction_id"].(string)
		status, _ := p["status"].(string)
		data, _ := json.Marshal(e)
		if e.EventType != protocol.AITerminalCapability || e.RawPacket != "" || len(p) != 9 ||
			p["turn"] != turn || p["step"] != turn || p["intent"] != intent || p["source"] != source ||
			p["reason"] != reason || p["stage"] != "terminal" || p["page"] != 1 ||
			!slices.Contains(statusValues, status) || !regexp.MustCompile("^[a-f0-9]{32}$").MatchString(id) ||
			e.Src.IP != "127.0.0.1" || e.Src.Port == 0 || e.Dst.IP != "127.0.0.1" || e.Dst.Port == 0 ||
			strings.Contains(string(data), "private") {
			t.Fatalf("unexpected evidence for step %d, expected %s/%s/%s", turn, intent, source, reason)
		}
		return e
	case <-time.After(3 * time.Second):
		t.Fatalf("no event for step %d", turn)
		return protocol.Event{}
	}
}

func TestAITerminalOptIn(t *testing.T) {
	setDecoyModel(t, "", "", "")
	for _, code := range []string{"ssh", "telnet"} {
		for _, value := range []any{nil, 1, "true", "false", []string{"true"}} {
			p := target(code, 0)
			p.Config["ai_terminal"] = value
			svc, _ := New(code)
			if err := svc.Start(t.Context(), p, func(protocol.Event) {}); err == nil {
				svc.Stop()
				t.Fatalf("%s accepted non-boolean ai_terminal %T", code, value)
			}
		}
	}
	for _, code := range []string{"http", "https", "redis", "web-template"} {
		p := target(code, 0)
		p.Config["ai_terminal"] = true
		if _, err := StartMonitored(t.Context(), nil, p, nil); err == nil {
			t.Fatalf("%s accepted ai_terminal", code)
		}
	}
	// With an explicit false, the original login flow must still be used.
	telnet := openTerminal(t, "telnet", false)
	conn := telnet.dial(t)
	if banner, err := bufio.NewReader(conn).ReadString(':'); err != nil || !strings.HasSuffix(banner, "login:") {
		t.Fatal("legacy Telnet banner changed")
	}
	ssh := openTerminal(t, "ssh", false)
	c, _, _, err := gossh.NewClientConn(ssh.dial(t), ssh.addr, &gossh.ClientConfig{User: "fixture", HostKeyCallback: gossh.InsecureIgnoreHostKey()})
	if err == nil {
		c.Close()
		t.Fatal("legacy SSH accepted a client without login")
	}
}

func TestAITerminalSSHSession(t *testing.T) {
	setDecoyModel(t, "", "", "")
	f := openTerminal(t, "ssh", true)
	client := f.ssh(t)
	if ok, _, err := client.SendRequest("tcpip-forward", true, nil); err != nil || ok {
		t.Fatal("global request was not refused")
	}
	if _, _, err := client.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("non-session channel accepted")
	}
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Setenv("TERM", "private-terminal"); err == nil {
		t.Fatal("environment was not refused")
	}
	if err := s.RequestSubsystem("private-subsystem"); err == nil {
		t.Fatal("subsystem was not refused")
	}
	if err := s.RequestPty("private-terminal", 24, 80, gossh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	w, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(out)
	if text := terminalPrompt(t, r, "/"); !strings.Contains(text, "Report delivery") {
		t.Fatal("no report greeting")
	}
	if _, err := client.NewSession(); err == nil {
		t.Fatal("second session accepted")
	}
	for _, name := range []string{"shell", "exec", "subsystem", "auth-agent-req@openssh.com"} {
		if ok, err := s.SendRequest(name, true, nil); err != nil || ok {
			t.Fatalf("request %q not refused", name)
		}
	}
	terminalWrite(t, w, "whoami\r")
	if text := terminalPrompt(t, r, "/"); text != "report-reader\r\n" {
		t.Fatal("wrong virtual identity")
	}
	e := f.event(t, 1, "identity", "local", "fixed")
	terminalWrite(t, w, "status\r\n")
	if text := terminalPrompt(t, r, "/"); !strings.Contains(text, "Queue RD-") {
		t.Fatal("no queue")
	}
	x := f.event(t, 2, "overview", "fallback", "unconfigured")
	if x.Payload["interaction_id"] != e.Payload["interaction_id"] {
		t.Fatal("changed session ID")
	}
	terminalWrite(t, w, "status private\x1b[0m\n")
	if text := terminalPrompt(t, r, "/"); text != "Command unavailable. Type help.\r\n" {
		t.Fatal("unsupported input was not rejected")
	}
	f.event(t, 3, "unsupported", "local", "fixed")
	terminalWrite(t, w, "exit\r")
	if text, err := io.ReadAll(r); err != nil || string(text) != "logout\r\n" {
		t.Fatal("did not exit cleanly")
	}
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	f.event(t, 4, "exit", "local", "fixed")
}

func TestAITerminalSSHExec(t *testing.T) {
	setDecoyModel(t, "", "", "")
	f := openTerminal(t, "ssh", true)
	var previous any
	for _, tc := range []struct {
		cmd, intent, source, reason, reply string
		code                               int
	}{
		{"status", "overview", "fallback", "unconfigured", "Queue RD-", 0},
		{"pwd", "location", "local", "fixed", "/\r\n", 0},
		{"status\nprivate", "unsupported", "local", "fixed", "Command unavailable.", 127},
		{"private" + strings.Repeat("x", terminalLineLimit), "", "", "", "", -1},
		{"status\xff", "", "", "", "", -1},
	} {
		client := f.ssh(t)
		s, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		data, err := s.CombinedOutput(tc.cmd)
		s.Close()
		client.Close()
		if tc.code < 0 {
			if err == nil || len(data) != 0 || len(f.events) != 0 {
				t.Fatal("oversize or invalid UTF-8 exec accepted or recorded")
			}
			continue
		}
		var exit *gossh.ExitError
		if tc.code == 0 && err != nil || tc.code != 0 && (!errors.As(err, &exit) || exit.ExitStatus() != tc.code) ||
			!strings.Contains(string(data), tc.reply) || strings.Contains(string(data), "private") {
			t.Fatalf("invalid exec response for %s: %v", tc.intent, err)
		}
		e := f.event(t, 1, tc.intent, tc.source, tc.reason)
		if previous == e.Payload["interaction_id"] {
			t.Fatal("exec shared a session")
		}
		previous = e.Payload["interaction_id"]
	}
}

func TestAITerminalTelnetPrivacyAndContinuity(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := calls.Add(1)
		var req struct{ Messages []struct{ Content string } }
		var p statusPrompt
		if json.Unmarshal(body, &req) != nil || len(req.Messages) != 2 || json.Unmarshal([]byte(req.Messages[1].Content), &p) != nil ||
			string(body) != string(decoyRequest("queue", p)) || p.Page != 1 || n > 3 || p.Stage != []string{"overview", "details", "history"}[n-1] ||
			p.Previous != []string{"", "overview", "details"}[n-1] || strings.Contains(string(body), "private") || strings.Contains(string(body), "127.0.0.1") ||
			n == 2 && p.Last != (statusSample{"monitoring", 64, 8}) || n == 3 && p.Last != (statusSample{"monitoring", 80, 16}) {
			t.Error("unexpected model context")
			return
		}
		io.WriteString(w, completion([]string{
			`{"status":"monitoring","processed":64,"queued":8,"note":"Queued reports are counted separately."}`,
			`{"status":"monitoring","processed":80,"queued":16,"note":"Queued reports are counted separately."}`,
			`{"status":"private-provider-output","processed":80,"queued":16,"note":"Queued reports are counted separately."}`,
		}[n-1]))
	}))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "private-key")
	f := openTerminal(t, "telnet", true)
	conn := f.dial(t)
	r := bufio.NewReader(conn)
	if greeting := terminalPrompt(t, r, "/"); !strings.Contains(greeting, "Report delivery") || strings.Contains(greeting, "login") || strings.Contains(greeting, "Password") {
		t.Fatal("unexpected login prompt")
	}
	terminalWrite(t, conn, "\xff\xfd\x01\xff\xfd\x03\r\x00")
	if text := terminalPrompt(t, r, "/"); text != "" {
		t.Fatal("blank input or negotiation reflected")
	}
	var id any
	var queue string
	var total int
	for i, tc := range []struct{ cmd, dir, intent, source, reason, contains string }{
		{"help", "/", "help", "local", "fixed", "status, details, history"},
		{"ls", "/", "list", "local", "fixed", "reports/"},
		{"cd reports", "/reports", "navigate", "local", "fixed", ""},
		{"ls", "/reports", "list", "local", "fixed", "status  details  history"},
		{"pwd", "/reports", "location", "local", "fixed", "/reports\r\n"},
		{"cd private-dir", "/reports", "unsupported", "local", "fixed", "Command unavailable."},
		{"status", "/reports", "overview", "model", "ok", "monitoring | delivered=64 queued=8"},
		{"status; private-marker", "/reports", "unsupported", "local", "fixed", "Command unavailable."},
		{"cd ..", "/", "navigate", "local", "fixed", ""},
		{"details", "/", "details", "model", "ok", "Previous interval: delivered=64 queued=8"},
		{"history", "/", "history", "fallback", "invalid_response", "Previous 1: monitoring delivered=80 queued=16"},
	} {
		terminalWrite(t, conn, tc.cmd+"\r\n")
		text := terminalPrompt(t, r, tc.dir)
		if !strings.Contains(text, tc.contains) {
			t.Fatalf("missing fixed text for step %d", i+1)
		}
		e := f.event(t, i+1, tc.intent, tc.source, tc.reason)
		if id == nil {
			id = e.Payload["interaction_id"]
		}
		if e.Payload["interaction_id"] != id || strings.Contains(text, id.(string)) {
			t.Fatal("session ID changed or reflected")
		}
		if tc.source != "local" {
			nextQueue, status, delivered, next := terminalCounts(t, text)
			if status != "monitoring" || e.Payload["status"] != status || queue != "" && (queue != nextQueue || next != total+delivered) {
				t.Fatalf("queue changed at step %d", i+1)
			}
			queue, total = nextQueue, next
		}
	}
	terminalWrite(t, conn, "logout\n")
	if data, err := io.ReadAll(r); err != nil || string(data) != "logout\r\n" {
		t.Fatal("unexpected end of session")
	}
	f.event(t, 12, "exit", "local", "fixed")
	if calls.Load() != 3 || len(f.events) != 0 {
		t.Fatal("unexpected model call or event")
	}
}

func terminalCounts(t *testing.T, text string) (string, string, int, int) {
	t.Helper()
	var queue, status string
	var delivered, queued, total int
	n, err := fmt.Sscanf(text, "Queue RD-%s | %s | delivered=%d queued=%d total=%d", &queue, &status, &delivered, &queued, &total)
	if err != nil || n != 5 || len(queue) != 4 || !slices.Contains(statusValues, status) ||
		!slices.Contains(processedValues, delivered) || !slices.Contains(queuedValues, queued) || total < delivered {
		t.Fatal("invalid queue output")
	}
	return queue, status, delivered, total
}

// Like the HTTP integration test, this is strictly opt-in. Both transports
// must use validated model results. A fallback fails this test.
func TestAITerminalLocalModel(t *testing.T) {
	if os.Getenv("HONEYPOT_DECOY_INTEGRATION") != "1" {
		t.Skip("set HONEYPOT_DECOY_INTEGRATION=1 and configure a dedicated loopback model")
	}
	for _, code := range []string{"ssh", "telnet"} {
		t.Run(code, func(t *testing.T) {
			f := openTerminal(t, code, true)
			r, w := f.console(t)
			var id any
			var queue, status string
			var total int
			for i, cmd := range []string{"status", "details", "history"} {
				start := time.Now()
				terminalWrite(t, w, cmd+"\n")
				q, s, delivered, next := terminalCounts(t, terminalPrompt(t, r, "/"))
				intent := []string{"overview", "details", "history"}[i]
				e := f.event(t, i+1, intent, "model", "ok")
				if i == 0 {
					id, queue, status = e.Payload["interaction_id"], q, s
				}
				if id != e.Payload["interaction_id"] || s != e.Payload["status"] || q != queue || s != status || i != 0 && total+delivered != next {
					t.Fatalf("lost continuity at turn %d", i+1)
				}
				total = next
				t.Logf("turn=%d intent=%s status=%s delivered=%d total=%d elapsed=%s", i+1, intent, s, delivered, total, time.Since(start).Round(time.Millisecond))
			}
			terminalWrite(t, w, "exit\n")
			f.event(t, 4, "exit", "local", "fixed")
		})
	}
}

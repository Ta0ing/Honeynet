package pots_test

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	agentruntime "github.com/honeynet/honeynet/internal/agent/runtime"
	gossh "golang.org/x/crypto/ssh"
)

// Replace an ordinary listener while a connection is still waiting for login.
// The successful Apply receipt must imply the old transport is already closed.
func TestAITerminalSwitchClosesLegacyConnections(t *testing.T) {
	for _, key := range []string{"HONEYPOT_DECOY_MODEL_URL", "HONEYPOT_DECOY_MODEL_KEY", "HONEYPOT_DECOY_MODEL"} {
		t.Setenv(key, "")
	}
	for _, code := range []string{"ssh", "telnet"} {
		t.Run(code, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			must(err)
			addr := l.Addr().(*net.TCPAddr)
			must(l.Close())
			events := make(chan string, 8)
			runtime := agentruntime.New(func(e protocol.Event) { events <- e.EventType })
			defer runtime.Shutdown()
			apply := func(enabled bool) {
				t.Helper()
				results := runtime.Apply(t.Context(), []protocol.PotTarget{{
					ID: "same-instance", Service: code, Port: addr.Port, DesiredStatus: "running",
					Config: map[string]any{"bind": "127.0.0.1", "ai_terminal": enabled},
				}})
				if len(results) != 1 || !results[0].Success || !runtime.Ready() {
					t.Fatalf("could not apply ai_terminal=%t: %+v", enabled, results)
				}
			}
			dial := func() net.Conn {
				t.Helper()
				conn, err := net.DialTimeout("tcp", addr.String(), time.Second)
				must(err)
				t.Cleanup(func() { _ = conn.Close() })
				must(conn.SetDeadline(time.Now().Add(3 * time.Second)))
				return conn
			}
			apply(false)
			old := dial()
			r := bufio.NewReader(old)
			if code == "ssh" {
				banner, err := r.ReadString('\n')
				must(err)
				if !strings.HasPrefix(banner, "SSH-2.0-") {
					t.Fatal("missing SSH greeting")
				}
			} else {
				banner, err := r.ReadString(':')
				must(err)
				if !strings.HasSuffix(banner, "login:") {
					t.Fatal("missing legacy Telnet login")
				}
				_, err = r.ReadByte() // trailing space
				must(err)
			}
			apply(true)
			must(old.SetReadDeadline(time.Now().Add(time.Second)))
			if _, err := r.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("legacy connection survived the mode switch: %v", err)
			}
			conn := dial()
			if code == "ssh" {
				c, chans, reqs, err := gossh.NewClientConn(conn, addr.String(), &gossh.ClientConfig{User: "fixture", HostKeyCallback: gossh.InsecureIgnoreHostKey()})
				must(err)
				client := gossh.NewClient(c, chans, reqs)
				defer client.Close()
				s, err := client.NewSession()
				must(err)
				out, err := s.Output("pwd")
				must(err)
				if string(out) != "/\r\n" {
					t.Fatal("new SSH connection did not use the report console")
				}
			} else {
				_, err := io.WriteString(conn, "exit\r\n")
				must(err)
				out, err := io.ReadAll(io.LimitReader(conn, 4096))
				must(err)
				if !strings.Contains(string(out), "Report delivery") {
					t.Fatal("new Telnet connection did not use the report console")
				}
			}
			if len(events) != 1 || <-events != protocol.AITerminalCapability {
				t.Fatal("unexpected event across mode switch")
			}
		})
	}
}

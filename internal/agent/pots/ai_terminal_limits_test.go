package pots

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestAITerminalConcurrentIsolation(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
				io.WriteString(w, completion(`{"status":"maintenance","processed":48,"queued":2,"note":"Queued reports are counted separately."}`))
			case <-r.Context().Done():
			}
			return
		}
		io.WriteString(w, completion(`{"status":"healthy","processed":80,"queued":16,"note":"Queued reports are counted separately."}`))
	}))
	t.Cleanup(srv.Close)
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
	f := openTerminal(t, "telnet", true)
	a, wa := f.console(t)
	b, wb := f.console(t)
	terminalWrite(t, wa, "cd reports\nstatus\n")
	terminalPrompt(t, a, "/reports")
	first := f.event(t, 1, "navigate", "local", "fixed")
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first model request did not start")
	}
	terminalWrite(t, wb, "pwd\nstatus\n")
	if text := terminalPrompt(t, b, "/"); text != "/\r\n" {
		t.Fatal("directory shared between peers")
	}
	second := f.event(t, 1, "location", "local", "fixed")
	if first.Payload["interaction_id"] == second.Payload["interaction_id"] || first.Src.Port == second.Src.Port {
		t.Fatal("sessions merged")
	}
	if text := terminalPrompt(t, b, "/"); !strings.Contains(text, "healthy") {
		t.Fatal("second session blocked on first")
	}
	if e := f.event(t, 2, "overview", "model", "ok"); e.Payload["interaction_id"] != second.Payload["interaction_id"] {
		t.Fatal("second session changed")
	}
	close(release)
	if text := terminalPrompt(t, a, "/reports"); !strings.Contains(text, "maintenance") {
		t.Fatal("first session overwritten")
	}
	if e := f.event(t, 2, "overview", "model", "ok"); e.Payload["interaction_id"] != first.Payload["interaction_id"] {
		t.Fatal("first session changed")
	}
}

func TestAITerminalShutdown(t *testing.T) {
	for _, code := range []string{"ssh", "telnet"} {
		t.Run(code, func(t *testing.T) {
			started, canceled := make(chan struct{}), make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				close(started)
				<-r.Context().Done()
				close(canceled)
			}))
			t.Cleanup(srv.Close)
			setDecoyModel(t, srv.URL+"/v1/chat/completions", "queue", "")
			f := openTerminal(t, code, true)
			// Also hold a connection before its first input or SSH handshake.
			idle := f.dial(t)
			if _, err := bufio.NewReader(idle).ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			_, w := f.console(t)
			terminalWrite(t, w, "status\n")
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("model request did not start")
			}
			if code == "telnet" {
				f.cancel()
			} else if err := f.service.Stop(); err != nil {
				t.Fatal(err)
			}
			for _, done := range []<-chan struct{}{f.done, canceled} {
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("model or connection outlived listener")
				}
			}
			f.event(t, 1, "overview", "fallback", "canceled")
			if len(decoySlots) != 0 {
				t.Fatal("model slot not released")
			}
			if err := f.service.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAITerminalCapacity(t *testing.T) {
	setDecoyModel(t, "", "", "")
	f := openTerminal(t, "telnet", true)
	for range terminalConnections {
		f.console(t)
	}
	overflow := f.dial(t)
	if err := overflow.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := overflow.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("did not refuse excess connection immediately")
	}
	if err := f.service.Stop(); err != nil {
		t.Fatal(err)
	}
	if len(f.events) != 0 {
		t.Fatal("idle sessions emitted evidence")
	}
}

func TestAITerminalInputBounds(t *testing.T) {
	setDecoyModel(t, "", "", "")
	for _, code := range []string{"ssh", "telnet"} {
		t.Run(code, func(t *testing.T) {
			f := openTerminal(t, code, true)
			r, w := f.console(t)
			terminalWrite(t, w, strings.Repeat("x", terminalLineLimit)+"\n")
			if text := terminalPrompt(t, r, "/"); !strings.Contains(text, "Command unavailable.") {
				t.Fatal("line boundary not respected")
			}
			f.event(t, 1, "unsupported", "local", "fixed")
			terminalWrite(t, w, strings.Repeat("x", terminalLineLimit+1)+"\nstatus\n")
			if data, err := io.ReadAll(r); len(data) != 0 || errors.Is(err, os.ErrDeadlineExceeded) || len(f.events) != 0 {
				t.Fatal("oversize input processed or session stayed open")
			}
			r, w = f.console(t)
			terminalWrite(t, w, strings.Repeat("id\n", terminalTurnLimit)+"status\n")
			data, err := io.ReadAll(r)
			if errors.Is(err, os.ErrDeadlineExceeded) || strings.Count(string(data), "report-reader") != terminalTurnLimit || strings.Contains(string(data), "Queue") {
				t.Fatal("incorrect line budget")
			}
			for i := 1; i <= terminalTurnLimit; i++ {
				f.event(t, i, "identity", "local", "fixed")
			}
			if len(f.events) != 0 {
				t.Fatal("processed further turns after input limit")
			}
		})
	}
}

func TestAITerminalConnectionBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open := func() net.Conn {
			a, b := net.Pipe()
			go runTerminalConnection(t.Context(), a, nil, nil, func(_ context.Context, c net.Conn, _ *terminalSession) {
				io.Copy(io.Discard, c)
			})
			return b
		}
		start := time.Now()
		idle := open()
		defer idle.Close()
		if _, err := idle.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(start) != terminalIdle {
			t.Fatal("idle deadline not enforced")
		}
		active := open()
		defer active.Close()
		start = time.Now()
		for time.Since(start)+terminalIdle/2 < statusLifetime {
			time.Sleep(terminalIdle / 2)
			terminalWrite(t, active, "x")
		}
		if _, err := active.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(start) != statusLifetime {
			t.Fatal("activity renewed absolute deadline")
		}
		flood := open()
		defer flood.Close()
		if n, err := flood.Write(make([]byte, terminalWireLimit+1)); n != terminalWireLimit || err == nil {
			t.Fatal("transport read limit not enforced")
		}
	})
}

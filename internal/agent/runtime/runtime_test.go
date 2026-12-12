package runtime

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestReadinessTracksServingLoopsAndRecoversOnReplay(t *testing.T) {
	for _, service := range []string{"http", "redis", "dns"} {
		t.Run(service, func(t *testing.T) {
			r := New(func(protocol.Event) { t.Error("readiness generated an event") })
			defer r.Shutdown()
			if r.Ready() {
				t.Fatal("no target snapshot received")
			}
			// Use an ephemeral port to exercise all three implementations.
			targets := []protocol.PotTarget{{ID: service, Service: service, DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1"}}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			requireResult(t, r.Apply(ctx, targets), "running", true)
			first := r.instances[service]
			requireResult(t, r.Apply(ctx, targets), "running", true)
			if !r.Ready() || r.instances[service] != first {
				t.Fatal("replay replaced a healthy listener")
			}
			cancel()
			select {
			case <-first.done:
			case <-time.After(2 * time.Second):
				t.Fatal("serving loop did not exit")
			}
			if r.Ready() || r.Statuses()[0]["status"] != "error" {
				t.Fatal("lost listener remained healthy")
			}
			requireResult(t, r.Apply(t.Context(), targets), "running", true)
			if !r.Ready() || r.instances[service] == first {
				t.Fatal("replay did not restore a failed listener")
			}
			if len(r.Apply(t.Context(), nil)) != 0 || !r.Ready() {
				t.Fatal("explicit empty snapshot did not converge")
			}
		})
	}
}

type failedStop struct {
	pots.Service
	err error
}

func (s *failedStop) Stop() error { return s.err }

func TestStopFailureCannotConfirmDeletionOrReplacement(t *testing.T) {
	r := New(func(protocol.Event) {})
	defer r.Shutdown()
	s := &failedStop{err: errors.New("still draining")}
	r.instances["old"] = &instance{service: s}
	updated := []protocol.PotTarget{{ID: "old", Service: "http", DesiredStatus: "running"}}
	for _, snapshot := range [][]protocol.PotTarget{updated, nil} {
		requireResult(t, r.Apply(t.Context(), snapshot), "error", false)
		if r.Ready() || r.instances["old"].service != s || r.Statuses()[0]["status"] != "error" {
			t.Fatal("failed stop was discarded")
		}
	}
	s.err = nil
	if results := r.Apply(t.Context(), nil); len(results) != 0 || !r.Ready() || r.Count() != 0 {
		t.Fatalf("resolved stop did not converge: %#v", results)
	}
}

func TestAIDefenseToggleClearsInstanceState(t *testing.T) {
	var observations atomic.Int32
	r := New(func(event protocol.Event) {
		if event.EventType == "web.ai_defense" {
			observations.Add(1)
		}
	})
	defer r.Shutdown()
	pot := protocol.PotTarget{ID: "portal", Service: "http", Port: freeTCPPort(t), DesiredStatus: "running"}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		enabled any
		codes   []int
		events  int32
	}{
		{nil, []int{200, 200, 200}, 0},
		{true, []int{200, 200, 429}, 3},
		{false, []int{200, 200, 200}, 3},
		{true, []int{200}, 4},
	} {
		pot.Config = map[string]any{"bind": "127.0.0.1"}
		if tc.enabled != nil {
			pot.Config["ai_defense"] = tc.enabled
		}
		requireResult(t, r.Apply(t.Context(), []protocol.PotTarget{pot}), "running", true)
		for _, code := range tc.codes {
			resp, err := client.Get("http://127.0.0.1:" + strconv.Itoa(pot.Port) + "/v1/models")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != code {
				t.Fatalf("enabled=%v: got %d, want %d", tc.enabled, resp.StatusCode, code)
			}
		}
		if observations.Load() != tc.events {
			t.Fatalf("enabled=%v: got %d events, want %d", tc.enabled, observations.Load(), tc.events)
		}
	}
}

func TestApplyControlsListenerLifecycle(t *testing.T) {
	runtime := New(func(protocol.Event) {})
	t.Cleanup(runtime.Shutdown)
	firstPort := freeTCPPort(t)
	secondPort := freeTCPPort(t)
	for secondPort == firstPort {
		secondPort = freeTCPPort(t)
	}

	target := protocol.PotTarget{
		ID: "pot-crud", Service: "http", Name: "first", Port: firstPort,
		DesiredStatus: "running", Config: map[string]any{"bind": "127.0.0.1"},
	}
	requireResult(t, runtime.Apply(context.Background(), []protocol.PotTarget{target}), "running", true)
	waitTCPState(t, firstPort, true)

	target.Name = "second"
	target.Port = secondPort
	requireResult(t, runtime.Apply(context.Background(), []protocol.PotTarget{target}), "running", true)
	waitTCPState(t, firstPort, false)
	waitTCPState(t, secondPort, true)

	target.DesiredStatus = "stopped"
	requireResult(t, runtime.Apply(context.Background(), []protocol.PotTarget{target}), "stopped", true)
	waitTCPState(t, secondPort, false)

	target.DesiredStatus = "running"
	requireResult(t, runtime.Apply(context.Background(), []protocol.PotTarget{target}), "running", true)
	waitTCPState(t, secondPort, true)

	if results := runtime.Apply(context.Background(), nil); len(results) != 0 {
		t.Fatalf("delete reconciliation returned results: %#v", results)
	}
	waitTCPState(t, secondPort, false)
	if runtime.Count() != 0 {
		t.Fatalf("runtime still has %d instances after delete", runtime.Count())
	}
}

func requireResult(t *testing.T, results []protocol.PotResult, status string, success bool) {
	t.Helper()
	if len(results) != 1 || results[0].Status != status || results[0].Success != success {
		t.Fatalf("Apply() = %#v, want status=%s success=%t", results, status, success)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitTCPState(t *testing.T, port int, open bool) {
	t.Helper()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(2 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = connection.Close()
		}
		if (err == nil) == open {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP %s open=%t, want %t (last error: %v)", address, err == nil, open, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

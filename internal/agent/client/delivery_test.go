package client

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestDeliveryHeartbeatTransitions(t *testing.T) {
	type status = protocol.DeliveryStatus
	for _, tc := range []struct {
		name          string
		before, after status
		send          bool
	}{
		{"ordinary enqueue", status{}, status{QueuedBytes: 100}, false},
		{"ordinary ACK", status{QueuedBytes: 100}, status{QueuedBytes: 50, AckMS: 32, Rate: 5}, false},
		{"queue drained", status{QueuedBytes: 50}, status{}, true},
		{"enter high", status{}, status{High: true}, true},
		{"leave high", status{High: true}, status{}, true},
		{"rejection counter only", status{High: true}, status{High: true, Rejected: 1}, false},
		{"transient failure", status{}, status{Failures: 2, RetryAfterMS: 1000}, false},
		{"failure threshold", status{Failures: 2}, status{Failures: 3}, true},
		{"continued backoff", status{Failures: 3}, status{Failures: 4, RetryAfterMS: 9000}, false},
		{"upload recovered", status{Failures: 4}, status{}, true},
		{"write failed", status{}, status{WriteFailed: true}, true},
		{"write recovered", status{WriteFailed: true}, status{}, true},
	} {
		if got := deliveryChanged(tc.before, tc.after); got != tc.send {
			t.Errorf("%s: send=%t, want %t", tc.name, got, tc.send)
		}
	}
}

func TestDeliveryHeartbeatSnapshot(t *testing.T) {
	c, q := uploaderTestClient(t, "https://agent.example", uploadEvent("one", "数据"))
	c.upload.failed(true)
	n, d := c.deliveryStatus()
	if n != 1 || !d.ValidFor(n) || d != (protocol.DeliveryStatus{QueuedBytes: q.Stats().Bytes, Rate: 2, Failures: 1}) {
		t.Fatalf("pending=%d status=%+v", n, d)
	}
	if err := q.Ack([]string{"one"}); err != nil {
		t.Fatal(err)
	}
	c.upload.confirmed(45*time.Millisecond, q.Stats())
	n, d = c.deliveryStatus()
	if n != 0 || !d.ValidFor(n) || d != (protocol.DeliveryStatus{Rate: 3, AckMS: 45}) {
		t.Fatalf("drained=%d status=%+v", n, d)
	}
}

func TestHelloAndHeartbeatPopulateRoleAndQueuedEvents(t *testing.T) {
	c, q := uploaderTestClient(t, "https://agent.example", uploadEvent("one", "a"), uploadEvent("two", "b"))
	c.cfg.Role = protocol.AgentRoleSandbox

	hello := c.buildHelloMessage()
	if hello.Role != protocol.AgentRoleSandbox || hello.QueuedEvents != 2 {
		t.Fatalf("hello role=%q queued=%d, want sandbox/2", hello.Role, hello.QueuedEvents)
	}
	helloJSON, err := json.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(helloJSON), `"role":"sandbox"`) || !strings.Contains(string(helloJSON), `"queued_events":2`) {
		t.Fatalf("unexpected hello JSON: %s", helloJSON)
	}

	n, d := c.deliveryStatus()
	beat := c.buildHeartbeatMessage(n, d, true, nil, 3, "ref-1", nil, nil, 4, 5, 6)
	if beat.Role != protocol.AgentRoleSandbox || beat.QueuedEvents != 2 {
		t.Fatalf("heartbeat role=%q queued=%d, want sandbox/2", beat.Role, beat.QueuedEvents)
	}
	beatJSON, err := json.Marshal(beat)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(beatJSON), `"role":"sandbox"`) || !strings.Contains(string(beatJSON), `"queued_events":2`) {
		t.Fatalf("unexpected heartbeat JSON: %s", beatJSON)
	}

	// Verify omitempty on protocol structs when role is empty and queued_events is 0.
	emptyJSON, err := json.Marshal(protocol.HelloMessage{Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(emptyJSON), `"role"`) || strings.Contains(string(emptyJSON), `"queued_events"`) {
		t.Fatalf("expected role and queued_events omitted when zero: %s", emptyJSON)
	}
	emptyBeatJSON, err := json.Marshal(protocol.HeartbeatMessage{Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(emptyBeatJSON), `"role"`) || strings.Contains(string(emptyBeatJSON), `"queued_events"`) {
		t.Fatalf("expected heartbeat role and queued_events omitted when zero: %s", emptyBeatJSON)
	}
	if err := q.Ack([]string{"one", "two"}); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 0 {
		t.Fatalf("expected empty queue, got %d", q.Len())
	}
}

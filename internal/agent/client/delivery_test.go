package client

import (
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

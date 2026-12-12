package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
)

func TestUploadRatePacesHTTPStarts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		count    int
		payload  string
		rtt      time.Duration
		wantRate int
		gap      time.Duration
	}{
		{"byte split", 2, strings.Repeat("<", 180<<10), 100 * time.Millisecond, 4, 250 * time.Millisecond},
		{"ordinary backlog", 2 * protocol.MaxBatchEvents, "", 100 * time.Millisecond, 4, 250 * time.Millisecond},
		{"high pressure", protocol.QueueHighEvents, "", 10 * time.Millisecond, 4, 250 * time.Millisecond},
		{"slow server", 2 * protocol.MaxBatchEvents, "", 1250 * time.Millisecond, 4, 1250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := make([]protocol.Event, tc.count)
				for i := range events {
					events[i] = uploadEvent(fmt.Sprint(i), tc.payload)
				}
				c, q := uploaderTestClient(t, "https://agent.example", events...)
				start := time.Now()
				calls := 0
				c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
					calls++
					gap := time.Since(start)
					s := c.upload.snapshot()
					switch calls {
					case 1:
						if gap != 0 || s != (uploadSnapshot{Rate: 4}) {
							t.Fatalf("initial dispatch at %v: %+v", gap, s)
						}
					case 2:
						if gap != tc.gap || s != (uploadSnapshot{Rate: tc.wantRate, AckMS: tc.rtt.Milliseconds()}) {
							t.Fatalf("second dispatch at %v: %+v", gap, s)
						}
					default:
						t.Fatalf("unexpected dispatch %d", calls)
					}
					time.Sleep(tc.rtt)
					return acknowledgeUpload(ids)
				})}
				// One flush can contain multiple requests when bytes force a split.
				for calls < 2 && q.Len() > 0 {
					if err := c.flush(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				if calls != 2 {
					t.Fatalf("calls=%d", calls)
				}
			})
		})
	}
}

func TestUploadRateBoundsAndRecovery(t *testing.T) {
	var u uploadController
	high := queue.Stats{High: true, Pending: protocol.QueueHighEvents}
	u.confirmed(100*time.Millisecond, high)
	u.confirmed(300*time.Millisecond, high)
	if s := u.snapshot(); s != (uploadSnapshot{Rate: 4, AckMS: 150}) {
		t.Fatalf("smoothed latency and neutral band: %+v", s)
	}
	for range 20 {
		u.confirmed(10*time.Millisecond, high)
	}
	if s := u.snapshot(); s.Rate != protocol.MaxUploadRate {
		t.Fatalf("cap: %+v", s)
	}
	u.confirmed(10*time.Millisecond, queue.Stats{Pending: 1, Bytes: 10})
	if s := u.snapshot(); s.Rate != normalUploadRate {
		t.Fatalf("low load: %+v", s)
	}
	u.confirmed(10*time.Millisecond, queue.Stats{Pending: 3, Bytes: protocol.MaxBatchJSONBytes})
	if s := u.snapshot(); s.Rate != normalUploadRate+1 {
		t.Fatalf("byte backlog: %+v", s)
	}
	for range 300 {
		u.failed(true)
	}
	if s := u.snapshot(); s.Rate != 1 || s.Failures != 255 || s.AckMS != 10 {
		t.Fatalf("floor: %+v", s)
	}
	u.confirmed(0, queue.Stats{})
	if s := u.snapshot(); s != (uploadSnapshot{Rate: 1, AckMS: 10}) {
		t.Fatalf("terminal rejection: %+v", s)
	}
	for range 5 {
		u.confirmed(10*time.Millisecond, queue.Stats{})
	}
	if s := u.snapshot(); s != (uploadSnapshot{Rate: normalUploadRate, AckMS: 10}) {
		t.Fatalf("recovered: %+v", s)
	}
}

func TestUploadRateSlowACKAndStaleAverage(t *testing.T) {
	var u uploadController
	u.confirmed(2*time.Minute, queue.Stats{})
	if s := u.snapshot(); s != (uploadSnapshot{Rate: normalUploadRate, AckMS: 60_000}) {
		t.Fatalf("bounded latency: %+v", s)
	}
	high := queue.Stats{High: true, Pending: protocol.QueueHighEvents}
	for range boostFastACKs {
		u.confirmed(20*time.Millisecond, high)
	}
	if s := u.snapshot(); s.Rate != normalUploadRate || s.AckMS <= slowUploadACK.Milliseconds() {
		t.Fatalf("stale average: %+v", s)
	}
	for range 32 {
		u.confirmed(20*time.Millisecond, high)
	}
	if s := u.snapshot(); s.Rate != protocol.MaxUploadRate || s.AckMS > fastUploadACK.Milliseconds() {
		t.Fatalf("recovery: %+v", s)
	}
}

func TestUploadRateIgnoresLocalAckPersistenceFailure(t *testing.T) {
	c, q := uploaderTestClient(t, "https://agent.example", uploadEvent("pending", ""))
	c.http = &http.Client{Transport: uploadTransport(acknowledgeUpload)}
	staging := filepath.Join(filepath.Dir(q.DeadLetterPath()), "pending-events.json.tmp")
	if err := os.Mkdir(staging, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.flush(t.Context()); err == nil || q.Len() != 1 {
		t.Fatalf("err=%v pending=%d", err, q.Len())
	}
	if s := c.upload.snapshot(); s != (uploadSnapshot{Rate: normalUploadRate, Failures: 1}) {
		t.Fatalf("disk failure: %+v", s)
	}
}

func TestUploadSplitProgressRestartsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		payload := strings.Repeat("<", 180<<10)
		c, q := uploaderTestClient(t, "https://agent.example", uploadEvent("first", payload), uploadEvent("last", payload))
		calls := make(chan int, 4)
		count := 0
		c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
			count++
			calls <- count
			if count == 3 {
				return acknowledgeUpload(ids)
			}
			return uploadReply(http.StatusServiceUnavailable, "")
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.runUploader(ctx)
		for range 4 {
			<-calls
		}
		synctest.Wait()
		s := c.upload.snapshot()
		if s.Failures != 1 || s.RetryAfterMS < 1000 || s.RetryAfterMS > 2000 || s.AckMS != 1 || q.Len() != 1 {
			t.Fatalf("after split: %+v pending=%d", s, q.Len())
		}
		time.Sleep(500 * time.Millisecond)
		if after := c.upload.snapshot().RetryAfterMS; after != s.RetryAfterMS-500 {
			t.Fatalf("retry countdown %d -> %d", s.RetryAfterMS, after)
		}
		cancel()
		synctest.Wait()
		if count != 4 || c.upload.snapshot().RetryAfterMS != 0 || q.Len() != 1 {
			t.Fatalf("canceled retry: calls=%d snapshot=%+v pending=%d", count, c.upload.snapshot(), q.Len())
		}
	})
}

func TestUploaderIdleWakeAndCancelPacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := uploaderTestClient(t, "https://agent.example")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var sent []time.Time
		c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
			sent = append(sent, time.Now())
			return acknowledgeUpload(ids)
		})}
		go c.runUploader(ctx)
		for i := range 2 {
			time.Sleep(time.Minute)
			if err := q.Add(uploadEvent(fmt.Sprint(i), "")); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(sent) != i+1 || !sent[i].Equal(time.Now()) {
				t.Fatalf("idle dispatch %v at %v", sent, time.Now())
			}
		}
		if err := q.Add(uploadEvent("unconfirmed", "")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if s := c.upload.snapshot(); len(sent) != 2 || q.Len() != 1 || s != (uploadSnapshot{Rate: 4, AckMS: 1}) {
			t.Fatalf("canceled pacing: sent=%v pending=%d snapshot=%+v", sent, q.Len(), s)
		}
	})
}

// Exercise the HTTP transport signal without creating a socket.
type uploadConnectionTransport struct {
	reused bool
	uploadTransport
}

func (c *uploadConnectionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	if trace == nil || trace.GotConn == nil {
		return nil, fmt.Errorf("missing upload connection trace")
	}
	trace.GotConn(httptrace.GotConnInfo{Reused: c.reused})
	return c.uploadTransport.RoundTrip(req)
}

func TestUploadRateReusedAndReplacementConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		steps := []struct {
			reused bool
			rate   int
		}{
			{false, 4}, {false, 4}, {false, 4}, {false, 4},
			{true, 4}, {true, 4}, {true, 5}, {true, 6},
			{false, 4}, {true, 4}, {true, 4}, {true, 5},
		}
		events := make([]protocol.Event, (len(steps)+1)*protocol.MaxBatchEvents)
		for i := range events {
			events[i] = uploadEvent(fmt.Sprint(i), "")
		}
		c, _ := uploaderTestClient(t, "https://agent.invalid", events...)
		transport := &uploadConnectionTransport{uploadTransport: func(ids []string) (*http.Response, error) {
			time.Sleep(40 * time.Millisecond)
			return acknowledgeUpload(ids)
		}}
		c.http = &http.Client{Transport: transport}
		for i, step := range steps {
			transport.reused = step.reused
			if err := c.flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			if s := c.upload.snapshot(); s.Rate != step.rate || s.AckMS != 40 {
				t.Fatalf("step %d: want %d, got %+v", i, step.rate, s)
			}
		}
		c.upload.failed(true)
		c.upload.newConnection()
		if s := c.upload.snapshot(); s != (uploadSnapshot{Rate: 2, AckMS: 40, Failures: 1}) {
			t.Fatalf("new connection bypassed congestion: %+v", s)
		}
	})
}

func TestUploadRateWatermarkAndRefusal(t *testing.T) {
	var u uploadController
	var q queue.Stats
	check := func(count, mib, rate int, high bool) {
		t.Helper()
		q.Pending, q.Bytes = count, int64(mib)<<20
		q.High = protocol.QueueHigh(count, q.Bytes, q.High)
		u.confirmed(40*time.Millisecond, q)
		if s := u.snapshot(); s.Rate != rate || q.High != high {
			t.Fatalf("queue=%+v rate=%d, want rate=%d high=%t", q, s.Rate, rate, high)
		}
	}
	for range boostFastACKs - 1 {
		check(8000, 16, 4, true)
	}
	check(5001, 16, 6, true)
	check(5000, 17, 8, true)
	check(5000, 16, 9, false)
	check(4999, 17, 10, false)
	check(99, 1, 4, false)
	for range 20 {
		u.confirmed(40*time.Millisecond, queue.Stats{High: true, Pending: 8000})
	}
	for i, rate := range []int{10, 5, 2, 1, 1} {
		u.failed(true)
		if s := u.snapshot(); s.Rate != rate || s.Failures != i+1 {
			t.Fatalf("refusal %d: %+v", i, s)
		}
	}
	u.confirmed(1200*time.Millisecond, q)
	if s := u.snapshot(); s.Rate != 1 || s.Failures != 0 {
		t.Fatalf("slow success raised the failure ceiling: %+v", s)
	}
}

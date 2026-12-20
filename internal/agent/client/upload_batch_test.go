package client

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
)

type uploadTransport func([]string) (*http.Response, error)

func (reply uploadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	if req.Header.Get("Content-Encoding") != "gzip" || req.ContentLength <= 0 || req.ContentLength > protocol.MaxBatchWireBytes {
		return nil, fmt.Errorf("invalid compressed batch of %d bytes", req.ContentLength)
	}
	reader, err := gzip.NewReader(req.Body)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil || len(data) > protocol.MaxBatchJSONBytes {
		return nil, fmt.Errorf("JSON bytes=%d err=%v", len(data), err)
	}
	var events []protocol.Event
	if err := json.Unmarshal(data, &events); err != nil || len(events) == 0 || len(events) > protocol.MaxBatchEvents {
		return nil, fmt.Errorf("invalid batch count=%d err=%v", len(events), err)
	}
	var ids []string
	for _, event := range events {
		ids = append(ids, event.EventID)
	}
	return reply(ids)
}

func uploadReply(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func acknowledgeUpload(ids []string) (*http.Response, error) {
	body, _ := json.Marshal(map[string]any{"data": map[string]any{"ack_ids": ids}})
	return uploadReply(http.StatusOK, string(body))
}

func uploadEvent(id, data string) protocol.Event {
	return protocol.Event{EventID: id, EventType: "web.request", TS: 1, Payload: map[string]any{"data": data}}
}

func noisyPayload(size int) string {
	b := make([]byte, size)
	_, _ = rand.New(rand.NewSource(7)).Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func reopenUploadQueue(t *testing.T, q *queue.Queue) *queue.Queue {
	t.Helper()
	reopened, err := queue.Open(filepath.Join(filepath.Dir(q.DeadLetterPath()), "pending-events.json"))
	if err != nil {
		t.Fatal(err)
	}
	return reopened
}

func TestFlushSplitsByEncodedAndCompressedBytes(t *testing.T) {
	for _, test := range []struct{ name, data string }{
		{"JSON escaping", strings.Repeat("<", 180<<10)},
		{"UTF-8 bytes", strings.Repeat("雪", 350<<10)},
		{"gzip", noisyPayload(600 << 10)},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, q := uploaderTestClient(t, "https://agent.example",
				uploadEvent("first", test.data), uploadEvent("second", test.data), uploadEvent("tail", ""))
			var batches [][]string
			c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
				batches = append(batches, ids)
				return acknowledgeUpload(ids)
			})}
			if err := c.flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(batches, [][]string{{"first"}, {"second", "tail"}}) || q.Len() != 0 {
				t.Fatalf("batches=%v pending=%d", batches, q.Len())
			}
		})
	}
}

func TestFlushSplitsBeforeRepeatedID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := uploaderTestClient(t, "https://agent.example",
			uploadEvent("a", "first"), uploadEvent("b", ""), uploadEvent("a", "second"), uploadEvent("c", ""))
		var batches [][]string
		c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
			batches = append(batches, ids)
			if len(batches) == 2 {
				// Lose the response after the first batch was committed.
				return nil, io.ErrUnexpectedEOF
			}
			return acknowledgeUpload(ids)
		})}
		if err := c.flush(t.Context()); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("first flush: err=%v batches=%v", err, batches)
		}
		c.queue = reopenUploadQueue(t, q)
		left := c.queue.Batch(0)
		if len(left) != 2 || left[0].EventID != "a" || left[0].Payload["data"] != "second" || left[1].EventID != "c" {
			t.Fatalf("unexpected pending events after lost receipt: %+v", left)
		}
		if err := c.flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := [][]string{{"a", "b"}, {"a", "c"}, {"a", "c"}}
		if !reflect.DeepEqual(batches, want) || reopenUploadQueue(t, c.queue).Len() != 0 {
			t.Fatalf("batches=%v pending=%d", batches, c.queue.Len())
		}
	})
}

func TestFlushIsolatesRepeatedIDWithoutBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := uploaderTestClient(t, "https://agent.example",
			uploadEvent("shared", "first"), uploadEvent("shared", "second"), uploadEvent("tail", ""))
		var batches [][]string
		c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
			batches = append(batches, ids)
			if len(batches) == 1 {
				return uploadReply(http.StatusOK, `{"data":{"reject":[{"event_id":"shared","fatal":true}]}}`)
			}
			return acknowledgeUpload(ids)
		})}
		if err := c.flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(batches, [][]string{{"shared"}, {"shared", "tail"}}) || reopenUploadQueue(t, q).Len() != 0 {
			t.Fatalf("batches=%v pending=%d", batches, q.Len())
		}
		data, err := os.ReadFile(q.DeadLetterPath())
		if err != nil {
			t.Fatal(err)
		}
		var record queue.DeadLetterRecord
		if err := json.Unmarshal(data, &record); err != nil || record.Event.Payload["data"] != "first" {
			t.Fatalf("expected only the first copy in the dead-letter file: %v", err)
		}
	})
}

func TestFlushIsolatesOnlyOversizeSingletons(t *testing.T) {
	exact := uploadEvent("exact", "")
	frame, _ := json.Marshal([]protocol.Event{exact})
	exact.Payload["data"] = strings.Repeat("a", protocol.MaxBatchJSONBytes-len(frame))
	for _, test := range []struct{ reason, data string }{
		{"JSON", strings.Repeat("x", (4<<20)+1)},
		{"gzip", noisyPayload(1100 << 10)},
	} {
		t.Run(test.reason, func(t *testing.T) {
			c, q := uploaderTestClient(t, "https://agent.example", exact, uploadEvent("too-big", test.data), uploadEvent("tail", ""))
			var sent []string
			c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
				sent = append(sent, ids...)
				return acknowledgeUpload(ids)
			})}
			if err := c.flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(sent, []string{"exact", "tail"}) || reopenUploadQueue(t, q).Len() != 0 {
				t.Fatalf("sent=%v pending=%d", sent, q.Len())
			}
			data, err := os.ReadFile(q.DeadLetterPath())
			if err != nil {
				t.Fatal(err)
			}
			var record queue.DeadLetterRecord
			if err := json.Unmarshal(data, &record); err != nil || record.Event.EventID != "too-big" ||
				record.Event.Payload["data"] != test.data || !strings.Contains(record.Reason, test.reason) {
				t.Fatalf("bad dead letter: id=%q reason=%q err=%v", record.Event.EventID, record.Reason, err)
			}
		})
	}
}

func TestFlushKeepsOversizeEventOnDeadLetterWriteFailure(t *testing.T) {
	c, q := uploaderTestClient(t, "https://agent.example",
		uploadEvent("large", strings.Repeat("x", protocol.MaxBatchJSONBytes)), uploadEvent("tail", ""))
	c.http = &http.Client{Transport: uploadTransport(acknowledgeUpload)}
	if err := os.Mkdir(q.DeadLetterPath(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.flush(t.Context()); err == nil {
		t.Fatal("failed isolation must schedule retry")
	}
	if err := os.Remove(q.DeadLetterPath()); err != nil {
		t.Fatal(err)
	}
	c.queue = reopenUploadQueue(t, q)
	pending := c.queue.Batch(2)
	if len(pending) != 2 || pending[0].EventID != "large" || pending[1].EventID != "tail" {
		t.Fatal("lost pending events after failure")
	}
	if err := c.flush(t.Context()); err != nil || c.queue.Len() != 0 {
		t.Fatalf("recovery: err=%v pending=%d", err, c.queue.Len())
	}
}

func TestFlushRejectsUntrustedOrIncompleteReceipts(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{"proxy limit", 413, `{"data":{"reject":[{"event_id":"sent","fatal":true}]}}`},
		{"request timeout", 408, "timeout"},
		{"authorization failure", 403, "forbidden"},
		{"failed request", 503, `{"data":{"ack_ids":["sent"]}}`},
		{"empty", 200, `{"data":{"ack_ids":[]}}`},
		{"truncated", 200, `{"data":{"ack_ids":["sent"]}`},
		{"trailing", 200, `{"data":{"ack_ids":["sent"]}} {}`},
		{"oversized", 200, `{"data":{"ack_ids":["sent"]}}` + strings.Repeat(" ", protocol.MaxBatchJSONBytes)},
		{"duplicate", 200, `{"data":{"ack_ids":["sent","sent"]}}`},
		{"foreign ack", 200, `{"data":{"ack_ids":["later"]}}`},
		{"foreign reject", 200, `{"data":{"reject":[{"event_id":"later","fatal":true}]}}`},
		{"contradiction", 200, `{"data":{"ack_ids":["sent"],"reject":[{"event_id":"sent","fatal":true}]}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, q := uploaderTestClient(t, "https://agent.example", uploadEvent("sent", ""))
			c.http = &http.Client{Transport: uploadTransport(func(_ []string) (*http.Response, error) {
				if err := q.Add(uploadEvent("later", "")); err != nil {
					t.Fatal(err)
				}
				return uploadReply(test.status, test.body)
			})}
			if err := c.flush(t.Context()); err == nil || reopenUploadQueue(t, q).Len() != 2 {
				t.Fatalf("err=%v pending=%d", err, q.Len())
			}
			wantRate := normalUploadRate / 2
			if test.status == http.StatusRequestEntityTooLarge || test.status == http.StatusForbidden {
				wantRate = normalUploadRate
			}
			if got := c.upload.snapshot(); got != (uploadSnapshot{Rate: wantRate, Failures: 1}) {
				t.Fatalf("unconfirmed upload: %+v", got)
			}
			if _, err := os.Stat(q.DeadLetterPath()); !os.IsNotExist(err) {
				t.Fatalf("unexpected dead-letter file: %v", err)
			}
		})
	}
}

func TestFlushRetriesOnlyUnconfirmedEventsAfterAckFailure(t *testing.T) {
	c, q := uploaderTestClient(t, "https://agent.example",
		uploadEvent("accepted", ""), uploadEvent("retry", ""), uploadEvent("missing", ""))
	c.http = &http.Client{Transport: uploadTransport(func(_ []string) (*http.Response, error) {
		return uploadReply(http.StatusOK, `{"data":{"ack_ids":["accepted"],"reject":[{"event_id":"retry"}]}}`)
	})}
	if err := c.flush(t.Context()); !errors.Is(err, errUploadPending) {
		t.Fatalf("partial response: %v", err)
	}
	c.queue = reopenUploadQueue(t, q)
	lost := true
	c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
		if !slices.Equal(ids, []string{"retry", "missing"}) {
			t.Fatalf("retry sent %v", ids)
		}
		if lost {
			lost = false
			return nil, io.ErrUnexpectedEOF
		}
		return acknowledgeUpload(ids)
	})}
	if err := c.flush(t.Context()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lost ACK: %v", err)
	}
	c.queue = reopenUploadQueue(t, c.queue)
	staging := filepath.Join(filepath.Dir(q.DeadLetterPath()), "pending-events.json.tmp")
	if err := os.Mkdir(staging, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.flush(t.Context()); err == nil || c.queue.Len() != 2 {
		t.Fatalf("failed ACK persistence: err=%v pending=%d", err, c.queue.Len())
	}
	if err := os.Remove(staging); err != nil {
		t.Fatal(err)
	}
	c.queue = reopenUploadQueue(t, c.queue)
	if err := c.flush(t.Context()); err != nil || c.queue.Len() != 0 {
		t.Fatalf("retry: err=%v pending=%d", err, c.queue.Len())
	}
}

func TestUploadReceiptDoesNotRemoveLaterCopy(t *testing.T) {
	for _, reply := range []string{
		`{"data":{"ack_ids":["copy"]}}`,
		`{"data":{"reject":[{"event_id":"copy","reason":"invalid","fatal":true}]}}`,
	} {
		c, q := uploaderTestClient(t, "https://agent.example", uploadEvent("copy", "first"))
		c.http = &http.Client{Transport: uploadTransport(func(_ []string) (*http.Response, error) {
			if err := q.Add(uploadEvent("copy", "later")); err != nil {
				t.Fatal(err)
			}
			return uploadReply(http.StatusOK, reply)
		})}
		if err := c.flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		left := reopenUploadQueue(t, q).Batch(2)
		if len(left) != 1 || left[0].Payload["data"] != "later" {
			t.Fatalf("receipt removed unsent evidence: %+v", left)
		}
	}
}

func TestUploaderBackoffAndPacedDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := make([]protocol.Event, protocol.MaxBatchEvents+1)
		for i := range events {
			events[i] = uploadEvent(fmt.Sprint(i), "")
		}
		c, q := uploaderTestClient(t, "https://agent.example", events...)
		attempts := make(chan time.Time, 16)
		count := 0
		c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
			attempts <- time.Now()
			count++
			switch {
			case count == 1:
				return uploadReply(429, "rate limited")
			case count == 2:
				return uploadReply(200, `{"data":{"reject":[{"event_id":"0"}]}}`)
			case count <= 7:
				return nil, io.ErrUnexpectedEOF
			default:
				return acknowledgeUpload(ids)
			}
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		go c.runUploader(ctx)
		last := <-attempts
		if !last.Equal(start) {
			t.Fatal("persisted queue was not drained immediately")
		}
		limit := 2 * time.Second
		for i := 0; i < 7; i++ {
			synctest.Wait()
			s := c.upload.snapshot()
			if s.Failures != i+1 || s.AckMS != 0 || s.Rate != max(1, normalUploadRate>>(i+1)) ||
				s.RetryAfterMS < (limit/2).Milliseconds() || s.RetryAfterMS > limit.Milliseconds() {
				t.Fatalf("retry %d: %+v", i, s)
			}
			if err := q.Add(uploadEvent(fmt.Sprintf("new-%d", i), "")); err != nil {
				t.Fatal(err)
			}
			next := <-attempts
			if delay := next.Sub(last); delay < limit/2 || delay > limit {
				t.Fatalf("retry %d delay %v outside [%v, %v]", i, delay, limit/2, limit)
			}
			last = next
			limit = min(2*limit, time.Minute)
		}
		if gap := (<-attempts).Sub(last); gap != time.Second/2 {
			t.Fatalf("recovery at two batches/s: gap %v", gap)
		}
		synctest.Wait()
		if s := c.upload.snapshot(); q.Len() != 0 || s != (uploadSnapshot{Rate: 3, AckMS: 1}) {
			t.Fatalf("remaining=%d snapshot=%+v", q.Len(), s)
		}
	})
}

// Measure all splits needed to drain one queue snapshot, excluding disk and HTTP.
func BenchmarkEncodeUploadSnapshot(b *testing.B) {
	const size = 24 << 10
	noise := noisyPayload(protocol.MaxBatchEvents * size * 3 / 4)
	text := strings.Repeat("雪", size/3)
	large := noisyPayload(1100 << 10)
	for _, test := range []struct {
		name    string
		payload func(int) string
	}{
		{"small", func(int) string { return "ok" }},
		{"text24KiB", func(int) string { return text }},
		{"noise24KiB", func(i int) string { return noise[i*size : (i+1)*size] }},
		{"oversizeHead", func(i int) string {
			if i == 0 {
				return large
			}
			return "ok"
		}},
	} {
		b.Run(test.name, func(b *testing.B) {
			events := make([]protocol.Event, protocol.MaxBatchEvents)
			for i := range events {
				events[i] = uploadEvent(fmt.Sprint(i), test.payload(i))
			}
			b.ReportAllocs()
			for b.Loop() {
				for remaining := events; len(remaining) > 0; {
					_, n, err := encodeBatch(remaining)
					if errors.Is(err, errEventTooLarge) {
						n = 1
					} else if err != nil {
						b.Fatal(err)
					}
					remaining = remaining[n:]
				}
			}
		})
	}
}

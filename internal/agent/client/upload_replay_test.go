package client

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
)

type uploadReplay struct {
	offered, confirmed, rejected, retries int
	high, low, minRate, maxRate           int
	drain                                 [4]time.Duration
}

// Play identical arrivals against two start-rate policies. A zero-value pacer
// always runs at the normal rate when it receives no feedback. The real
// controller still tracks the same failures, ACKs and backoff in both runs.
func replayUpload(t *testing.T, adaptive bool) (result uploadReplay) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		var control, fixed uploadController
		pacer := &fixed
		if adaptive {
			pacer = &control
		}
		start := time.Now()
		var last time.Time
		result.minRate = normalUploadRate
		const slot = 5 * time.Minute
		for tick := time.Duration(0); tick < 72*time.Hour; tick += slot {
			at := start.Add(tick)
			if time.Now().After(at) {
				t.Fatalf("backlog survived until the next arrival at %s", tick)
			}
			time.Sleep(time.Until(at))
			phase, offered, size := -1, 10, 1024
			switch tick % (24 * time.Hour) {
			case 2 * time.Hour:
				phase, offered = 0, 9000
			case 8 * time.Hour:
				phase, offered, size = 1, 56, 768<<10
			case 14 * time.Hour:
				phase, offered = 2, 5000
			case 18 * time.Hour:
				phase, offered = 3, protocol.QueueCapacity+120
			}
			q := queue.Stats{Pending: min(offered, protocol.QueueCapacity)}
			result.offered += offered
			result.rejected += offered - q.Pending
			observe := func() {
				q.Bytes = int64(q.Pending * size)
				high := protocol.QueueHigh(q.Pending, q.Bytes, q.High)
				if high && !q.High {
					result.high++
				} else if !high && q.High {
					result.low++
				}
				q.High = high
				if result.offered != result.confirmed+result.rejected+q.Pending {
					t.Fatalf("unaccounted events at %s: %+v pending=%d", tick, result, q.Pending)
				}
			}
			observe()
			// Modeled serialized sizes include framing. A large batch has two
			// 768 KiB records and a 768 KiB wire footprint after compression.
			wire := size / 2
			batch := min(protocol.MaxBatchEvents, (protocol.MaxBatchJSONBytes-1)/size, protocol.MaxBatchWireBytes/wire)
			for attempt := 0; q.Pending > 0; attempt++ {
				rate := pacer.snapshot().Rate
				result.minRate, result.maxRate = min(result.minRate, rate), max(result.maxRate, rate)
				when, err := pacer.wait(t.Context())
				if err != nil || rate < 1 || rate > protocol.MaxUploadRate ||
					(!last.IsZero() && when.Sub(last)*time.Duration(rate) < time.Second) {
					t.Fatalf("invalid request spacing: rate=%d previous=%v now=%v err=%v", rate, last, when, err)
				}
				last = when
				n := min(q.Pending, batch)
				ack := 40 * time.Millisecond
				if phase == 1 && time.Since(at) < 20*time.Second {
					ack += time.Duration(n*wire) * time.Second / (640 << 10)
				}
				time.Sleep(ack)
				if phase == 2 && attempt < 7 {
					control.failed(true)
					result.retries++
					before := time.Now()
					control.backoff(t.Context(), errors.New("HTTP 429"))
					limit := min(time.Second<<min(attempt+1, 6), time.Minute)
					elapsed := time.Since(before)
					if elapsed < limit/2 || elapsed >= limit || control.snapshot().Failures != attempt+1 {
						t.Fatalf("retry %d: elapsed=%s status=%+v", attempt, elapsed, control.snapshot())
					}
					// Pad real random jitter to its upper bound. Each replay
					// resumes at the same instant, regardless of the draw.
					time.Sleep(limit - elapsed)
					observe()
					continue
				}
				q.Pending -= n
				result.confirmed += n
				observe()
				control.confirmed(ack, q)
			}
			s := control.snapshot()
			if q.High || s.Failures != 0 || s.RetryAfterMS != 0 || (phase < 0 && s.Rate != normalUploadRate) {
				t.Fatalf("not settled at %v: queue=%+v status=%+v", tick, q, s)
			}
			if phase >= 0 {
				d := time.Since(at)
				if prev := result.drain[phase]; prev != 0 && d != prev {
					t.Fatalf("phase %d changed between days: %s -> %s", phase, prev, d)
				}
				result.drain[phase] = d
			}
		}
		time.Sleep(time.Until(start.Add(72 * time.Hour)))
	})
	return result
}

func TestUploadReplay72Hours(t *testing.T) {
	adaptive, fixed := replayUpload(t, true), replayUpload(t, false)
	t.Logf("adaptive=%+v fixed=%+v", adaptive, fixed)
	for _, run := range []uploadReplay{adaptive, fixed} {
		if run.offered != run.confirmed+run.rejected || run.rejected != 360 || run.retries != 21 || run.high != 9 || run.low != 9 {
			t.Fatalf("unexpected accounting: %+v", run)
		}
	}
	if adaptive.offered != fixed.offered || adaptive.minRate != 1 || adaptive.maxRate != protocol.MaxUploadRate ||
		fixed.minRate != normalUploadRate || fixed.maxRate != normalUploadRate {
		t.Fatal("rate bounds changed")
	}
	for i, elapsed := range adaptive.drain {
		if elapsed <= 0 || elapsed >= fixed.drain[i] {
			t.Fatalf("phase %d: adaptive=%s fixed=%s", i, elapsed, fixed.drain[i])
		}
	}
}

// Missing telemetry must not manufacture a low observation or reset the
// retained watermark while the next known sample is in the hysteresis band.
func TestUploadReplayMissingObservations(t *testing.T) {
	var previous protocol.DeliveryStatus
	for _, sample := range []struct {
		count, mib    int
		high, changed bool
	}{
		{7999, 31, false, false}, {8000, 31, true, true}, {7999, 31, true, false},
		{5000, 17, true, false}, {5000, 16, false, true}, {5000, 32, true, true},
		{5001, 16, true, false}, {5000, 16, false, true},
	} {
		var unknown protocol.DeliveryStatus
		if err := json.Unmarshal([]byte(`{"rate":4,"queued_bytes":1}`), &unknown); err != nil || unknown.ValidFor(sample.count) {
			t.Fatalf("incomplete observation accepted: %+v", unknown)
		}
		next := protocol.DeliveryStatus{Rate: normalUploadRate, QueuedBytes: int64(sample.mib) << 20}
		next.High = protocol.QueueHigh(sample.count, next.QueuedBytes, previous.High)
		if !next.ValidFor(sample.count) || next.High != sample.high || deliveryChanged(previous, next) != sample.changed {
			t.Fatalf("sample=%+v previous=%+v next=%+v", sample, previous, next)
		}
		previous = next
	}
}

func TestUploadReplayReceiptsAcrossRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := uploaderTestClient(t, "https://agent.invalid",
			uploadEvent("ok", ""), uploadEvent("bad", "proof"), uploadEvent("lost", ""), uploadEvent("retry", ""))
		all := []string{"ok", "bad", "lost", "retry"}
		left := []string{"lost", "retry"}
		for i, step := range []struct {
			ids             []string
			status          int
			body            string
			acked, isolated int
		}{
			{all, 429, "", 0, 0},
			{all, 200, `{"data":{"ack_ids":["ok"],"reject":[{"event_id":"bad","fatal":true,"reason":"invalid"},{"event_id":"retry"}]}}`, 1, 1},
			{left, 200, `{"data":{"ack_ids":["lost","unknown"]}}`, 1, 1},
			{left, 200, `{"data":{"ack_ids":["lost","retry"]}}`, 3, 1},
		} {
			c.http = &http.Client{Transport: uploadTransport(func(ids []string) (*http.Response, error) {
				if !slices.Equal(ids, step.ids) {
					t.Fatalf("step %d: sent %v", i, ids)
				}
				return uploadReply(step.status, step.body)
			})}
			err := c.flush(t.Context())
			c.queue = reopenUploadQueue(t, c.queue)
			if (err == nil) != (i == 3) || len(all) != step.acked+step.isolated+c.queue.Len() {
				t.Fatalf("step %d: err=%v pending=%d", i, err, c.queue.Len())
			}
			data, err := os.ReadFile(c.queue.DeadLetterPath())
			if step.isolated == 0 && os.IsNotExist(err) {
				continue
			}
			var record queue.DeadLetterRecord
			if err != nil || step.isolated != 1 || json.Unmarshal(data, &record) != nil || record.Event.EventID != "bad" ||
				record.Event.Payload["data"] != "proof" || record.Reason != "invalid" || record.RejectedAt.IsZero() {
				t.Fatalf("step %d: unexpected quarantine: %q, %v", i, data, err)
			}
		}
	})
}

func TestUploadReplayRecoveryGuardrails(t *testing.T) {
	q := queue.Stats{Pending: protocol.QueueHighEvents, High: true}
	const fast = 40 * time.Millisecond
	for _, interrupt := range []string{"none", "failure", "quarantine", "neutral", "slow", "new connection"} {
		t.Run(interrupt, func(t *testing.T) {
			var control uploadController
			for range boostFastACKs - 1 {
				control.confirmed(fast, q)
			}
			if rate := control.snapshot().Rate; rate != normalUploadRate {
				t.Fatalf("short sequence accelerated to %d", rate)
			}
			switch interrupt {
			case "failure":
				control.failed(false)
			case "quarantine":
				control.confirmed(0, q)
			case "neutral":
				control.confirmed(400*time.Millisecond, q)
			case "slow":
				control.confirmed(1240*time.Millisecond, q)
			case "new connection":
				control.newConnection()
			}
			control.confirmed(fast, q)
			want := normalUploadRate
			if interrupt == "none" {
				want += 2
			}
			if s := control.snapshot(); s.Rate != want {
				t.Fatalf("want rate %d after %s: %+v", want, interrupt, s)
			}
		})
	}
}

// Maintain a backlog for 48 requests. Warm-up responses set only the initial
// state. Compare elapsed dispatch + service time against the same ACK series
// at a fixed four starts/s, excluding all warm-up and prior refusal delays.
func TestUploadReplayLinkChanges(t *testing.T) {
	const requests = 48
	for _, tc := range []struct {
		name                string
		warm, refusals      int
		acks                []int // milliseconds, repeated
		wantPeak, wantFinal int
	}{
		{"fast", 0, 0, []int{40}, 20, 20},
		{"limited", 0, 0, []int{475}, 4, 4},
		{"slow", 0, 0, []int{1240}, 4, 4},
		{"deterioration", 40, 0, []int{1240}, 20, 4},
		{"recovery", 1240, 0, []int{40}, 20, 20},
		{"long delay recovery", 18000, 0, []int{40}, 20, 20},
		{"partial recovery", 1240, 0, []int{400}, 4, 4},
		{"fluctuating", 1240, 0, []int{80, 490, 380, 780, 140, 1050}, 4, 4},
		{"alternating", 1240, 0, []int{40, 400}, 4, 4},
		{"three fast one slow", 1240, 0, []int{40, 40, 40, 1240}, 4, 4},
		{"threshold jitter", 1240, 0, []int{250, 251, 249, 248, 250, 253, 251, 249}, 4, 4},
		{"after refusal", 0, 3, []int{400}, 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var control uploadController
				q := queue.Stats{Pending: protocol.QueueHighEvents, High: true}
				if tc.warm != 0 {
					for range 20 {
						control.confirmed(time.Duration(tc.warm)*time.Millisecond, q)
					}
				}
				allowance := time.Duration(0)
				if tc.refusals > 0 {
					for range tc.refusals {
						control.failed(true)
					}
					// The first successful request restores only 2/s.
					allowance = time.Second/2 - time.Duration(tc.acks[0])*time.Millisecond
				}
				start := time.Now()
				var fixed time.Duration
				var peak int
				for i := range requests {
					if _, err := control.wait(t.Context()); err != nil {
						t.Fatal(err)
					}
					ack := time.Duration(tc.acks[i%len(tc.acks)]) * time.Millisecond
					time.Sleep(ack)
					if i == requests-1 {
						fixed += ack
					} else {
						fixed += max(ack, time.Second/normalUploadRate)
					}
					control.confirmed(ack, q)
					peak = max(peak, control.snapshot().Rate)
				}
				elapsed, final := time.Since(start), control.snapshot().Rate
				t.Logf("elapsed=%s fixed=%s peak=%d final=%d", elapsed, fixed, peak, final)
				if elapsed > fixed+allowance || peak != tc.wantPeak || final != tc.wantFinal ||
					(final == protocol.MaxUploadRate && elapsed >= fixed) {
					t.Fatalf("unexpected recovery: elapsed=%s fixed=%s peak=%d final=%d", elapsed, fixed, peak, final)
				}
			})
		})
	}
}

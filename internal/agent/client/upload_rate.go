package client

import (
	"context"
	"log"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
)

const (
	normalUploadRate = 4 // batches per second
	fastUploadACK    = 250 * time.Millisecond
	slowUploadACK    = time.Second
	boostFastACKs    = 4
)

type uploadSnapshot struct {
	Rate         int
	AckMS        int64
	Failures     int
	RetryAfterMS int64
}

type uploadController struct {
	lastStart time.Time // owned by the single uploader

	mu       sync.Mutex // also read by heartbeat senders
	rate     int
	ack      time.Duration
	fastACKs int
	failures int
	retryAt  time.Time
}

func (u *uploadController) rateLocked() int {
	if u.rate == 0 {
		return normalUploadRate
	}
	return u.rate
}

func (u *uploadController) snapshot() uploadSnapshot {
	u.mu.Lock()
	defer u.mu.Unlock()
	remaining := max(0, time.Until(u.retryAt))
	return uploadSnapshot{
		Rate: u.rateLocked(), AckMS: u.ack.Milliseconds(), Failures: u.failures,
		RetryAfterMS: (remaining + time.Millisecond - 1).Milliseconds(),
	}
}

// Pace actual HTTP starts, including byte-limited splits. Time spent waiting
// for an ACK, persisting it or idle already counts toward the interval.
func (u *uploadController) wait(ctx context.Context) (time.Time, error) {
	rate := time.Duration(u.snapshot().Rate)
	interval := (time.Second + rate - 1) / rate
	if d := time.Until(u.lastStart.Add(interval)); d > 0 {
		select {
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		case <-time.After(d):
		}
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	u.lastStart = time.Now()
	return u.lastStart, nil
}

// A new HTTP connection has not earned any burst capacity. Preserve a lower
// ceiling from prior congestion, the last measured latency and all retry state.
func (u *uploadController) newConnection() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rate = min(u.rateLocked(), normalUploadRate)
	u.fastACKs = 0
}

func (u *uploadController) confirmed(ack time.Duration, q queue.Stats) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.failures = 0
	limit, step := normalUploadRate, 1
	switch {
	case q.High:
		limit, step = protocol.MaxUploadRate, 2
	case q.Pending >= protocol.MaxBatchEvents || q.Bytes >= protocol.MaxBatchJSONBytes:
		limit = protocol.MaxUploadRate
	}
	u.rate = min(limit, u.rateLocked())
	if ack > 0 && ack <= fastUploadACK {
		u.fastACKs = min(boostFastACKs, u.fastACKs+1)
	} else {
		u.fastACKs = 0
	}
	if ack == 0 { // isolated locally or all events permanently rejected
		return
	}
	ack = min(ack, time.Minute)
	if u.ack == 0 {
		u.ack = ack
	} else {
		u.ack += (ack - u.ack) / 4
	}
	// A successful slow request already paces the single uploader for its
	// entire duration. Withdraw burst capacity without adding idle time
	// when the link recovers. Only congestion failures cut below normal.
	switch {
	case u.rate > normalUploadRate && ack >= slowUploadACK && u.ack >= slowUploadACK:
		u.rate = max(normalUploadRate, u.rate/2)
	case u.rate < normalUploadRate && ack < slowUploadACK && u.ack < slowUploadACK:
		// A stable sub-second link can recover from refusal even if its
		// ACKs never enter the fast band. Probe one step at a time.
		u.rate++
	case u.fastACKs == boostFastACKs && u.ack <= fastUploadACK:
		u.rate = min(limit, u.rate+step)
	}
}

func (u *uploadController) failed(congested bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.failures = min(255, u.failures+1)
	u.fastACKs = 0
	if congested {
		u.rate = max(1, u.rateLocked()/2)
	}
}

// Every confirmed sub-batch resets the streak, even if the next split fails.
// Only cancellation may interrupt this jittered exponential retry.
func (u *uploadController) backoff(ctx context.Context, err error) {
	u.mu.Lock()
	limit := min(time.Second<<min(u.failures, 6), time.Minute)
	wait := limit/2 + rand.N(limit/2)
	retryAt := time.Now().Add(wait)
	u.retryAt = retryAt
	u.mu.Unlock()

	log.Printf("upload events: %v (retry in %s)", err, wait.Round(time.Millisecond))
	select {
	case <-ctx.Done():
	case <-time.After(time.Until(retryAt)):
	}
	u.mu.Lock()
	u.retryAt = time.Time{}
	u.mu.Unlock()
}

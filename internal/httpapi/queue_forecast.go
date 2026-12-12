package httpapi

import (
	"math"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// Forecast time to the *high watermark*, not disk exhaustion. Require two
// independent growth intervals and use the slower of the two rates.
type queueForecast struct {
	Metric  string `json:"metric"`
	Seconds int    `json:"seconds_to_high"`
	Window  int    `json:"window_seconds"`
}

// A forecast is anchored to its heartbeat. Passing this instant says
// nothing about whether the queue actually reached the high watermark.
func (f queueForecast) deadline(observed time.Time) time.Time {
	return observed.Add(time.Duration(f.Seconds) * time.Second)
}

type queueSample struct {
	at     time.Time
	events int
	bytes  int64
}

// The current WebSocket owns these samples. No history survives a reconnect.
type queueTrend struct {
	older, recent, last queueSample
}

func (t *queueTrend) observe(now time.Time, events int, d *protocol.DeliveryStatus) *queueForecast {
	if !d.ValidFor(events) || d.High || d.WriteFailed {
		*t = queueTrend{}
		return nil
	}
	point := queueSample{now, events, d.QueuedBytes}
	gap := now.Sub(t.last.at)
	if t.last.at.IsZero() || gap <= 0 || gap >= nodeObservationTTL || events == 0 {
		*t = queueTrend{last: point}
		return nil
	}
	// Control commands can cause extra heartbeats. They must not be counted
	// as independent samples or push the time baseline forward forever.
	previous := t.last
	if gap >= 15*time.Second {
		t.older, t.recent, t.last = t.recent, t.last, point
	}
	a, b := t.older, t.recent
	gap = now.Sub(b.at)
	if a.at.IsZero() || gap >= nodeObservationTTL {
		return nil
	}
	var best *queueForecast
	estimate := func(metric string, first, second, remaining int64) {
		if first <= 0 || second <= 0 {
			return
		}
		rate := min(float64(first)/b.at.Sub(a.at).Seconds(), float64(second)/gap.Seconds())
		seconds := math.Ceil(float64(remaining) / rate)
		if seconds <= 300 && (best == nil || int(seconds) < best.Seconds) {
			best = &queueForecast{metric, int(seconds), int(now.Sub(a.at).Seconds())}
		}
	}
	if events >= previous.events {
		estimate("events", int64(b.events-a.events), int64(events-b.events), int64(protocol.QueueHighEvents-events))
	}
	if point.bytes >= previous.bytes {
		estimate("bytes", b.bytes-a.bytes, point.bytes-b.bytes, protocol.QueueHighBytes-point.bytes)
	}
	return best
}

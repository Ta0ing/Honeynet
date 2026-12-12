package httpapi

import (
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestQueueForecast(t *testing.T) {
	start := time.Unix(1700000000, 0)
	var trend queueTrend
	sample := func(seconds, events int, bytes int64) *queueForecast {
		return trend.observe(start.Add(time.Duration(seconds)*time.Second), events, &protocol.DeliveryStatus{QueuedBytes: bytes, Rate: 2})
	}
	check := func(got *queueForecast, metric string, seconds, window int) {
		t.Helper()
		if metric == "" && got == nil {
			return
		}
		if got == nil || *got != (queueForecast{metric, seconds, window}) {
			t.Fatalf("got %+v, want %s in %ds over %ds", got, metric, seconds, window)
		}
	}
	check(sample(0, 3000, 1000), "", 0, 0)
	check(sample(30, 4000, 2000), "", 0, 0)
	check(sample(31, 6000, 3000), "", 0, 0) // a command burst cannot create a second interval
	check(sample(60, 6000, 3000), "events", 60, 60)
	check(sample(62, 6000, 3000), "events", 60, 62) // on-demand recheck
	check(sample(63, 5500, 2000), "", 0, 0)
	check(sample(90, 5000, 19<<20), "", 0, 0)
	check(sample(120, 5000, 29<<20), "bytes", 9, 60)
	check(sample(150, 7000, 31<<20), "bytes", 15, 60)
	check(sample(180, 7600, 31<<20), "events", 20, 60)
	check(sample(270, 7700, 31<<20), "", 0, 0) // gap, no projection
	check(sample(300, 7800, 31<<20), "", 0, 0)
	check(sample(330, 7900, 31<<20), "events", 30, 60)
	check(sample(320, 7901, 31<<20), "", 0, 0) // clock moved backwards
}

func TestQueueForecastRequiresContinuousUsableEvidence(t *testing.T) {
	start := time.Now()
	for _, broken := range []*protocol.DeliveryStatus{nil, {}, {Rate: 2, High: true, QueuedBytes: 1 << 20}, {Rate: 2, WriteFailed: true, QueuedBytes: 1 << 20}} {
		var trend queueTrend
		d := &protocol.DeliveryStatus{Rate: 2, QueuedBytes: 1 << 20}
		for i := 0; i < 6; i++ {
			delivery := d
			if i == 2 {
				delivery = broken
			}
			got := trend.observe(start.Add(time.Duration(i)*15*time.Second), 5500+i*400, delivery)
			if (got != nil) != (i == 5) {
				t.Fatalf("sample %d, intervening evidence %+v, forecast %+v", i, broken, got)
			}
		}
	}
	var trend queueTrend
	for i := 0; i < 4; i++ {
		if got := trend.observe(start.Add(time.Duration(i)*30*time.Second), 10+i, &protocol.DeliveryStatus{QueuedBytes: 1000, Rate: 1}); got != nil {
			t.Fatalf("slow growth should remain outside the forecast horizon: %+v", got)
		}
	}
}

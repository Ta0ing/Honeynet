package protocol

import "encoding/json"

// A requested observation never acknowledges configuration or upgrade work.
const (
	ObservationCapability = "control.observe"
	ObservationCommand    = "cmd.node.observe"
	ObservationReply      = "node.observation"
)

const (
	QueueCapacity          = 10_000
	QueueHighEvents        = 8_000
	QueueLowEvents         = 5_000
	QueueHighBytes         = 32 << 20
	QueueLowBytes          = 16 << 20
	MaxUploadRate          = 20 // batches per second
	UploadFailureThreshold = 3
)

// QueueHigh keeps the previous state between thresholds. Either measure can
// raise pressure, but recovery needs headroom in both.
func QueueHigh(pending int, bytes int64, previous bool) bool {
	return pending >= QueueHighEvents || bytes >= QueueHighBytes ||
		previous && (pending > QueueLowEvents || bytes > QueueLowBytes)
}

// DeliveryStatus is one Agent observation. Rate is a pacing ceiling, not
// measured throughput. A zero AckMS means no successful ACK has been timed.
type DeliveryStatus struct {
	QueuedBytes  int64  `json:"queued_bytes"`
	High         bool   `json:"high"`
	Rejected     uint64 `json:"rejected"`
	WriteFailed  bool   `json:"write_failed"`
	Rate         int    `json:"rate"`
	AckMS        int64  `json:"ack_ms"`
	Failures     int    `json:"failures"`
	RetryAfterMS int64  `json:"retry_after_ms"`
}

// Incomplete optional telemetry must not invalidate the surrounding heartbeat
// or silently turn a missing flag into evidence of a healthy queue.
func (d *DeliveryStatus) UnmarshalJSON(data []byte) error {
	*d = DeliveryStatus{}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return nil
	}
	for _, key := range []string{"queued_bytes", "high", "rejected", "write_failed", "rate", "ack_ms", "failures", "retry_after_ms"} {
		if value := fields[key]; len(value) == 0 || string(value) == "null" {
			return nil
		}
	}
	type wire DeliveryStatus
	var value wire
	if json.Unmarshal(data, &value) == nil {
		*d = DeliveryStatus(value)
	}
	return nil
}

func (d *DeliveryStatus) Valid() bool {
	return d != nil && d.Rate > 0 && d.Rate <= MaxUploadRate && d.QueuedBytes >= 0 &&
		d.AckMS >= 0 && d.AckMS <= 60_000 && d.Failures >= 0 && d.Failures <= 255 &&
		d.RetryAfterMS >= 0 && d.RetryAfterMS <= 60_000 && (d.RetryAfterMS == 0 || d.Failures > 0)
}

func (d *DeliveryStatus) ValidFor(pending int) bool {
	return d.Valid() && pending >= 0 && pending <= QueueCapacity &&
		(pending == 0) == (d.QueuedBytes == 0) && QueueHigh(pending, d.QueuedBytes, d.High) == d.High
}

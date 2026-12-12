package protocol

import (
	"encoding/json"
	"testing"
)

func TestDeliveryObservationIsOptionalButComplete(t *testing.T) {
	type heartbeat struct {
		Ready    bool            `json:"healthy"`
		Delivery *DeliveryStatus `json:"delivery"`
	}
	want := DeliveryStatus{Rate: 4, QueuedBytes: 506, AckMS: 80, Rejected: 3}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(value string) *DeliveryStatus {
		t.Helper()
		var h heartbeat
		if err := json.Unmarshal([]byte(`{"healthy":true,"delivery":`+value+`}`), &h); err != nil || !h.Ready {
			t.Fatalf("invalidated surrounding heartbeat: %v", err)
		}
		return h.Delivery
	}
	if got := decode(string(raw)); !got.ValidFor(1) || *got != want {
		t.Fatalf("lost a complete observation: %+v", got)
	}
	for _, value := range []string{"null", "false", "[]", `{"rate":4}`} {
		if decode(value).Valid() {
			t.Fatalf("accepted %s", value)
		}
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["future"] = true
	for key, original := range fields {
		if key == "future" {
			continue
		}
		for _, bad := range []any{nil, "bad", -1} {
			fields[key] = bad
			data, _ := json.Marshal(fields)
			if decode(string(data)).Valid() {
				t.Fatalf("accepted %s=%v", key, bad)
			}
		}
		delete(fields, key)
		data, _ := json.Marshal(fields)
		if decode(string(data)).Valid() {
			t.Fatalf("accepted missing %s", key)
		}
		fields[key] = original
	}
	extended, _ := json.Marshal(fields)
	if !decode(string(extended)).ValidFor(1) {
		t.Fatal("a new field should not invalidate older observations")
	}
}

func TestDeliveryObservationBounds(t *testing.T) {
	for _, tt := range []struct {
		pending int
		bytes   int64
		high    bool
		valid   bool
	}{
		{0, 0, false, true}, {0, 1, false, false}, {1, 0, false, false},
		{-1, 1, false, false}, {QueueCapacity + 1, QueueHighBytes, true, false},
		{QueueHighEvents, 1 << 20, false, false}, {1, QueueHighBytes, false, false},
		{QueueHighEvents, 1 << 20, true, true}, {1, QueueHighBytes, true, true},
		{QueueLowEvents + 1, 1 << 20, true, true}, {QueueLowEvents + 1, 1 << 20, false, true},
		{1, QueueLowBytes + 1, true, true}, {1, QueueLowBytes + 1, false, true},
		{QueueLowEvents, QueueLowBytes, true, false}, {QueueLowEvents, QueueLowBytes, false, true},
	} {
		d := DeliveryStatus{Rate: MaxUploadRate, QueuedBytes: tt.bytes, High: tt.high}
		if d.ValidFor(tt.pending) != tt.valid {
			t.Errorf("unexpected result for %+v", tt)
		}
	}
	for _, d := range []DeliveryStatus{
		{}, {Rate: MaxUploadRate + 1}, {Rate: 1, AckMS: 60_001},
		{Rate: 1, RetryAfterMS: 1}, {Rate: 1, RetryAfterMS: 60_001, Failures: 1},
		{Rate: 1, Failures: 256},
	} {
		if d.Valid() {
			t.Errorf("out-of-range observation accepted: %+v", d)
		}
	}
}

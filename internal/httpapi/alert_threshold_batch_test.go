package httpapi

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

// Three same-second observations in one upload must alert on the third one.
// Include an unrelated type that a SQL wildcard underscore would also match.
func TestThresholdBatchOrder(t *testing.T) {
	for _, tc := range []struct {
		pattern, kind, other string
	}{
		{"web.ai_defense", "web.ai_defense", "web.aiXdefense"},
		{"web.*", "web.request", "unrelated"},
		{"web.*!%_ok", "web.test!%_ok", "web.test!abXok"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			api, _ := newIngestTestAPI(t, nil)
			checkThresholdBatch(t, api, tc.pattern, tc.kind, tc.other)
		})
	}
}

func checkThresholdBatch(t *testing.T, api *API, pattern, kind, other string) {
	t.Helper()
	rule := store.AlertRule{Base: store.NewBase(), Name: "threshold", Enabled: true,
		EventType: pattern, Threshold: 3, Level: "high", WindowMinute: 1, ChannelIDs: []byte("[]")}
	if err := api.db.Create(&rule).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { api.db.Unscoped().Delete(&rule) })
	node := uuid.NewString()
	now := time.Now().Unix()
	event := func(typ string, ts int64) map[string]any {
		item := eventPayload(uuid.NewString(), ts)
		item["event_type"], item["service"] = typ, node
		return item
	}
	post := func(events ...map[string]any) {
		t.Helper()
		status, response := ingestBatchRequest(t, api, node, events)
		data := responseData(t, response)
		if status != 200 || len(data["ack_ids"].([]any)) != len(events) || len(data["reject"].([]any)) != 0 {
			t.Fatal("expected exactly one ACK per event")
		}
	}
	// Include an already committed event outside the window, then retry the
	// entire batch. Neither operation should change the selected observation.
	post(event(kind, now-61))
	noise, a, b, c := event(other, now), event(kind, now), event(kind, now), event(kind, now)
	for range 2 {
		post(noise, a, b, c)
	}
	var alerts []store.Alert
	if err := api.db.Where("rule_id = ?", rule.ID).Find(&alerts).Error; err != nil || len(alerts) != 1 || alerts[0].EventID != c["event_id"] {
		t.Fatalf("expected one alert for the third observation, got %d alerts, err=%v", len(alerts), err)
	}
}

type thresholdAnalytics struct{ *ingestAnalyticsStub }

func (s thresholdAnalytics) CountAlertWindow(_ context.Context, f analytics.AlertWindowFilter) (uint64, error) {
	var count uint64
	for _, event := range s.events {
		if !event.EventTime.Before(f.From) && !event.EventTime.After(f.To) && event.EventType == f.EventTypePattern &&
			event.Service == f.Service && event.SourceIP == f.SourceIP && !slices.Contains(f.ExcludeEventIDs, event.EventID) {
			count++
		}
	}
	return count, nil
}

func TestThresholdBatchReplay(t *testing.T) {
	for _, backend := range []string{"sql", "analytics"} {
		t.Run(backend, func(t *testing.T) {
			var events analytics.Store
			if backend == "analytics" {
				events = thresholdAnalytics{newIngestAnalyticsStub()}
			}
			api, _ := newIngestTestAPI(t, events)
			checkThresholdBatchReplay(t, api)
		})
	}
}

func checkThresholdBatchReplay(t *testing.T, api *API) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	node, stamp := uuid.NewString(), time.Now().Add(-time.Minute).Unix()
	rule := store.AlertRule{Base: store.NewBase(), Name: "replay", Enabled: true, EventType: "web.ai_defense",
		Threshold: 3, Level: "high", WindowMinute: 1, SilenceMinute: 5, ChannelIDs: []byte("[]")}
	must(api.db.Create(&rule).Error)
	t.Cleanup(func() { api.db.Unscoped().Delete(&rule) })
	// The first hit has a committed receipt. Two more events were persisted
	// before their business effects completed. Retry with altered timestamps:
	// stored times take precedence, ties retain upload order.
	replay := func(processed bool, changed int64) map[string]any {
		id := uuid.NewString()
		event := store.AttackEvent{EventID: id, NodeID: node, EventType: rule.EventType, Service: node,
			SrcIP: "203.0.113.8", Timestamp: time.Unix(stamp, 0), CreatedAt: time.Now(),
			Payload: []byte("{}"), Tags: []byte("[]"), Detections: []byte("[]")}
		if api.analytics == nil {
			must(api.db.Create(&event).Error)
		} else {
			must(api.analytics.InsertEvent(t.Context(), analytics.FromAttackEvent(event)))
		}
		receipt := store.EventReceipt{EventID: id, NodeID: node, ReceivedAt: time.Now()}
		if processed {
			receipt.ProcessedAt = &receipt.ReceivedAt
		}
		must(api.db.Create(&receipt).Error)
		return eventPayload(id, changed)
	}
	history := replay(true, stamp)
	second, third := replay(false, stamp+2), replay(false, stamp-2)
	later := eventPayload(uuid.NewString(), stamp+1)
	later["service"], later["event_type"] = node, rule.EventType
	_, result := ingestBatchRequest(t, api, node, []map[string]any{later, second, third, history})
	if len(responseData(t, result)["ack_ids"].([]any)) != 4 {
		t.Fatal("canonical replay did not ACK the whole batch")
	}
	var alerts []store.Alert
	must(api.db.Where("rule_id = ?", rule.ID).Find(&alerts).Error)
	if len(alerts) != 1 || alerts[0].EventID != third["event_id"] {
		t.Fatal("replayed history, same-second ties or later event changed the threshold crossing")
	}
}

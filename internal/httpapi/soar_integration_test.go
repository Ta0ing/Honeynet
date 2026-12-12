package httpapi

import (
	"crypto/rand"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/store"
)

func TestSOARIntegration(t *testing.T) {
	peer, wire := startSOARReceiver(t)
	db := authTestDB(t)
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	api := ingestTestAPIForDB(t, db, nil)
	if err := db.AutoMigrate(&store.DetectionRule{}); err != nil {
		t.Fatal(err)
	}
	api.tokens = NewTokenManager(rand.Text()+rand.Text(), time.Minute)
	call := soarConsole(t, api, "")
	var channel store.AlertChannel
	call("admin", "POST", "/alert-channels", fmt.Sprintf(
		`{"name":"local","type":"soar","enabled":true,"config":{"url":%q,"secret":%q}}`, wire.endpoint, peer.secret), 201, &channel)
	channelPath := "/alert-channels/" + channel.ID
	call("admin", "POST", channelPath+"/test", "", 200, nil)
	call("admin", "POST", "/alert-rules", fmt.Sprintf(
		`{"name":"local","event_type":"web.request","level":"high","channel_ids":[%q]}`, channel.ID), 201, nil)

	inboxSize := func(want int) {
		t.Helper()
		var count int
		if err := peer.db.QueryRow("SELECT count(*) FROM inbox").Scan(&count); err != nil || count != want {
			t.Fatalf("inbox size=%d want=%d err=%v", count, want, err)
		}
	}
	if peer.tests.Load() != 1 {
		t.Fatal("expected one signed test notice")
	}
	inboxSize(0)

	// Submit the same agent event twice. The input ACK, alert delivery and
	// operator acknowledgement have distinct lifecycles.
	nodeID := uuid.NewString()
	emit := func() store.Alert {
		t.Helper()
		id := uuid.NewString()
		event := eventPayload(id, time.Now().Unix())
		event["raw_packet"] = "private-synthetic-packet"
		for range 2 {
			status, response := ingestRequest(t, api, nodeID, event)
			acks, _ := responseData(t, response)["ack_ids"].([]any)
			if status != 200 || len(acks) != 1 || acks[0] != id {
				t.Fatal("missing event ingestion ACK")
			}
		}
		var alerts []store.Alert
		if err := db.Where("event_id = ?", id).Find(&alerts).Error; err != nil || len(alerts) != 1 {
			t.Fatalf("expected one threshold alert per event, got %d, err=%v", len(alerts), err)
		}
		return alerts[0]
	}
	check := func(a store.Alert, alertStatus, status string, attempt, failure int) store.AlertDelivery {
		t.Helper()
		var list struct {
			Items []store.AlertDelivery
			Total int
		}
		call("viewer", "GET", "/alert-deliveries?alert_id="+a.ID, "", 200, &list)
		if list.Total != 1 || len(list.Items) != 1 {
			t.Fatalf("expected one delivery per alert, got %d", list.Total)
		}
		d := list.Items[0]
		wantError := ""
		if failure != 0 {
			wantError = fmt.Sprintf("SOAR 接收端返回 HTTP %d", failure)
		}
		if d.AlertID != a.ID || d.ChannelID != channel.ID || d.ChannelType != "soar" || d.Status != status ||
			d.Attempt != attempt || d.LastError != wantError || (d.DeliveredAt != nil) != (status == "sent") {
			t.Fatalf("delivery=%s attempt=%d, expected %s/%d with HTTP failure %d", d.Status, d.Attempt, status, attempt, failure)
		}
		var view struct {
			Status     string
			AckedAt    *time.Time `json:"acked_at"`
			Deliveries []alertDeliveryView
		}
		call("viewer", "GET", "/alerts/"+a.ID+"/context", "", 200, &view)
		if view.Status != alertStatus || (view.AckedAt != nil) != (alertStatus == "acked") || len(view.Deliveries) != 1 {
			t.Fatal("delivery state confused with operator acknowledgement")
		}
		v := view.Deliveries[0]
		if v.Status != status || v.Attempt != attempt || (v.LastAttempt != nil) != (attempt > 0) ||
			(v.NextAttempt != nil) != (status == "pending" || status == "retrying") || (v.DeliveredAt != nil) != (status == "sent") {
			t.Fatal("incorrect public receipt or retry timestamps")
		}
		if status == "retrying" {
			delay := [...]time.Duration{0, 5 * time.Second, 30 * time.Second, 2 * time.Minute}[attempt]
			if v.NextAttempt.Sub(*v.LastAttempt) < delay {
				t.Fatal("retry scheduled too early")
			}
		}
		if status == "sent" {
			var eventID string
			if err := peer.db.QueryRow("SELECT event_id FROM inbox WHERE id = ?", a.ID).Scan(&eventID); err != nil || eventID != a.EventID {
				t.Fatal("receipt did not match the persisted alert and event IDs")
			}
		}
		t.Logf("SOAR alert=%s status=%s delivery=%s attempt=%d", a.ID, view.Status, d.Status, d.Attempt)
		return d
	}
	process := func(d store.AlertDelivery) {
		t.Helper()
		// Only fast-forward a verified retry deadline in the synthetic queue.
		if d.Status == "retrying" {
			if err := db.Model(&d).Update("next_attempt", time.Now().Add(-time.Second)).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := api.alerts.ProcessDue(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	first := emit()
	process(check(first, "new", "pending", 0, 0))
	sent := check(first, "new", "sent", 1, 0)
	call("operator", "POST", "/alert-deliveries/"+sent.ID+"/retry", "", 404, nil)
	inboxSize(1)

	// The receiver commits before a transient 503. Acknowledging the alert
	// while its retry is queued must not change the signed payload.
	peer.failAfterCommit.Store(true)
	second := emit()
	process(check(second, "new", "pending", 0, 0))
	retry := check(second, "new", "retrying", 1, 503)
	inboxSize(2)
	call("operator", "POST", "/alert-deliveries/"+retry.ID+"/retry", "", 404, nil)
	call("operator", "PUT", "/alerts/"+second.ID+"/ack", "", 200, nil)
	process(check(second, "acked", "retrying", 1, 503))
	check(second, "acked", "sent", 2, 0)
	inboxSize(2)
	if peer.duplicates.Load() != 1 {
		t.Fatal("expected one byte-identical retry at the receiver")
	}

	// A key mismatch cannot yield a successful receipt. After four attempts
	// an admin fixes the key and an operator explicitly starts a new cycle.
	rotate := func(key string) {
		call("admin", "PUT", channelPath, fmt.Sprintf(`{"config":{"secret":%q}}`, key), 200, nil)
	}
	rotate("private-" + rand.Text() + rand.Text())
	third := emit()
	d := check(third, "new", "pending", 0, 0)
	for attempt := 1; attempt <= 4; attempt++ {
		process(d)
		state := "retrying"
		if attempt == 4 {
			state = "failed"
		}
		d = check(third, "new", state, attempt, 401)
	}
	process(d)
	inboxSize(2)
	if peer.rejected.Load() != 4 {
		t.Fatal("expected exactly four rejected signatures")
	}
	path := "/alert-deliveries/" + d.ID + "/retry"
	call("viewer", "POST", path, "", 403, nil)
	rotate(peer.secret)
	call("operator", "POST", path, "", 200, nil)
	process(check(third, "new", "pending", 0, 0))
	check(third, "new", "sent", 1, 0)
	inboxSize(3)
	if !slices.Equal(wire.statuses, []int{204, 201, 503, 204, 401, 401, 401, 401, 201}) {
		t.Fatalf("unexpected HTTP receipt sequence %v", wire.statuses)
	}
	t.Logf("SOAR https=%v", wire.statuses)
	t.Logf("SOAR saved=3 duplicates=%d rejected=%d tests=%d", peer.duplicates.Load(), peer.rejected.Load(), peer.tests.Load())
}

// A valid signature alone cannot turn a conflicting payload into a duplicate.
func TestSOARReceiverConflict(t *testing.T) {
	peer, wire := startSOARReceiver(t)
	channel := store.AlertChannel{Enabled: true, Type: alerting.SOAR,
		Config: []byte(fmt.Sprintf(`{"url":%q,"secret":%q}`, wire.endpoint, peer.secret))}
	msg := alerting.Message{Alert: store.Alert{
		Base: store.Base{ID: uuid.NewString(), CreatedAt: time.Now()}, Level: "high", EventID: uuid.NewString(),
	}}
	sender := alerting.NewSender()
	if err := sender.Send(t.Context(), channel, msg); err != nil {
		t.Fatal(err)
	}
	changed := msg
	changed.Alert.EventID = uuid.NewString()
	if err := sender.Send(t.Context(), channel, changed); err == nil {
		t.Fatal("same ID with different content was acknowledged")
	}
	if err := sender.Send(t.Context(), channel, msg); err != nil {
		t.Fatal("conflict overwrote the original receipt", err)
	}
	if !slices.Equal(wire.statuses, []int{201, 409, 204}) {
		t.Fatalf("unexpected conflict sequence %v", wire.statuses)
	}
	t.Logf("SOAR conflict_https=%v", wire.statuses)
}

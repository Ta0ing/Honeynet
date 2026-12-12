package httpapi

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

func TestInteractionIndexUsesOnlyRecognizedEvidence(t *testing.T) {
	const id = "1234567890abcdef1234567890abcdef"
	const page = `{"interaction_id":"` + id + `","stage":"history","step":3,"turn":2,"page":2,"source":"fallback","reason":"timeout"}`
	const action = `{"interaction_id":"` + id + `","step":2,"hits":3,"action":"rate_limit","retry_after_seconds":21}`
	for _, tc := range []struct {
		kind, payload string
		valid         bool
	}{
		{protocol.AIInteractionCapability, page, true},
		{protocol.AIDefenseCapability, action, true},
		{"web.request", page, false},
		{protocol.AIDefenseCapability, page, false},
		{protocol.AIInteractionCapability, action, false},
		{protocol.AIInteractionCapability, strings.Replace(page, id, strings.ToUpper(id), 1), false},
		{protocol.AIInteractionCapability, strings.Replace(page, "history", "details", 1), false},
		{protocol.AIInteractionCapability, strings.Replace(page, "timeout", "untrusted-text", 1), false},
		{protocol.AIInteractionCapability, strings.Replace(page, "fallback", "model", 1), false},
		{protocol.AIInteractionCapability, strings.Replace(page, "3,", "1,", 1), false},
		{protocol.AIDefenseCapability, strings.Replace(action, "rate_limit", "untrusted-text", 1), false},
	} {
		e := store.AttackEvent{NodeID: "node", PotID: "pot", Service: "http", SrcIP: "192.0.2.1", EventType: tc.kind, Payload: []byte(tc.payload)}
		_, key := projectInteraction(e)
		if (key == id) != tc.valid || !tc.valid && key != "" {
			t.Errorf("unexpected interaction grouping for %s %s", tc.kind, tc.payload)
		}
	}
}

func TestInteractionContract(t *testing.T) {
	runInteractionContract(t, ingestTestAPIForDB(t, authTestDB(t), nil))
}

func TestInteractionProjectionByService(t *testing.T) {
	const id = "1234567890abcdef1234567890abcdef"
	project := func(service, kind, fields string) (interactionStep, string) {
		return projectInteraction(store.AttackEvent{NodeID: "node", PotID: "pot", SrcIP: "192.0.2.1", Service: service, EventType: kind,
			Payload: []byte(`{"interaction_id":"` + id + `","step":2,"page":1,"turn":2,"status":"healthy",` + fields + `}`)})
	}
	chat := `"stage":"chat","intent":"total","source":"model","reason":"ok"`
	shell := `"stage":"terminal","intent":"help","source":"local","reason":"fixed"`
	for _, tc := range []struct {
		service, kind, fields string
		valid                 bool
	}{
		{"http", protocol.AIChatCapability, chat, true},
		{"https", protocol.AIChatCapability, chat, true},
		{"ssh", protocol.AITerminalCapability, shell, true},
		{"telnet", protocol.AITerminalCapability, shell, true},
		{"ssh", protocol.AIChatCapability, chat, false},
		{"http", protocol.AITerminalCapability, shell, false},
		{"http", protocol.AIInteractionCapability, chat, false},
		{"ssh", protocol.AITerminalCapability, strings.Replace(shell, "help", "details", 1), false},
		{"ssh", protocol.AITerminalCapability, strings.Replace(shell, "fixed", "ok", 1), false},
		{"https", protocol.AIChatCapability, strings.Replace(chat, "total", "welcome", 1), false},
		{"https", protocol.AIChatCapability, strings.Replace(chat, "total", "untrusted", 1), false},
	} {
		step, key := project(tc.service, tc.kind, tc.fields)
		if (key == id) != tc.valid || tc.valid && (step.Status != "healthy" || step.Intent == "") {
			t.Errorf("invalid scene projection for %+v: %+v", tc, step)
		}
	}
	const defense = `"hits":2,"action":"observe","signals":["tool_protocol"],"prior_signals":["agent_discovery"],"pattern":"untrusted"`
	step, key := project("https", protocol.AIDefenseCapability, defense)
	if key != id || step.Pattern != "discovery_then_protocol" || len(step.Signals) != 1 || len(step.Prior) != 1 {
		t.Fatalf("wrong probe description: %+v", step)
	}
	for _, bad := range []string{`"untrusted"`, `"tool_protocol","tool_protocol"`} {
		step, _ = project("https", protocol.AIDefenseCapability, strings.Replace(defense, `"tool_protocol"`, bad, 1))
		if step.Pattern != "" || step.Signals != nil || step.Prior != nil {
			t.Fatalf("unexpected signal reached the timeline: %+v", step)
		}
	}
}

// Shared by the SQLite suite and the isolated MySQL / ClickHouse job.
func runInteractionContract(t *testing.T, api *API) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	api.tokens = NewTokenManager(rand.Text()+rand.Text(), time.Minute)
	call := soarConsole(t, api, "")
	now := time.Now().UTC().Truncate(time.Second)
	session := strings.ReplaceAll(uuid.NewString(), "-", "")
	prefix := uuid.NewString()[:24]
	base := store.AttackEvent{
		NodeID: "b" + uuid.NewString()[1:], PotID: "a" + uuid.NewString()[1:], SessionID: session,
		Service: "https", SrcIP: "192.0.2.21", DstIP: "192.0.2.200", DstPort: 443,
		EventType: protocol.AIInteractionCapability, Timestamp: now, CreatedAt: now,
		RawPacket: "private-marker", Tags: []byte("[]"), Detections: []byte("[]"),
	}
	// All steps have the same timestamp and reverse lexical event IDs.
	event := func(step int) store.AttackEvent {
		e := base
		e.EventID = fmt.Sprintf("%s%012d", prefix, 1000-step)
		e.Payload = []byte(fmt.Sprintf(`{"interaction_id":%q,"step":%d,"turn":%d,"stage":"overview","page":1,"source":"model","reason":"ok","raw":"private-marker","event_id":"spoof","alert_count":99}`, session, step, step))
		return e
	}
	const last = maxInteractionSteps + 3
	var events []store.AttackEvent
	for i := 1; i <= last; i++ {
		events = append(events, event(i))
	}
	for i, change := range []func(*store.AttackEvent){
		func(e *store.AttackEvent) { e.NodeID = uuid.NewString() },
		func(e *store.AttackEvent) { e.PotID = uuid.NewString() },
		func(e *store.AttackEvent) { e.PotID = strings.ToUpper(e.PotID) },
		func(e *store.AttackEvent) { e.NodeID = strings.ToUpper(e.NodeID) },
		func(e *store.AttackEvent) { e.Service = "http" },
		func(e *store.AttackEvent) { e.SrcIP += "0" },
		func(e *store.AttackEvent) { e.SessionID = strings.Repeat("a", 32) },
		func(e *store.AttackEvent) { e.Timestamp = now.Add(-306 * time.Second) },
		func(e *store.AttackEvent) { e.Timestamp = now.Add(306 * time.Second) },
	} {
		e := event(last + i + 1)
		change(&e)
		events = append(events, e)
	}
	bad := event(last + 20)
	bad.Payload = []byte(strings.Replace(string(bad.Payload), "overview", "unknown", 1))
	events = append(events, bad)
	if api.analytics == nil {
		check(api.db.CreateInBatches(events, 25).Error)
	} else {
		rows := make([]analytics.Event, len(events))
		for i, e := range events {
			rows[i] = analytics.FromAttackEvent(e)
		}
		check(api.analytics.InsertEvents(t.Context(), rows))
	}

	addAlert := func(id string) store.Alert {
		a := store.Alert{Base: store.NewBase(), EventID: id, NodeID: base.NodeID, Fingerprint: rand.Text(), Status: "acked", Title: "test", Level: "low"}
		check(api.db.Create(&a).Error)
		return a
	}
	addAlert(events[0].EventID) // Outside the returned window.
	latest := event(last).EventID
	active, removed := addAlert(latest), addAlert(latest)
	check(api.db.Delete(&removed).Error)
	for i, status := range []string{"sent", "sending", "failed", "sent"} {
		d := store.AlertDelivery{Base: store.NewBase(), AlertID: active.ID, ChannelID: uuid.NewString(), Status: status, NextAttempt: now}
		check(api.db.Create(&d).Error)
		if i == 3 {
			check(api.db.Delete(&d).Error)
		}
	}
	var raw json.RawMessage
	call("viewer", "GET", "/events/"+events[0].EventID+"/interaction", "", 200, &raw)
	for _, hidden := range []string{session, "private-marker", "spoof", base.SrcIP, base.NodeID, base.PotID} {
		if strings.Contains(string(raw), hidden) {
			t.Fatal("private or untrusted data in interaction response")
		}
	}
	var got struct {
		Items     []interactionStep
		Truncated bool
		Alerts    interactionAlerts
	}
	check(json.Unmarshal(raw, &got))
	want := interactionAlerts{Total: 1, Acknowledged: 1, Sent: 1, Pending: 1, Failed: 1}
	if !got.Truncated || len(got.Items) != maxInteractionSteps || got.Alerts != want {
		t.Fatalf("truncation=%v items=%d alerts=%+v, want latest %d with %+v", got.Truncated, len(got.Items), got.Alerts, maxInteractionSteps, want)
	}
	for i, item := range got.Items {
		n := i + last - maxInteractionSteps + 1
		var alertCount int64
		if n == last {
			alertCount = 1
		}
		if item.Step != uint32(n) || item.EventID != event(n).EventID || item.AlertCount != alertCount || !item.Time.Equal(now) {
			t.Fatalf("step %d was replaced, reordered or has wrong alert count: %+v", n, item)
		}
	}
	call("viewer", "GET", "/events/"+uuid.NewString()+"/interaction", "", 404, nil)
}

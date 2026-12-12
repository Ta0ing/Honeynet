package httpapi

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/store"
)

// Exercise real loopback listeners, mTLS command receipts, gzip uploads, the
// threshold rule, signed notifications and operator acknowledgement together.
func TestHoneynetLoop(t *testing.T) {
	for _, key := range []string{"HONEYPOT_DECOY_MODEL_URL", "HONEYPOT_DECOY_MODEL_KEY", "HONEYPOT_DECOY_MODEL"} {
		t.Setenv(key, "")
	}
	runHoneynetLoop(t, "fallback", "unconfigured")
}

func TestHoneynetLoopLocalModel(t *testing.T) {
	if os.Getenv("HONEYPOT_DECOY_INTEGRATION") != "1" {
		t.Skip("requires a dedicated loopback model and HONEYPOT_DECOY_INTEGRATION=1")
	}
	runHoneynetLoop(t, "model", "ok")
}

func runHoneynetLoop(t *testing.T, source, reason string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	await := func(name string, ready func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(15 * time.Millisecond) {
			if ready() {
				return
			}
		}
		t.Fatalf("timeout waiting for %s", name)
	}
	peer, wire := startSOARReceiver(t)
	db := authTestDB(t)
	pool, err := db.DB()
	must(err)
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { pool.Close() })
	api := ingestTestAPIForDB(t, db, nil)
	api.tokens = NewTokenManager(rand.Text()+rand.Text(), time.Minute)
	api.cfg.RedactSensitiveEvents = true
	node := startRoundTripAgent(t, api, t.TempDir(), nil)
	call := soarConsole(t, api, "")
	converged := func(revision int64) {
		t.Helper()
		await("current healthy Agent receipts", func() bool {
			var n store.Node
			must(db.First(&n, "id = ?", node.ID).Error)
			return n.PotRevision == revision && n.PotAppliedRevision == revision &&
				api.agents.nodeView(n, time.Now()).Health.State == "healthy"
		})
	}
	converged(1)
	create := func(name, options string, revision int64) store.PotInstance {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		must(err)
		port := listener.Addr().(*net.TCPAddr).Port
		must(listener.Close())
		var pot store.PotInstance
		call("admin", "POST", "/pots", fmt.Sprintf(
			`{"node_id":%q,"name":%q,"service_code":"http","port":%d,"desired_status":"running","config":{"bind":"127.0.0.1"%s}}`,
			node.ID, name, port, options), 201, &pot)
		converged(revision)
		return pot
	}
	active := create("reports", `,"ai_defense":true,"ai_interaction":true`, 2)
	plain := create("ordinary", "", 3)
	var channel store.AlertChannel
	call("admin", "POST", "/alert-channels", fmt.Sprintf(
		`{"name":"local","type":"soar","enabled":true,"config":{"url":%q,"secret":%q}}`, wire.endpoint, peer.secret), 201, &channel)
	var rule store.AlertRule
	call("admin", "POST", "/alert-rules", fmt.Sprintf(
		`{"name":"local","event_type":"web.ai_defense","threshold":3,"level":"high","channel_ids":[%q]}`, channel.ID), 201, &rule)

	browser := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(browser.CloseIdleConnections)
	const marker = "private-loopback-evidence"
	var cookie *http.Cookie
	get := func(pot store.PotInstance, path string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "GET", fmt.Sprintf("http://127.0.0.1:%d%s", pot.Port, path), nil)
		must(err)
		req.Header.Set("X-Fixture", marker)
		if pot.ID == active.ID && cookie != nil {
			req.AddCookie(cookie)
		}
		res, err := browser.Do(req)
		must(err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 32<<10))
		must(err)
		if res.StatusCode != want || bytes.Contains(data, []byte(marker)) {
			t.Fatalf("%s status=%d, want %d without reflected headers", path, res.StatusCode, want)
		}
		if strings.HasPrefix(path, "/status") {
			if res.Header.Get("Cache-Control") != "no-store" || !bytes.Contains(data, []byte("Report delivery")) {
				t.Fatal("missing isolated report page")
			}
			if cookie == nil {
				if len(res.Cookies()) != 1 || !res.Cookies()[0].HttpOnly || res.Cookies()[0].Value == "" {
					t.Fatal("missing session cookie")
				}
				cookie = res.Cookies()[0]
			}
		}
		if want == 429 {
			retry, err := strconv.Atoi(res.Header.Get("Retry-After"))
			if err != nil || retry < 1 || retry > 30 || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("invalid local rate limit")
			}
		}
	}
	for _, path := range []string{"/status", "/status/details", "/status/history"} {
		get(active, path, 200)
	}
	for _, want := range []int{200, 200, 429} {
		get(active, "/v1/models", want)
	}
	get(active, "/", 200)
	for range 3 {
		get(plain, "/v1/models", 200)
	}

	// Ten original HTTP events, three interactive steps, three defense steps.
	await("sixteen committed events", func() bool {
		var count int64
		must(db.Model(&store.EventReceipt{}).Where("node_id = ? AND processed_at IS NOT NULL", node.ID).Count(&count).Error)
		return count >= 16
	})
	var events []store.AttackEvent
	must(db.Where("node_id = ?", node.ID).Find(&events).Error)
	var interaction, original string
	var activeHTTP, plainHTTP int
	steps := make([]string, 6)
	for _, e := range events {
		if e.EventType == "web.request" {
			if e.SessionID != "" {
				t.Fatal("raw request became an interaction step")
			}
			if strings.Contains(e.RawPacket+string(e.Payload), cookie.Value) {
				t.Fatal("report session cookie entered ordinary HTTP evidence")
			}
			switch e.PotID {
			case plain.ID:
				plainHTTP++
			case active.ID:
				activeHTTP++
				if strings.Contains(string(e.Payload), marker) && strings.Contains(string(e.Payload), "/status/history") {
					original = e.EventID
				}
			}
			continue
		}
		var fields struct {
			ID                            string `json:"interaction_id"`
			Step, Turn, Hits              int
			Stage, Source, Reason, Action string
		}
		must(json.Unmarshal(e.Payload, &fields))
		id := fields.ID
		if _, err := hex.DecodeString(id); err != nil || len(id) != 32 || interaction != "" && interaction != id ||
			e.SessionID != id || e.PotID != active.ID || e.DstPort != active.Port || e.RawPacket != "" ||
			bytes.Contains(e.Payload, []byte(cookie.Value)) || bytes.Contains(e.Payload, []byte(marker)) {
			t.Fatal("invalid session, listener attribution or unexpected private data in derived evidence")
		}
		interaction = id
		index := fields.Step - 1
		switch e.EventType {
		case "web.ai_interaction":
			if index < 0 || index > 2 || fields.Turn != fields.Step || fields.Stage != []string{"overview", "details", "history"}[index] ||
				fields.Source != source || fields.Reason != reason {
				t.Fatalf("unexpected stage or model outcome at step %d: source=%s reason=%s", fields.Step, fields.Source, fields.Reason)
			}
		case "web.ai_defense":
			if index < 3 || index > 5 || fields.Hits != fields.Step-3 || fields.Action != []string{"observe", "observe", "rate_limit"}[index-3] {
				t.Fatal("wrong defense sequence")
			}
		default:
			t.Fatalf("unexpected event type %q", e.EventType)
		}
		steps[index] = e.EventID
	}
	if len(events) != 16 || activeHTTP != 7 || plainHTTP != 3 || original == "" || slices.Contains(steps, "") {
		t.Fatalf("event counts total=%d active=%d plain=%d or incomplete session", len(events), activeHTTP, plainHTTP)
	}
	var redacted store.AttackEvent
	call("viewer", "GET", "/events/"+original, "", 200, &redacted)
	if strings.Contains(redacted.RawPacket+string(redacted.Payload), cookie.Value) {
		t.Fatal("ordinary event view exposed the session cookie")
	}
	call("viewer", "GET", "/events/"+original+"/interaction", "", 404, nil)
	timeline := func(anchor string, want interactionAlerts) {
		t.Helper()
		var raw json.RawMessage
		call("viewer", "GET", "/events/"+anchor+"/interaction", "", 200, &raw)
		for _, private := range []string{cookie.Value, interaction, node.ID, active.ID, "127.0.0.1", marker} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("interaction timeline exposed private evidence")
			}
		}
		var view struct {
			Items     []interactionStep
			Truncated bool
			Alerts    interactionAlerts
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		must(decoder.Decode(&view))
		if view.Truncated || len(view.Items) != len(steps) || view.Alerts != want {
			t.Fatalf("timeline steps=%d alerts=%+v, expected six steps and %+v", len(view.Items), view.Alerts, want)
		}
		for i, step := range view.Items {
			if int(step.Step) != i+1 || step.EventID != steps[i] {
				t.Fatal("timeline reordered or mixed interaction events")
			}
		}
	}
	limited := steps[5]
	timeline(steps[0], interactionAlerts{Total: 1, Pending: 1})
	var alerts []store.Alert
	must(db.Find(&alerts).Error)
	if len(alerts) != 1 || alerts[0].EventID != limited || alerts[0].RuleID != rule.ID || alerts[0].Status != "new" {
		t.Fatal("expected a single threshold alert on the third matching request")
	}
	alert := alerts[0]
	peer.failAfterCommit.Store(true)
	must(api.alerts.ProcessDue(t.Context()))
	var delivery store.AlertDelivery
	must(db.First(&delivery, "alert_id = ?", alert.ID).Error)
	if delivery.Status != "retrying" || delivery.Attempt != 1 || delivery.DeliveredAt != nil {
		t.Fatal("503 after receiver commit was not retried")
	}
	timeline(limited, interactionAlerts{Total: 1, Pending: 1})
	must(db.Model(&delivery).Update("next_attempt", time.Now().Add(-time.Second)).Error)
	must(api.alerts.ProcessDue(t.Context()))
	must(db.First(&delivery, "id = ?", delivery.ID).Error)
	var saved string
	must(peer.db.QueryRow("SELECT event_id FROM inbox WHERE id = ?", alert.ID).Scan(&saved))
	if delivery.Status != "sent" || delivery.Attempt != 2 || saved != limited ||
		peer.duplicates.Load() != 1 || !slices.Equal(wire.statuses, []int{503, 204}) {
		t.Fatal("signed retry did not produce one matching receipt")
	}
	must(db.First(&alert, "id = ?", alert.ID).Error)
	if alert.Status != "new" {
		t.Fatal("HTTP delivery acknowledged the alert")
	}
	timeline(limited, interactionAlerts{Total: 1, Sent: 1})
	path := "/alerts/" + alert.ID + "/ack"
	call("viewer", "PUT", path, "", 403, nil)
	call("operator", "PUT", path, "", 200, &alert)
	if alert.Status != "acked" || alert.AckedAt == nil {
		t.Fatal("operator acknowledgement missing")
	}
	timeline(steps[0], interactionAlerts{Total: 1, Sent: 1, Acknowledged: 1})
	t.Logf("three %s pages, local 200/200/429, unaffected requests, one signed 503/204 retry and operator ACK", source)
}

package alerting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const soarTestSecret = "test-only-private-signing-secret-for-loopback"

func testSOAR(url string) store.AlertChannel {
	data, _ := json.Marshal(soarConfig{URL: url, Secret: soarTestSecret})
	return store.AlertChannel{Base: store.NewBase(), Type: SOAR, Config: data, Enabled: true, Name: "local"}
}

func soarMessage() Message {
	msg := testAlertMessage()
	msg.Alert.ID, msg.Alert.EventID = uuid.NewString(), uuid.NewString()
	msg.Alert.Title, msg.Alert.Description, msg.Alert.Service = "private-title", "private-packet", "private-service"
	return msg
}

func TestSOARProjectionSignatureAndRedirect(t *testing.T) {
	msg := soarMessage()
	stamp := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	var redirected atomic.Bool
	var notices []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/private-endpoint" {
			redirected.Store(true)
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || r.TLS == nil || r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected SOAR request")
		}
		for _, marker := range []string{"private-", msg.Alert.SourceIP, msg.ConsoleURL, "password", "token"} {
			if strings.Contains(string(data), marker) {
				t.Error("non-public field in SOAR payload")
			}
		}
		ts, key := r.Header.Get("X-Honeynet-Timestamp"), r.Header.Get("Idempotency-Key")
		mac := hmac.New(sha256.New, []byte(soarTestSecret))
		_, _ = fmt.Fprintf(mac, "%s\n%s\n%s", ts, key, data)
		if ts != fmt.Sprint(stamp.Unix()) || r.Header.Get("X-Honeynet-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Error("signature does not cover timestamp, idempotency key and exact body")
		}
		var payload map[string]any
		if json.Unmarshal(data, &payload) != nil || payload["id"] != key || payload["version"] != float64(1) {
			t.Error("notice identity mismatch")
		}
		switch payload["type"] {
		case "honeynet.alert":
			if len(payload) != 6 || key != msg.Alert.ID || payload["event_id"] != msg.Alert.EventID ||
				payload["level"] != "high" || payload["occurred_at"] != msg.Alert.CreatedAt.Format(time.RFC3339Nano) {
				t.Error("unexpected alert projection")
			}
		case "honeynet.test":
			if len(payload) != 5 || uuid.Validate(key) != nil || key == msg.Alert.ID {
				t.Error("test contains a real identifier")
			}
		default:
			t.Error("invalid message type")
		}
		notices = append(notices, string(data))
		if len(notices) == 1 {
			http.Redirect(w, r, "/private-target", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(`{"command":"ignored-private-response"}`))
	}))
	defer server.Close()
	s := NewSender()
	s.client = server.Client()
	s.now = func() time.Time { return stamp }
	channel := testSOAR(server.URL + "/private-endpoint")
	if err := s.Send(t.Context(), channel, msg); err == nil || !strings.Contains(err.Error(), "307") || strings.Contains(err.Error(), "private") {
		t.Fatal("SOAR accepted or exposed a redirect", err)
	}
	stamp = stamp.Add(time.Minute)
	msg.Alert.Status = "acked"
	if err := s.Send(t.Context(), channel, msg); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(t.Context(), channel, TestMessage("private-console")); err != nil {
		t.Fatal(err)
	}
	if redirected.Load() || len(notices) != 3 || notices[0] != notices[1] {
		t.Fatal("redirect followed or identity changed on retry")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Send(ctx, channel, msg); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("canceled request exposed destination")
	}
}

func TestSOARConfigAndRedaction(t *testing.T) {
	const target = "https://example.invalid/private-hook"
	a := testSOAR(target)
	if err := ValidateChannel(a); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"http://127.0.0.1", "https://user@example.invalid", target + "?token=private", target + "#private", "https://:1234"} {
		if err := ValidateChannel(testSOAR(addr)); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid SOAR endpoint accepted or disclosed")
		}
	}
	for _, cfg := range []string{
		`{"url":"https://example.invalid","secret":"short"}`,
		`{"url":"https://example.invalid","secret":"` + soarTestSecret + `","headers":{"token":"private"}}`,
		`{"url":"https://example.invalid","Secret":"` + soarTestSecret + `"}`,
	} {
		bad := a
		bad.Config = []byte(cfg)
		if ValidateChannel(bad) == nil || strings.Contains(string(RedactedConfig(SOAR, []byte(cfg))), "private") {
			t.Fatal("invalid config accepted or disclosed")
		}
	}
	redacted := RedactedConfig(SOAR, json.RawMessage(a.Config))
	values, err := MergeConfig(SOAR, json.RawMessage(a.Config), redacted)
	var got soarConfig
	if err != nil || json.Unmarshal(values, &got) != nil || got.Secret != soarTestSecret || got.URL != target || strings.Contains(string(redacted), "private") {
		t.Fatal("masked edit changed or exposed SOAR credentials")
	}
}

func TestSOARExplicitBindingAndBoundedRetry(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, "private-response", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	defer pool.Close()
	if err := db.AutoMigrate(&store.Alert{}, &store.AlertRule{}, &store.AlertChannel{}, &store.AlertDelivery{}); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(db, "private-console")
	d.sender.client = server.Client()
	channel := testSOAR(server.URL + "/private-path")
	ids := []string{channel.ID}
	raw, _ := json.Marshal(ids)
	rule := store.AlertRule{Base: store.NewBase(), Enabled: true, ChannelIDs: raw}
	alert := soarMessage().Alert
	alert.RuleID = rule.ID
	for _, row := range []any{&channel, &rule, &alert} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	var count int64
	if err := d.Enqueue(alert, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&store.AlertDelivery{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatal("SOAR received a broadcast", err)
	}
	for range 2 {
		if err := d.Enqueue(alert, ids); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Model(&store.AlertDelivery{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatal("duplicate delivery", err)
	}
	var delivery store.AlertDelivery
	for i := 1; i <= 4; i++ {
		if err := db.Model(&store.AlertDelivery{}).Where("channel_id = ?", channel.ID).Update("next_attempt", time.Now().Add(-time.Minute)).Error; err != nil {
			t.Fatal(err)
		}
		if err := d.ProcessDue(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := db.First(&delivery).Error; err != nil {
			t.Fatal(err)
		}
		want := "retrying"
		if i == 4 {
			want = "failed"
		}
		if delivery.Status != want || delivery.Attempt != i || strings.Contains(delivery.LastError, "private") || !strings.Contains(delivery.LastError, "503") {
			t.Fatalf("unexpected SOAR delivery state %s attempt %d", delivery.Status, delivery.Attempt)
		}
	}
	if err := d.ProcessDue(t.Context()); err != nil || attempts.Load() != 4 {
		t.Fatal("retry limit exceeded", err)
	}
	if err := db.Callback().Query().Before("gorm:query").Register("test:soar-transient", func(tx *gorm.DB) {
		if tx.Statement.Table == "alert_rules" {
			tx.AddError(fmt.Errorf("private-database-error"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Retry(delivery.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.ProcessDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&delivery).Error; err != nil || delivery.Status != "retrying" ||
		delivery.Attempt != 1 || strings.Contains(delivery.LastError, "private") || attempts.Load() != 4 {
		t.Fatal("temporary rule lookup did not retry safely", err)
	}
	if err := db.Callback().Query().Remove("test:soar-transient"); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&rule).Update("channel_ids", "[]").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&delivery).Update("next_attempt", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := d.ProcessDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&delivery).Error; err != nil || delivery.Status != "skipped" || attempts.Load() != 4 {
		t.Fatal("unbound rule sent a notification", err)
	}
}

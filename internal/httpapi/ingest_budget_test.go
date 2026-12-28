package httpapi

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func compressEventBatch(t *testing.T, data []byte, level int) []byte {
	t.Helper()
	var out bytes.Buffer
	writer, err := gzip.NewWriterLevel(&out, level)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestIngestEventBatchBudgetsAndReplay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	analytics := newIngestAnalyticsStub()
	api, db := newIngestTestAPI(t, analytics)
	decoy := store.Decoy{
		Base: store.NewBase(), NodeID: uuid.NewString(), Name: "document", Type: "file",
		Config: datatypes.JSON(`{"path":"/tmp/test","mode":"0644"}`), Status: "enabled", ActualStatus: "running",
	}
	if err := db.Create(&decoy).Error; err != nil {
		t.Fatal(err)
	}
	eventID := uuid.NewString()
	event := eventPayload(eventID, time.Now().Unix())
	event["event_type"], event["decoy_id"] = "decoy.file", decoy.ID
	batch, err := json.Marshal([]map[string]any{event})
	if err != nil {
		t.Fatal(err)
	}
	padded := func(size int) []byte {
		return append(bytes.Clone(batch), bytes.Repeat([]byte(" "), size-len(batch))...)
	}
	// Stored deflate blocks give a predictable wire length independent of
	// compression ratio and leave ample headroom in the JSON budget.
	size := protocol.MaxBatchWireBytes - 512
	size += protocol.MaxBatchWireBytes - len(compressEventBatch(t, padded(size), gzip.NoCompression))
	wire := compressEventBatch(t, padded(size), gzip.NoCompression)
	tooMuchWire := compressEventBatch(t, padded(size+1), gzip.NoCompression)
	if len(wire) != protocol.MaxBatchWireBytes || len(tooMuchWire) != protocol.MaxBatchWireBytes+1 {
		t.Fatalf("unexpected gzip sizes: %d/%d", len(wire), len(tooMuchWire))
	}
	corrupt := compressEventBatch(t, batch, gzip.DefaultCompression)
	corrupt[len(corrupt)-8] ^= 1
	events := func(count int) []byte {
		return []byte(string(batch[:len(batch)-1]) + strings.Repeat(",{}", count-1) + "]")
	}
	send := func(t *testing.T, body []byte, encoding string, want int) {
		t.Helper()
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/events:batch", bytes.NewReader(body))
		c.Request.Header.Set("Content-Encoding", encoding)
		c.Set("agent.node", store.Node{Base: store.Base{ID: decoy.NodeID}})
		api.ingestEvents(c)
		if recorder.Code != want {
			t.Fatalf("status=%d want=%d response=%s", recorder.Code, want, recorder.Body)
		}
		if want == http.StatusOK {
			var response map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if ack := responseData(t, response)["ack_ids"].([]any); len(ack) != 1 || ack[0] != eventID {
				t.Fatalf("ACK=%v", ack)
			}
		}
	}
	for _, test := range []struct {
		name     string
		data     []byte
		encoding string
		status   int
	}{
		{"plain bytes", padded(protocol.MaxBatchWireBytes + 1), "", 413},
		{"gzip bytes", tooMuchWire, "gzip", 413},
		{"JSON bytes", compressEventBatch(t, padded(protocol.MaxBatchJSONBytes+1), gzip.DefaultCompression), "gzip", 413},
		{"count", events(protocol.MaxBatchEvents + 1), "", 400},
		{"trailing JSON", append(bytes.Clone(batch), ' ', '[', ']'), "", 400},
		{"bad checksum", corrupt, "gzip", 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			send(t, test.data, test.encoding, test.status)
		})
	}
	var receipts int64
	if err := db.Model(&store.EventReceipt{}).Count(&receipts).Error; err != nil || receipts != 0 || analytics.insertCalls != 0 {
		t.Fatalf("invalid batch committed effects: receipts=%d inserts=%d err=%v", receipts, analytics.insertCalls, err)
	}

	// Simulate a lost ACK. All four exact-limit encodings carry the same event.
	send(t, wire, "gzip", 200)
	send(t, padded(protocol.MaxBatchWireBytes), "", 200)
	send(t, compressEventBatch(t, padded(protocol.MaxBatchJSONBytes), gzip.DefaultCompression), "gzip", 200)
	send(t, events(protocol.MaxBatchEvents), "", 200)
	if err := db.First(&decoy, "id = ?", decoy.ID).Error; err != nil || decoy.HitCount != 1 || analytics.insertCalls != 1 {
		t.Fatalf("replayed event: hits=%d inserts=%d err=%v", decoy.HitCount, analytics.insertCalls, err)
	}
}

func TestIngestPerNodeSlidingWindowAntiPoisoningRateLimiter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	analytics := newIngestAnalyticsStub()
	api, db := newIngestTestAPI(t, analytics)
	if err := db.AutoMigrate(&store.AuditLog{}); err != nil {
		t.Fatal(err)
	}

	api.SetNodeIngestRateLimit(NodeIngestRateConfig{
		Window:     5 * time.Second,
		MaxBatches: 3,
		MaxEvents:  5,
	})

	floodingNode := uuid.NewString()
	healthyNode := uuid.NewString()

	// 1. Flooding node consumes 3 batches (2 + 2 + 1 = 5 events) within window -> all 3 succeed.
	for _, batchSize := range []int{2, 2, 1} {
		items := make([]map[string]any, batchSize)
		for i := range items {
			items[i] = eventPayload(uuid.NewString(), time.Now().Unix())
		}
		code, resp := ingestBatchRequest(t, api, floodingNode, items)
		if code != http.StatusOK || len(responseData(t, resp)["ack_ids"].([]any)) != batchSize {
			t.Fatalf("expected initial burst within budget to succeed, code=%d resp=%#v", code, resp)
		}
	}

	// 2. Subsequent flood requests from floodingNode MUST be throttled with HTTP 429 NODE_RATE_LIMITED
	// without committing forged events or flooding audit/alert rows on repeated attempts.
	for attempt := 0; attempt < 10; attempt++ {
		forgedBody, _ := json.Marshal([]map[string]any{eventPayload(uuid.NewString(), time.Now().Unix())})
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/events:batch", bytes.NewReader(forgedBody))
		c.Set("agent.node", store.Node{Base: store.Base{ID: floodingNode}, Name: "compromised-host"})
		api.ingestEvents(c)
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "NODE_RATE_LIMITED") {
			t.Fatalf("attempt %d: expected 429 NODE_RATE_LIMITED, got %d %s", attempt, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429 throttle response")
		}
	}

	if analytics.insertCalls != 5 {
		t.Fatalf("throttled flood committed events: inserts=%d, want 5", analytics.insertCalls)
	}
	telemetry := api.NodeIngestTelemetry(floodingNode)
	if telemetry.ThrottledBatches != 10 || telemetry.ThrottledEvents != 10 || telemetry.LastThrottledAt == nil {
		t.Fatalf("unexpected rate guard telemetry: %+v", telemetry)
	}

	// Coalesced telemetry: 10 throttled requests within cooldown window must produce exactly 1 AuditLog and 1 Alert.
	var throttleAudits, throttleAlerts int64
	db.Model(&store.AuditLog{}).Where("action = ?", "THROTTLE").Count(&throttleAudits)
	db.Model(&store.Alert{}).Where("service = ? AND node_id = ?", "ingest-guard", floodingNode).Count(&throttleAlerts)
	if throttleAudits != 1 || throttleAlerts != 1 {
		t.Fatalf("expected coalesced 1 audit & 1 alert, got audits=%d alerts=%d", throttleAudits, throttleAlerts)
	}

	// 3. Per-node isolation: healthyNode MUST still be able to ingest normally while floodingNode is throttled!
	healthyCode, healthyResp := ingestBatchRequest(t, api, healthyNode, []map[string]any{
		eventPayload(uuid.NewString(), time.Now().Unix()),
	})
	if healthyCode != http.StatusOK || len(responseData(t, healthyResp)["ack_ids"].([]any)) != 1 {
		t.Fatalf("healthy node was impacted by compromised node flood: code=%d resp=%#v", healthyCode, healthyResp)
	}
}

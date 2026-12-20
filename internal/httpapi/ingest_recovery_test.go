package httpapi

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
)

func TestIngestReceiptWriteRecovery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		update     string
		wantStatus int
	}{
		{"completion fails", "UPDATE OF processed_at", http.StatusOK},
		{"error reporting also fails", "UPDATE", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, db := newIngestTestAPI(t, nil)
			pool, err := db.DB()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pool.Close() })
			node, first, second := uuid.NewString(), uuid.NewString(), uuid.NewString()
			decoy := store.Decoy{Base: store.NewBase(), NodeID: node, Name: "test", Type: "file", Config: []byte("{}")}
			if err := db.Create(&decoy).Error; err != nil {
				t.Fatal(err)
			}
			now := time.Now().Unix()
			batch := []map[string]any{eventPayload(first, now-1), eventPayload(second, now)}
			batch[1]["event_type"], batch[1]["decoy_id"] = "decoy.file", decoy.ID

			// Fail the last write of the second event's transaction, after
			// the decoy hit and IOC update. The first event has committed.
			if err := db.Exec(`CREATE TRIGGER block_receipt BEFORE ` + tc.update + ` ON event_receipts
				WHEN EXISTS (SELECT 1 FROM events WHERE event_id = NEW.event_id AND event_type = 'decoy.file')
				BEGIN SELECT RAISE(ABORT, 'receipt unavailable'); END`).Error; err != nil {
				t.Fatal(err)
			}
			status, response := ingestBatchRequest(t, api, node, batch)
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d", status, tc.wantStatus)
			}
			if status == http.StatusOK {
				data := responseData(t, response)
				assertRejectFatal(t, data, false)
				if !slices.Equal(data["ack_ids"].([]any), []any{first}) ||
					data["reject"].([]any)[0].(map[string]any)["event_id"] != second {
					t.Fatal("expected only the committed event to be acknowledged")
				}
			} else if response["code"] != "RECEIPT_UNAVAILABLE" || response["data"] != nil {
				t.Fatal("unrecorded failure must force a full batch retry")
			}

			check := func(recovered bool, hits int64, iocEvent string) {
				t.Helper()
				var receipt store.EventReceipt
				if err := db.First(&receipt, "event_id = ?", first).Error; err != nil || receipt.ProcessedAt == nil {
					t.Fatalf("first receipt was not committed: %v", err)
				}
				var retry store.EventReceipt
				if err := db.First(&retry, "event_id = ?", second).Error; err != nil {
					t.Fatal(err)
				}
				wantError := !recovered && tc.wantStatus == http.StatusOK
				if (retry.ProcessedAt != nil) != recovered || (retry.LastError != "") != wantError {
					t.Fatalf("unexpected second receipt, recovered=%t", recovered)
				}
				var current store.Decoy
				if err := db.First(&current, "id = ?", decoy.ID).Error; err != nil || current.HitCount != hits {
					t.Fatalf("decoy hits = %d, want %d, err=%v", current.HitCount, hits, err)
				}
				// Both events share a source. A failed transaction must not
				// advance the IOC to the event that is still pending.
				var iocs []store.IOC
				if err := db.Find(&iocs).Error; err != nil || len(iocs) != 1 || iocs[0].EventID != iocEvent {
					t.Fatalf("unexpected IOC after ingest, recovered=%t, err=%v", recovered, err)
				}
			}
			check(false, 0, first)
			if err := db.Exec("DROP TRIGGER block_receipt").Error; err != nil {
				t.Fatal(err)
			}
			// Replay the entire batch, then simulate losing the recovery ACK.
			for range 2 {
				status, response := ingestBatchRequest(t, api, node, batch)
				data := responseData(t, response)
				acks := data["ack_ids"].([]any)
				if status != http.StatusOK || len(data["reject"].([]any)) != 0 ||
					len(acks) != 2 || !slices.Contains(acks, any(first)) || !slices.Contains(acks, any(second)) {
					t.Fatal("expected one acknowledgement per event after recovery")
				}
				check(true, 1, second)
			}
		})
	}
}

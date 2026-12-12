//go:build linux && upgrade_integration

package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

// Seed a real restart backlog. Two events fit each batch. After three 429s
// all subsequent requests go through the real mTLS and database paths.
func checkUploadPressure(t *testing.T, api *API) {
	const total = 36
	dir := t.TempDir()
	events := make([]protocol.Event, total)
	payload := map[string]any{"data": strings.Repeat("x", 960<<10)}
	for i := range events {
		events[i] = protocol.NewEvent("test.pressure", protocol.Endpoint{IP: "127.0.0.1"}, protocol.Endpoint{}, payload)
		events[i].EventID = uuid.NewString()
	}
	data, err := json.Marshal(events)
	mustUpgrade(t, err)
	mustUpgrade(t, os.WriteFile(filepath.Join(dir, "pending-events.json"), data, 0600))

	var attempts atomic.Int32
	paused, resume := make(chan struct{}, 1), make(chan struct{}, 1)
	node := startRoundTripAgent(t, api, dir, func(w http.ResponseWriter) bool {
		switch attempts.Add(1) {
		case 1, 2, 3:
			http.Error(w, "test rate limit", http.StatusTooManyRequests)
			return true
		case 8, 14: // 28 and 16 events left, respectively.
			paused <- struct{}{}
			select {
			case <-resume:
			case <-t.Context().Done():
				return true
			}
		}
		return false
	})
	check := func(pending, failures int, high bool) {
		t.Helper()
		want := "healthy"
		if high {
			want = "degraded"
		}
		awaitCondition(t, "fresh delivery heartbeat", 25*time.Second, func() bool {
			var current store.Node
			mustUpgrade(t, api.db.First(&current, "id = ?", node.ID).Error)
			v := api.agents.nodeView(current, time.Now())
			d := v.Delivery
			if d == nil || v.QueuedEvents != pending || d.Failures != failures || v.Health.State != want || d.High != high {
				return false
			}
			if failures > 0 && d.Rate != 1 || failures == 0 && d.AckMS < 1 {
				t.Fatalf("unexpected rate or acknowledgement: %+v", d)
			}
			t.Logf("queue=%d bytes=%d high=%t rate=%d ACK=%dms failures=%d health=%s", pending, d.QueuedBytes, d.High, d.Rate, d.AckMS, d.Failures, v.Health.State)
			return true
		})
	}
	check(total, 3, true)
	for _, remaining := range []int{28, 16} {
		select {
		case <-paused:
		case <-time.After(30 * time.Second):
			t.Fatal("upload did not recover from throttling")
		}
		// Obtain a new observation at this exact checkpoint without
		// relying on network timing or altering the production interval.
		mustUpgrade(t, api.agents.SendDetectionRules(node.ID))
		check(remaining, 0, remaining == 28)
		resume <- struct{}{}
	}
	check(0, 0, false)
	var processed int64
	mustUpgrade(t, api.db.Model(&store.EventReceipt{}).Where("node_id = ? AND processed_at IS NOT NULL", node.ID).Count(&processed).Error)
	var stored int64
	if api.analytics == nil {
		mustUpgrade(t, api.db.Model(&store.AttackEvent{}).Where("node_id = ?", node.ID).Count(&stored).Error)
	} else {
		counts, err := api.analytics.CountByNodes(t.Context(), []string{node.ID})
		mustUpgrade(t, err)
		stored = int64(counts[node.ID])
	}
	if processed != total || stored != total || attempts.Load() != total/2+3 {
		t.Fatalf("stored=%d processed=%d attempts=%d", stored, processed, attempts.Load())
	}
}

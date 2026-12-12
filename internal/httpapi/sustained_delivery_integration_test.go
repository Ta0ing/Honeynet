//go:build linux && upgrade_integration

package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
)

// Check before the fixture opens a database connection. Neither a load target
// nor a database address is configurable.
func requireIsolatedDeliveryHost(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("sustained delivery requires the disposable Docker fixture")
	}
	links, err := net.Interfaces()
	mustUpgrade(t, err)
	for _, link := range links {
		// Docker Desktop may expose inactive tunnel devices even with no network.
		if link.Flags&net.FlagUp != 0 && link.Flags&net.FlagLoopback == 0 {
			t.Fatal("sustained delivery requires --network none")
		}
	}
}

func deliveryPercentiles(samples []time.Duration) (time.Duration, time.Duration) {
	slices.Sort(samples)
	at := func(p int) time.Duration { return samples[(len(samples)*p-1)/100].Round(time.Microsecond) }
	return at(95), at(99)
}

func checkSustainedDelivery(t *testing.T, api *API) {
	dir := t.TempDir()
	var uploads atomic.Int64
	node := startRoundTripAgent(t, api, dir, func(http.ResponseWriter) bool {
		uploads.Add(1)
		return false
	})
	waitRevision := func(rev int64) {
		awaitCondition(t, "Agent configuration receipt", 10*time.Second, func() bool {
			var n store.Node
			mustUpgrade(t, api.db.First(&n, "id = ?", node.ID).Error)
			return n.Status == "online" && n.PotSyncStatus == "synced" && n.PotAppliedRevision == rev
		})
	}
	waitRevision(1)
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	mustUpgrade(t, err)
	address := socket.Addr().(*net.TCPAddr)
	mustUpgrade(t, socket.Close())
	body := fmt.Sprintf(`{"node_id":%q,"name":"delivery","service_code":"http","port":%d,"desired_status":"running","config":{"bind":"127.0.0.1"}}`, node.ID, address.Port)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/pots", strings.NewReader(body))
	api.createPot(c)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create loopback HTTP service: status %d", rec.Code)
	}
	waitRevision(2)
	var pot store.PotInstance
	mustUpgrade(t, api.db.First(&pot, "node_id = ? AND actual_status = 'running'", node.ID).Error)

	client := &http.Client{
		Transport: &http.Transport{}, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	queueFile := filepath.Join(dir, "pending-events.json")
	pending := func() int {
		data, err := os.ReadFile(queueFile)
		mustUpgrade(t, err)
		var items []json.RawMessage
		mustUpgrade(t, json.Unmarshal(data, &items))
		if items == nil {
			t.Fatal("missing durable queue array")
		}
		return len(items)
	}

	// Absolute pacing avoids accumulating request time into the load schedule.
	// Only one GET is in flight. Fail if it is no longer possible to keep pace.
	const phaseSeconds = 40
	var responses []time.Duration
	starts := make(map[string]time.Time)
	var lastResponse time.Time
	begin := time.Now()
	for i, rate := range []int{10, 30, 50} {
		phaseStart := begin.Add(time.Duration(i*phaseSeconds) * time.Second)
		first, peak := len(responses), 0
		for j := 1; j <= phaseSeconds*rate; j++ {
			path := fmt.Sprintf("/delivery/%d", len(responses)+1)
			target := phaseStart.Add(time.Second * time.Duration(j) / time.Duration(rate))
			time.Sleep(time.Until(target))
			start := time.Now()
			if start.Sub(target) > time.Second {
				t.Fatalf("missed load schedule at request %d", len(responses)+1)
			}
			starts[path] = start
			resp, err := client.Get("http://" + address.String() + path)
			mustUpgrade(t, err)
			_, readErr := io.Copy(io.Discard, resp.Body)
			mustUpgrade(t, resp.Body.Close())
			mustUpgrade(t, readErr)
			lastResponse = time.Now()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET returned HTTP %d", resp.StatusCode)
			}
			responses = append(responses, lastResponse.Sub(start))
			peak = max(peak, pending())
		}
		p95, p99 := deliveryPercentiles(responses[first:])
		t.Logf("rate=%d/s n=%d elapsed=%s HTTP_p95=%s HTTP_p99=%s sampled_queue_max=%d",
			rate, len(responses)-first, lastResponse.Sub(phaseStart).Round(time.Millisecond), p95, p99, peak)
	}
	for depth := pending(); depth != 0; depth = pending() {
		if time.Since(lastResponse) > 30*time.Second {
			t.Fatalf("queue drain deadline exceeded with %d pending", depth)
		}
		time.Sleep(10 * time.Millisecond)
	}
	drain := time.Since(lastResponse)
	if _, err := os.Stat(filepath.Join(dir, "dead-letter-events.jsonl")); !os.IsNotExist(err) {
		t.Fatal("unexpected dead-letter file or read error")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	fresh, err := api.agents.observe(ctx, node.ID)
	mustUpgrade(t, err)
	d := fresh.Delivery
	if fresh.Health.State != "healthy" || fresh.QueuedEvents != 0 || !d.ValidFor(0) ||
		d.Rejected != 0 || d.WriteFailed || d.Failures != 0 || d.AckMS == 0 || uploads.Load() == 0 {
		t.Fatal("Agent did not confirm healthy delivery and an empty queue")
	}

	// Independently reconcile every request path, stored event and processed
	// receipt. A count alone would miss a duplicated request replacing a lost one.
	var events, receipts int64
	db := api.db.WithContext(ctx)
	mustUpgrade(t, db.Model(&store.AttackEvent{}).Where("node_id = ?", node.ID).Count(&events).Error)
	mustUpgrade(t, db.Model(&store.EventReceipt{}).Where("node_id = ?", node.ID).Count(&receipts).Error)
	var rows []struct {
		EventID     string
		Path        string
		ProcessedAt time.Time
	}
	mustUpgrade(t, db.Raw(`
		SELECT e.event_id, JSON_UNQUOTE(JSON_EXTRACT(e.payload, '$.path')) AS path, r.processed_at
		FROM events e JOIN event_receipts r ON r.node_id=e.node_id AND r.event_id=e.event_id
		WHERE e.node_id=? AND e.pot_id=? AND e.event_type='web.request' AND e.service='http'
		  AND e.src_ip='127.0.0.1' AND e.dst_ip='127.0.0.1' AND e.dst_port=?
		  AND JSON_UNQUOTE(JSON_EXTRACT(e.payload, '$.method'))='GET' AND r.processed_at IS NOT NULL`,
		node.ID, pot.ID, address.Port).Scan(&rows).Error)
	if events != int64(len(starts)) || receipts != events || len(rows) != len(starts) {
		t.Fatalf("requests=%d events=%d receipts=%d matched=%d", len(starts), events, receipts, len(rows))
	}
	ids := make(map[string]bool)
	var processed []time.Duration
	for _, row := range rows {
		start, ok := starts[row.Path]
		if !ok || row.EventID == "" || ids[row.EventID] {
			t.Fatal("missing or duplicated path or event ID")
		}
		delete(starts, row.Path)
		ids[row.EventID] = true
		processed = append(processed, row.ProcessedAt.Sub(start))
	}
	p95, p99 := deliveryPercentiles(responses)
	mark95, mark99 := deliveryPercentiles(processed)
	t.Logf("HTTP_200=%d elapsed=%s HTTP_p95=%s HTTP_p99=%s processed_mark_p95=%s processed_mark_p99=%s",
		len(responses), lastResponse.Sub(begin).Round(time.Millisecond), p95, p99, mark95, mark99)
	t.Logf("batches=%d drain=%s pending=0 rejected=0 events=%d unique=%d processed=%d",
		uploads.Load(), drain.Round(time.Millisecond), events, len(ids), len(rows))
}

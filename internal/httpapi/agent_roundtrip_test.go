package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/client"
	agentconfig "github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/store"
)

// Exercise the actual mTLS gateway, uploader, persisted queue and serving loop
// together. No external node, database or event generator is required.
func TestAgentRoundTrip(t *testing.T) {
	api, db := newIngestTestAPI(t, nil)
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	checkAgentRoundTrip(t, api)
}

// Each fixture uses an isolated state directory, CA and real mTLS endpoints.
// The optional hook can intercept a batch before it reaches the ingest API.
func startRoundTripAgent(t *testing.T, api *API, dir string, intercept func(http.ResponseWriter) bool) store.Node {
	db := api.db
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(db.AutoMigrate(
		&store.NetworkDomain{}, &store.NodeDomainBinding{},
		&store.TractionConnector{}, &store.TractionPolicy{}, &store.TractionLease{},
		&store.NetworkDevice{}, &store.DarkIPLease{}, &store.BGPPeer{}, &store.SteeringDelivery{},
		&store.Node{}, &store.NodeSenseConfig{}, &store.PotInstance{}, &store.Decoy{}, &store.CanaryBreadcrumb{}, &store.DetectionRule{},
	))
	check(store.EnsureDefaultNetworkDomain(db))
	check(db.FirstOrCreate(&store.PotService{Code: "http", Name: "HTTP", DefaultPort: 8080}).Error)
	api.agents = NewAgentGateway(db, api.hub)
	ca, err := nodepki.LoadOrCreate(t.TempDir(), []string{"127.0.0.1"}, 30*24*time.Hour)
	check(err)
	node := store.Node{Base: store.NewBase(), Name: "roundtrip"}
	cert, err := ca.IssueNode(node.ID, node.Name)
	check(err)
	node.CertificateSerial, node.CertificateExpiresAt = cert.Serial, &cert.ExpiresAt
	check(db.Create(&node).Error)
	router := api.agentRouter()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/events:batch" {
			if r.ContentLength <= 0 || r.ContentLength > protocol.MaxBatchWireBytes || r.Header.Get("Content-Encoding") != "gzip" {
				t.Errorf("unexpected upload length %d or encoding %q", r.ContentLength, r.Header.Get("Content-Encoding"))
			}
			if intercept != nil && intercept(w) {
				return
			}
		}
		router.ServeHTTP(w, r)
	}))
	server.TLS = ca.ServerTLSConfig()
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg := &agentconfig.Config{
		NodeID: node.ID, ServerURL: server.URL, StateDir: dir,
		ConfigPath: filepath.Join(dir, "config.json"), TemplateRoot: dir,
	}
	check(cfg.SaveEnrollment(server.URL, cert.CACertificate, cert.CertificatePEM, cert.PrivateKeyPEM, cert.ExpiresAt, time.Hour))

	agent, err := client.New(cfg, "test")
	check(err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("agent exited: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("agent did not stop")
		}
	})
	return node
}

func checkAgentRoundTrip(t *testing.T, api *API) {
	db := api.db
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Highly compressible backlog exceeds the expanded byte budget even though
	// the complete gzip would easily fit on the wire.
	dir := t.TempDir()
	queueFile := filepath.Join(dir, "pending-events.json")
	pending, err := queue.Open(queueFile)
	check(err)
	backlog := make(map[string]string)
	for _, value := range []string{"a", "b", "c"} {
		data := strings.Repeat(value, protocol.MaxBatchJSONBytes/3+1)
		event := protocol.NewEvent("test.backlog", protocol.Endpoint{IP: "127.0.0.1"},
			protocol.Endpoint{}, map[string]any{"data": data})
		event.EventID = uuid.NewString()
		backlog[event.EventID] = data
		check(pending.Add(event))
	}
	var uploads atomic.Int32
	node := startRoundTripAgent(t, api, dir, func(http.ResponseWriter) bool {
		uploads.Add(1)
		return false
	})

	await := func(revision int64, status string, events int64) store.Node {
		t.Helper()
		var current store.Node
		var view nodeView
		var processed int64
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			check(db.First(&current, "id = ?", node.ID).Error)
			check(db.Model(&store.EventReceipt{}).Where("node_id = ? AND processed_at IS NOT NULL", node.ID).Count(&processed).Error)
			view = api.agents.nodeView(current, time.Now())
			if processed != events || current.PotRevision != revision || current.PotSyncStatus != status || view.Delivery == nil {
				continue
			}
			// A committed receipt precedes the Agent's durable local ACK. Wait
			// for both before triggering the next configuration heartbeat.
			if info, err := os.Stat(queueFile); err != nil || info.Size() != int64(len("[]")) {
				continue
			}
			if status == "error" && view.Health.Reason == "pots_error" ||
				status == "synced" && view.Health.State == "healthy" && current.PotAppliedRevision == revision && current.Status == "online" && current.PotSyncedAt != nil {
				return current
			}
		}
		t.Fatalf("waiting for r%d %s with %d events, got r%d/%d %s (%s) %s with %d events and %d uploads, health=%+v delivery=%+v",
			revision, status, events, current.PotAppliedRevision, current.PotRevision, current.PotSyncStatus, current.PotSyncError, current.Status, processed, uploads.Load(), view.Health, view.Delivery)
		return current
	}
	before := api.agents.nodeView(await(1, "synced", 3), time.Now())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	fresh, err := api.agents.observe(ctx, node.ID)
	check(err)
	if !before.CanRecheck || fresh.Health.State != "healthy" || !fresh.Health.ObservedAt.After(*before.Health.ObservedAt) || fresh.QueuedEvents != 0 {
		t.Fatalf("expected fresh healthy observation after upload, got %+v", fresh.Health)
	}
	if uploads.Load() != 2 {
		t.Fatalf("backlog sent in %d batches, want 2", uploads.Load())
	}

	console := gin.New()
	console.POST("/pots", api.createPot)
	console.POST("/pots/:id/start", api.potAction("running"))
	console.DELETE("/pots/:id", api.deletePot)
	send := func(method, path, body string) {
		t.Helper()
		rec := httptest.NewRecorder()
		console.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code/100 != 2 {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		}
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	defer busy.Close()
	port := busy.Addr().(*net.TCPAddr).Port
	send("POST", "/pots", fmt.Sprintf(`{"node_id":%q,"name":"demo","service_code":"http","port":%d,"desired_status":"running","config":{"bind":"127.0.0.1"}}`, node.ID, port))
	failure := await(2, "error", 3)
	if failure.PotAppliedRevision != 1 || failure.PotSyncError == "" {
		t.Fatal("failed bind overwrote the last confirmed revision or lost its cause")
	}
	var pot store.PotInstance
	check(db.First(&pot, "node_id = ?", node.ID).Error)
	if pot.ActualStatus != "error" || pot.LastError == "" {
		t.Fatal("failed bind missing from instance status")
	}
	check(busy.Close())
	send("POST", "/pots/"+pot.ID+"/start", "")
	await(3, "synced", 3)
	posture, err := api.operationsSnapshot(t.Context())
	check(err)
	if posture.Coverage.Confirmed != 1 || posture.Delivery.Unknown != posture.Nodes-1 {
		t.Fatalf("new listener did not become confirmed: %+v", posture.operationsTotals)
	}
	httpClient := &http.Client{Timeout: 2 * time.Second}
	for range 3 {
		resp, err := httpClient.Get("http://" + busy.Addr().String() + "/v1/models")
		check(err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("AI defense should be off by default, got HTTP %d", resp.StatusCode)
		}
	}
	await(3, "synced", 6)
	send("DELETE", "/pots/"+pot.ID, "")
	recovered := api.agents.nodeView(await(4, "synced", 6), time.Now())
	if d := recovered.Delivery; !d.ValidFor(0) || recovered.QueuedEvents != 0 || d.AckMS < 1 || d.Failures != 0 || d.WriteFailed {
		t.Fatalf("unexpected Agent delivery after recovery: %+v", d)
	}
	rebound, err := net.Listen("tcp", busy.Addr().String())
	check(err)
	check(rebound.Close())

	// Compare the stored contents to the original IDs, independently of ACKs.
	var events []store.AttackEvent
	if api.analytics == nil {
		check(db.Where("node_id = ?", node.ID).Find(&events).Error)
	} else {
		page, err := api.analytics.List(t.Context(), analytics.EventFilter{NodeID: node.ID})
		check(err)
		for _, event := range page.Items {
			events = append(events, analytics.ToAttackEvent(event))
		}
	}
	if len(events) != 6 {
		t.Fatalf("expected 6 readable events, got %d", len(events))
	}
	for _, event := range events {
		if event.EventType != "test.backlog" {
			continue
		}
		var payload struct{ Data string }
		check(json.Unmarshal(event.Payload, &payload))
		if want, ok := backlog[event.EventID]; !ok || payload.Data != want {
			t.Fatalf("unexpected or altered backlog event %s", event.EventID)
		}
		delete(backlog, event.EventID)
	}
	if len(backlog) > 0 {
		t.Fatalf("%d backlog events missing", len(backlog))
	}
}

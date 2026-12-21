//go:build operations_integration

package httpapi

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/store"
)

// Run the built console against a genuine JWT, WebSocket, mTLS Agent, Pi
// runtime and Go API. Only the external model is replaced with a loopback peer.
func TestOperationsBrowser(t *testing.T) {
	runOperationsBrowser(t, nil)
}

func runOperationsBrowser(t *testing.T, local *aimodule.Runtime) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := filepath.Abs("../..")
	check(err)
	api, db := newIngestTestAPI(t, nil)
	pool, err := db.DB()
	check(err)
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	api.cfg.WebDist = filepath.Join(root, "web/dist")
	api.cfg.CORSOrigins = []string{"http://localhost"}
	if _, err := os.Stat(filepath.Join(api.cfg.WebDist, "index.html")); err != nil {
		t.Fatal("build web before running browser integration")
	}
	check(db.AutoMigrate(
		&store.NetworkDomain{}, &store.NodeDomainBinding{},
		&store.TractionConnector{}, &store.TractionPolicy{}, &store.TractionLease{},
		&store.NetworkDevice{}, &store.DarkIPLease{}, &store.BGPPeer{}, &store.SteeringDelivery{},
		&store.CanaryBreadcrumb{},
		&store.User{}, &store.AuditLog{}, &store.PlatformOEMSetting{}, &store.PotTemplate{}, &store.AIAnalysis{},
		&store.OperationFollowup{}, &store.CoverageScope{}, &store.AssetMarker{}, &store.AssetMarkerHit{}, &store.Incident{}, &store.IncidentAlert{},
	))
	check(store.EnsureDefaultNetworkDomain(db))
	user := store.User{Base: store.NewBase(), Username: "operator", Role: "operator", Enabled: true, TokenVersion: 1, PasswordHash: "unused"}
	check(db.Create(&user).Error)
	api.tokens = NewTokenManager(uuid.NewString(), 5*time.Minute).WithUserStore(db)
	token, _, err := api.tokens.Issue(AuthUser{ID: user.ID, Username: user.Username, Role: user.Role, TokenVersion: user.TokenVersion})
	check(err)
	agent := startRoundTripAgent(t, api, t.TempDir(), func(_ http.ResponseWriter) bool { return false })
	check(db.Model(&agent).Update("name", "办公网节点").Error)
	wait := func(revision int64) {
		t.Helper()
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
			var n store.Node
			check(db.First(&n, "id = ?", agent.ID).Error)
			if n.PotAppliedRevision == revision && api.agents.nodeView(n, time.Now()).Health.State == "healthy" {
				return
			}
		}
		t.Fatalf("missing healthy heartbeat for revision %d", revision)
	}
	wait(1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	port := listener.Addr().(*net.TCPAddr).Port
	check(listener.Close())
	pots := gin.New()
	pots.POST("/pots", api.createPot)
	rec := httptest.NewRecorder()
	pots.ServeHTTP(rec, httptest.NewRequest("POST", "/pots", strings.NewReader(fmt.Sprintf(`{"node_id":%q,"name":"办公门户","service_code":"http","port":%d,"desired_status":"running","config":{"bind":"127.0.0.1"}}`, agent.ID, port))))
	if rec.Code/100 != 2 {
		t.Fatal(rec.Body.String())
	}
	wait(2)
	for _, name := range []string{"研发网节点", "测试网节点"} {
		node := store.Node{Base: store.NewBase(), Name: name, Status: "offline"}
		check(db.Create(&node).Error)
		if name == "研发网节点" {
			check(db.Create(&store.PotInstance{Base: store.NewBase(), NodeID: node.ID, Name: "研发门户", ServiceCode: "http", DesiredStatus: "running", Port: 8091}).Error)
			check(db.Create(&store.Decoy{Base: store.NewBase(), NodeID: node.ID, Name: "巡检样本", Type: "file", Config: []byte("{}")}).Error)
		}
	}
	var pot store.PotInstance
	check(db.First(&pot, "node_id = ?", agent.ID).Error)
	if strings.Contains(string(pot.Config), `"ai_defense":true`) || strings.Contains(string(pot.Config), `"ai_interaction":true`) {
		t.Fatal("unexpected AI defense")
	}
	eventID := seedOperationsEvents(t, api, agent.ID, pot.ID)
	if local == nil {
		calls := localPiModel(t, api, func(n int, prompt string) string {
			for _, private := range []string{"192.0.2.", "办公网节点", "办公门户", agent.ID, eventID, testPiSecret} {
				if strings.Contains(prompt, private) {
					t.Error("unexpected private evidence in model request")
				}
			}
			switch n {
			case 1:
				return `{"topics":["coverage","delivery","alerts"]}`
			case 2:
				return `{"priority":["alerts","coverage","delivery"]}`
			default:
				t.Error("unexpected model invocation")
				return ""
			}
		})
		t.Cleanup(func() {
			if calls.Load() != 2 {
				t.Errorf("expected two Pi model calls, got %d", calls.Load())
			}
		})
		local = api.ai
	}
	api.piLocal = local
	api.ai, err = aimodule.NewRuntime(aimodule.Config{})
	check(err)
	api.aiAgent, err = api.newAIAgent()
	check(err)
	server := httptest.NewServer(api.consoleRouter())
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "scripts/smoke-operations-live.mjs")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CONSOLE_URL="+server.URL, "TEST_OPERATOR_TOKEN="+token, "TEST_NODE_ID="+agent.ID, "TEST_EVENT_ID="+eventID)
	logs, err := cmd.CombinedOutput()
	t.Log(string(logs))
	check(err)
	if api.ai.Status().Enabled {
		t.Fatal("global analysis should remain disabled")
	}
	var audits []store.AuditLog
	check(db.Where("object LIKE ?", "/api/v1/operations/%").Find(&audits).Error)
	if len(audits) != 10 {
		t.Fatalf("expected one snapshot, two Pi, six follow-up and one heartbeat audit entries, got %d", len(audits))
	}
	for topic, expectation := range map[string]struct{ source, outcome string }{
		"alerts": {"model", "verified"}, "delivery": {"snapshot", "handed_off"},
	} {
		var completed store.OperationFollowup
		check(db.First(&completed, "owner_id = ? AND topic = ?", user.ID, topic).Error)
		view, err := followupView(completed)
		check(err)
		if completed.RunID == nil || completed.FinishedAt == nil || completed.Active != nil || completed.Checks != 1 ||
			view["source"] != expectation.source || view["outcome"] != expectation.outcome {
			t.Fatalf("%s follow-up did not persist or close correctly", topic)
		}
	}
}

func seedOperationsEvents(t *testing.T, api *API, node, pot string) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	var events []store.AttackEvent
	for _, code := range []string{"ssh", "dns", "ftp", "redis"} {
		if err := api.db.Create(&store.PotService{Code: code, Name: strings.ToUpper(code)}).Error; err != nil {
			t.Fatal(err)
		}
	}
	var alertEvent string
	kinds := []string{"web.request", "ssh.connect", "dns.query", "ftp.connect", "redis.command"}
	for i := 0; i < 220; i++ {
		idx := i % len(kinds)
		if i%3 == 0 {
			idx = 0
		} else if i%4 == 0 {
			idx = 1
		}
		event := store.AttackEvent{EventID: uuid.NewString(), NodeID: node, PotID: pot, Service: []string{"http", "ssh", "dns", "ftp", "redis"}[idx], EventType: kinds[idx],
			SrcIP: fmt.Sprintf("192.0.2.%d", 1+i%20), DstIP: "192.0.2.90", Timestamp: now.Add(-time.Duration(i+1) * 6 * time.Minute),
			Payload: []byte("{}"), Tags: []byte("[]"), Detections: []byte("[]")}
		if i%6 != 4 {
			level := []string{"high", "low", "low", "medium", "info", "medium"}[i%6]
			event.Detections = []byte(fmt.Sprintf(`[{"severity":%q,"name":"测试规则"}]`, level))
		}
		if i == 0 || i == 5 || i == 12 {
			level := map[int]string{0: "high", 5: "medium", 12: "low"}[i]
			if i == 0 {
				alertEvent = event.EventID
				event.Payload = []byte(`{"method":"GET","path":"/portal"}`)
			}
			a := store.Alert{Base: store.NewBase(), Title: map[int]string{0: "办公门户异常访问", 5: "蜜饵访问待确认", 12: "来源行为变化"}[i],
				Fingerprint: uuid.NewString(), Level: level, EventID: event.EventID, NodeID: node, SourceIP: event.SrcIP, Service: event.Service}
			a.CreatedAt = event.Timestamp
			if err := api.db.Create(&a).Error; err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				delivery := store.AlertDelivery{
					Base: store.NewBase(), AlertID: a.ID, ChannelID: uuid.NewString(),
					ChannelName: "值班通知", ChannelType: "webhook", Status: "sent",
					Attempt: 1, DeliveredAt: &now, LastError: "internal-error-must-not-leak",
				}
				if err := api.db.Create(&delivery).Error; err != nil {
					t.Fatal(err)
				}
			}
		}
		events = append(events, event)
	}
	for i, count := range []int{16, 92, 156, 108, 185, 133} {
		for j := 0; j < count; j++ {
			ev := events[j]
			ev.EventID = uuid.NewString()
			ev.Timestamp = now.Truncate(24*time.Hour).AddDate(0, 0, -i-1).Add(-time.Duration(j+1) * time.Minute)
			events = append(events, ev)
		}
	}
	if err := api.db.CreateInBatches(events, 40).Error; err != nil {
		t.Fatal(err)
	}
	return alertEvent
}

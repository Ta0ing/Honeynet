package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/ingest"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
	"gorm.io/datatypes"
)

func TestG02SandboxNodeEnrollmentAndRenewalAndInstallCommandRole(t *testing.T) {
	api, _, opToken, _ := newServerWireTestEnv(t)
	api.cfg.PublicURL = "https://192.0.2.10:8080"
	api.cfg.AgentPublicURL = "https://192.0.2.10:8443"
	pkiDir := t.TempDir()
	pkiAuth, err := nodepki.LoadOrCreate(pkiDir, []string{"127.0.0.1", "localhost"}, 400*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := agentupdate.LoadOrCreateSigner(pkiDir)
	if err != nil {
		t.Fatal(err)
	}
	api.pki = pkiAuth
	api.updateSigner = signer
	console := api.consoleRouter()
	agentR := api.agentRouter()

	// Invalid role rejected.
	st, _ := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/nodes", map[string]any{
		"name": "bad-role", "role": "superadmin",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("invalid role create = %d, want 400", st)
	}

	// Create sandbox node and verify role persisted.
	st, createResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/nodes", map[string]any{
		"name": "sbx-1", "role": protocol.AgentRoleSandbox, "ip": "198.51.100.77",
	})
	if st != http.StatusCreated {
		t.Fatalf("create sandbox node = %d %#v", st, createResp)
	}
	data := createResp["data"].(map[string]any)
	nodeID := data["node"].(map[string]any)["id"].(string)
	regToken := data["registration_token"].(string)
	if got := data["node"].(map[string]any)["role"]; got != protocol.AgentRoleSandbox {
		t.Fatalf("node.role = %v, want sandbox", got)
	}

	// GET /api/v1/nodes/:id/install-command?role=sandbox & edge_lite & invalid.
	st, cmdResp := doAuthedJSON(t, console, opToken, http.MethodGet, "/api/v1/nodes/"+nodeID+"/install-command?role=sandbox", nil)
	if st != http.StatusOK {
		t.Fatalf("install-command sandbox = %d %#v", st, cmdResp)
	}
	cmdData := cmdResp["data"].(map[string]any)
	regToken = cmdData["registration_token"].(string)
	linuxCmd := cmdData["install_command"].(string)
	if !strings.Contains(linuxCmd, "--role 'sandbox'") || cmdData["sandbox_hints"] == nil {
		t.Fatalf("missing sandbox role/hints in install-command: %#v", cmdData)
	}
	st, _ = doAuthedJSON(t, console, opToken, http.MethodGet, "/api/v1/nodes/"+nodeID+"/install-command?role=invalid", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("invalid install-command role = %d, want 400", st)
	}

	// Register sandbox node over TLS and assert IssueSandboxNode cert (SPIFFE sandbox + ServerAuth + IP SAN).
	regBody, _ := json.Marshal(map[string]any{
		"version": "1.0.0", "os": "linux", "arch": "amd64",
		"role": protocol.AgentRoleSandbox, "ips": []string{"198.51.100.77"},
	})
	srv := httptest.NewUnstartedServer(agentR)
	srv.TLS = api.pki.ServerTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	req := httptest.NewRequest(http.MethodPost, "/agent/v1/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-ID", nodeID)
	req.Header.Set("X-Node-Token", regToken)
	req.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	agentR.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("registerAgent sandbox = %d %s", w.Code, w.Body.String())
	}
	var regParsed struct {
		Data struct {
			ClientCertificate string `json:"client_certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &regParsed); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(regParsed.Data.ClientCertificate))
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !nodepki.IsSandboxCertificate(cert) || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("expected sandbox SPIFFE + ServerAuth cert, got URIs=%v EKU=%v", cert.URIs, cert.ExtKeyUsage)
	}

	// Renew certificate preserves sandbox SPIFFE + ServerAuth even when caller DB role was mutated.
	var stored store.Node
	_ = api.db.First(&stored, "id = ?", nodeID).Error
	renewRec := httptest.NewRecorder()
	renewCtx, _ := gin.CreateTestContext(renewRec)
	renewCtx.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/certificates/renew", nil)
	renewCtx.Request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	stored.Role = protocol.AgentRoleFull
	renewCtx.Set("agent.node", stored)
	api.renewAgentCertificate(renewCtx)
	if renewRec.Code != http.StatusOK {
		t.Fatalf("renewAgentCertificate = %d %s", renewRec.Code, renewRec.Body.String())
	}
	var renewParsed struct {
		Data struct {
			ClientCertificate string `json:"client_certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(renewRec.Body.Bytes(), &renewParsed); err != nil {
		t.Fatal(err)
	}
	blk2, _ := pem.Decode([]byte(renewParsed.Data.ClientCertificate))
	cert2, err := x509.ParseCertificate(blk2.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !nodepki.IsSandboxCertificate(cert2) || !slices.Contains(cert2.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("renewed cert lost sandbox identity/ServerAuth: URIs=%v EKU=%v", cert2.URIs, cert2.ExtKeyUsage)
	}
}

func TestG03CorrelationHydrationMonotonicAndEviction(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	active := true
	now := time.Now().UTC()
	dossierID := uuid.NewString()
	epID := uuid.NewString()
	_ = api.db.Create(&store.AttackerDossier{
		Base: store.Base{ID: dossierID}, Status: "confirmed", MaxStage: "lateral_pivot",
		MaxRiskScore: 90, ActorClass: "interactive_human", EpisodeCount: 1, TotalEvents: 10,
		ObservedIPs: datatypes.JSON(`["203.0.113.50"]`), IdentityAnchors: datatypes.JSON(`["ssh:SHA256:abc"]`),
		FirstSeenAt: now.Add(-10 * time.Minute), LastSeenAt: now, Revision: 3,
	}).Error
	_ = api.db.Create(&store.AttackEpisode{
		Base: store.Base{ID: epID}, NetworkDomainID: store.DefaultNetworkDomainID, DossierID: dossierID,
		SourceIP: "203.0.113.50", ActiveSlot: &active, Stage: "lateral_pivot", Status: "active",
		RiskScore: 90, ActorClass: "interactive_human", RawEventCount: 10, AlertCount: 4,
		DistinctServices: 3, DistinctTargets: 2, FirstSeenAt: now.Add(-10 * time.Minute), LastSeenAt: now, Revision: 5,
	}).Error

	// Fresh engine hydrates from DB and never regresses stage or count on a simple recon event.
	res := api.runCorrelationEvent(api.db, 0, store.AttackEvent{
		EventID: uuid.NewString(), NodeID: uuid.NewString(), Service: "http", EventType: "web.request",
		Timestamp: now.Add(time.Second), SrcIP: "203.0.113.50",
	}, 0)
	if err := api.persistCorrelationResult(api.db, res); err != nil {
		t.Fatal(err)
	}
	var got store.AttackEpisode
	if err := api.db.First(&got, "id = ?", epID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Stage != "lateral_pivot" || got.RawEventCount < 11 || got.RiskScore < 90 || got.DossierID != dossierID {
		t.Fatalf("episode regressed after restart hydration: %+v", got)
	}

	// Sibling replica attempting to write a stale recon snapshot must NOT regress DB row.
	stale := store.AttackEpisode{
		Base: store.Base{ID: uuid.NewString()}, NetworkDomainID: store.DefaultNetworkDomainID, DossierID: uuid.NewString(),
		SourceIP: "203.0.113.50", ActiveSlot: &active, Stage: "recon", Status: "active",
		RiskScore: 10, ActorClass: "mass_scanner", RawEventCount: 1, AlertCount: 0,
		FirstSeenAt: now.Add(2 * time.Second), LastSeenAt: now.Add(2 * time.Second), Revision: 1,
	}
	if err := store.UpsertAttackEpisodeMonotonic(api.db, &stale); err != nil {
		t.Fatal(err)
	}
	_ = api.db.First(&got, "id = ?", epID).Error
	if got.Stage != "lateral_pivot" || got.RiskScore < 90 || got.RawEventCount < 11 {
		t.Fatalf("monotonic upsert allowed regression: %+v", got)
	}
}

func TestG04HASelfFencingGatewayEpochOutboxAndBroadcastLoopGuard(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	now := time.Now().UTC()

	if haOutboxPollInterval >= 300*time.Millisecond {
		t.Fatalf("haOutboxPollInterval = %v, want <300ms", haOutboxPollInterval)
	}

	// 1. Lease-loss self-fencing: DB error MUST clear IsLeader immediately.
	ha := NewHACoordinator(api.db, "srv-a", ":8080", api.hub, api.agents)
	ha.started.Store(true)
	won, err := ha.TryAcquireOrRenewLease(context.Background(), haLeaseKeyBGP, now)
	if err != nil || !won || !ha.IsLeader(haLeaseKeyBGP) {
		t.Fatalf("initial lease acquire failed: won=%v err=%v", won, err)
	}
	brokenDB := authTestDB(t)
	sqlDB, _ := brokenDB.DB()
	_ = sqlDB.Close()
	ha.db = api.db
	haFail := NewHACoordinator(brokenDB, "srv-a", ":8080", api.hub, api.agents)
	haFail.started.Store(true)
	haFail.setLeader(haLeaseKeyBGP, true)
	// Trigger DB error path directly by swapping onto ha with closed DB after HasTable check passes:
	// Use a dedicated HA DB where we close right before update won't pass HasTable; test via dropping column on real sqlite!
	fenceDB := authTestDB(t)
	_ = fenceDB.AutoMigrate(&store.ServerLease{})
	haFence := NewHACoordinator(fenceDB, "srv-a", ":8080", api.hub, api.agents)
	haFence.started.Store(true)
	if won, err := haFence.TryAcquireOrRenewLease(context.Background(), haLeaseKeyBGP, now); err != nil || !won {
		t.Fatalf("fenceDB acquire failed: %v %v", won, err)
	}
	// Replace holder column via table trigger that raises ABORT on UPDATE so HasTable=true but Updates fails.
	fenceDB.Exec(`CREATE TRIGGER fail_lease_upd BEFORE UPDATE ON server_leases BEGIN SELECT RAISE(ABORT, 'db error'); END;`)
	if won, err := haFence.TryAcquireOrRenewLease(context.Background(), haLeaseKeyBGP, now.Add(time.Second)); err == nil || won || haFence.IsLeader(haLeaseKeyBGP) {
		t.Fatalf("expected self-fence on DB error: won=%v err=%v leader=%v", won, err, haFence.IsLeader(haLeaseKeyBGP))
	}

	// 2. GatewayEpoch + connected_server_id scoped markOffline.
	gwA := NewAgentGatewayWithServerID(api.db, api.hub, "srv-a")
	gwA.ha = ha
	gwA.disconnectGrace = 0
	gwB := NewAgentGatewayWithServerID(api.db, api.hub, "srv-b")
	gwB.ha = NewHACoordinator(api.db, "srv-b", ":8081", api.hub, gwB)
	gwB.disconnectGrace = 0
	node := store.Node{Base: store.NewBase(), Name: "failover-node", Status: "offline"}
	_ = api.db.Create(&node).Error
	sockA := &potTestSocket{}
	sockB := &potTestSocket{}
	clientA := &agentConnection{gateway: gwA, nodeID: node.ID, conn: sockA, handshaking: true}
	clientB := &agentConnection{gateway: gwB, nodeID: node.ID, conn: sockB, handshaking: true}
	if err := gwA.openSession(clientA, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := gwB.openSession(clientB, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if clientB.gatewayEpoch <= clientA.gatewayEpoch {
		t.Fatalf("expected epoch increment on failover: A=%d B=%d", clientA.gatewayEpoch, clientB.gatewayEpoch)
	}
	gwA.connectionClosed(clientA)
	var afterFailover store.Node
	_ = api.db.First(&afterFailover, "id = ?", node.ID).Error
	if afterFailover.Status != "online" || afterFailover.ConnectedServerID != "srv-b" {
		t.Fatalf("Replica A stale markOffline killed node owned by Replica B: %+v", afterFailover)
	}

	// 3. Outbox enqueue on remote owner + DrainOutboxOnce handles response.kill_switch.
	if err := gwA.SendResponseKillSwitch(node.ID); err != nil {
		t.Fatalf("remote SendResponseKillSwitch = %v", err)
	}
	var outbox []store.ServerCommandOutbox
	_ = api.db.Where("target_server_id = ? AND node_id = ? AND cmd_type = ?", "srv-b", node.ID, "response.kill_switch").Find(&outbox).Error
	if len(outbox) != 1 {
		t.Fatalf("expected 1 response.kill_switch outbox row, got %+v", outbox)
	}
	if n := gwB.ha.DrainOutboxOnce(context.Background()); n != 1 {
		t.Fatalf("expected DrainOutboxOnce to process 1 row, got %d", n)
	}
	if !strings.Contains(mustMarshal(sockB.sent), `"kill_switch":true`) {
		t.Fatalf("expected kill_switch command delivered on srv-b, got %s", mustMarshal(sockB.sent))
	}

	// 4. Hub broadcast hook replicates once and PollBroadcastsOnce uses BroadcastLocal (no loop).
	hub1 := NewHub()
	ha1 := NewHACoordinator(api.db, "hub-1", ":8080", hub1, nil)
	hub1.SetBroadcastHook(func(topic string, payload any) {
		_ = ha1.AppendBroadcast(context.Background(), topic, payload)
	})
	hub2 := NewHub()
	ha2 := NewHACoordinator(api.db, "hub-2", ":8081", hub2, nil)
	hub2.SetBroadcastHook(func(topic string, payload any) {
		_ = ha2.AppendBroadcast(context.Background(), topic, payload)
	})
	var beforeCount, afterRelayCount int64
	_ = api.db.Model(&store.ConsoleBroadcastLog{}).Count(&beforeCount).Error
	hub1.Broadcast("alert.new", gin.H{"id": "a1"})
	var afterOne int64
	_ = api.db.Model(&store.ConsoleBroadcastLog{}).Count(&afterOne).Error
	if afterOne != beforeCount+1 {
		t.Fatalf("expected 1 broadcast log entry, got %d -> %d", beforeCount, afterOne)
	}
	if relayed := ha2.PollBroadcastsOnce(context.Background()); relayed != 1 {
		t.Fatalf("expected ha2 to relay 1 broadcast, got %d", relayed)
	}
	_ = api.db.Model(&store.ConsoleBroadcastLog{}).Count(&afterRelayCount).Error
	if afterRelayCount != afterOne {
		t.Fatalf("replica loop detected: broadcast log grew from %d to %d", afterOne, afterRelayCount)
	}
}

type wave5AnalyticsStub struct {
	analytics.Store
	mu           sync.Mutex
	lastFilter   analytics.EventFilter
	listCalls    int
	aggCalls     int
	inserted     []analytics.Event
	aggRows      []analytics.SourceActivityRow
	topAttackers []analytics.AttackerCount
}

func (s *wave5AnalyticsStub) InsertEvents(_ context.Context, evs []analytics.Event) error {
	s.mu.Lock()
	s.inserted = append(s.inserted, evs...)
	s.mu.Unlock()
	return nil
}

func (s *wave5AnalyticsStub) List(_ context.Context, f analytics.EventFilter) (analytics.EventPage, error) {
	s.listCalls++
	s.lastFilter = f
	return analytics.EventPage{Items: []analytics.Event{}, Total: 0, TotalKnown: true}, nil
}

func (s *wave5AnalyticsStub) TopAttackers(_ context.Context, _, _ time.Time, _ string) ([]analytics.AttackerCount, error) {
	return s.topAttackers, nil
}

func (s *wave5AnalyticsStub) AggregateSourceActivity(_ context.Context, _ time.Time, _ int) ([]analytics.SourceActivityRow, error) {
	s.aggCalls++
	return s.aggRows, nil
}

func TestG05AndG11PreInsertHookFilterPushdownSourceAggAndQueuedMetrics(t *testing.T) {
	api, _, _, vwToken := newServerWireTestEnv(t)
	stub := &wave5AnalyticsStub{
		topAttackers: []analytics.AttackerCount{{SourceIP: "203.0.113.5", Count: 10}},
		aggRows:      []analytics.SourceActivityRow{{SourceIP: "203.0.113.5", Events: 10, EdgeForward: 4, WAFTraction: 3, DarkIPMigration: 2}},
	}
	api.analytics = stub
	api.cfg.WALDir = t.TempDir()
	api.cfg.WALMaxBytes = 4 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := api.initIngestPipeline(ctx); err != nil {
		t.Fatal(err)
	}

	// PreInsertHook stamps EpisodeID onto analytics.Event before InsertEvents.
	evID := uuid.NewString()
	st, _ := ingestBatchRequest(t, api, uuid.NewString(), []map[string]any{eventPayload(evID, time.Now().Unix())})
	if st != http.StatusOK {
		t.Fatalf("ingest = %d", st)
	}
	deadline := time.Now().Add(3 * time.Second)
	var inserted []analytics.Event
	for time.Now().Before(deadline) {
		stub.mu.Lock()
		n := len(stub.inserted)
		if n > 0 {
			inserted = append([]analytics.Event(nil), stub.inserted...)
		}
		stub.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if len(inserted) == 0 || inserted[0].EpisodeID == "" {
		t.Fatalf("expected analytics.Event.EpisodeID stamped before InsertEvents, got %+v", inserted)
	}

	// GET /api/v1/events pushes all 8 fields + allows ingress_mode=edge_forward.
	console := api.consoleRouter()
	qURL := "/api/v1/events?ingress_mode=edge_forward&episode_id=ep-1&network_domain_id=" + store.DefaultNetworkDomainID +
		"&client_fp=ja4:abc&stack_hint=linux&breadcrumb_id=bc-1&artifact_sha256=" + strings.Repeat("A", 64) + "&actor_class=interactive_human"
	st, _ = doAuthedJSON(t, console, vwToken, http.MethodGet, qURL, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /events edge_forward = %d", st)
	}
	f := stub.lastFilter
	if f.IngressMode != "edge_forward" || f.EpisodeID != "ep-1" || f.ClientFP != "ja4:abc" || f.StackHint != "linux" ||
		f.CanaryBreadcrumbID != "bc-1" || f.ArtifactSHA256 != strings.Repeat("a", 64) || f.ActorClass != "interactive_human" {
		t.Fatalf("filter pushdown mismatch: %+v", f)
	}

	// source_activity uses SourceActivityAggregator (0 List calls, counts edge_forward).
	stub.listCalls = 0
	st, srcResp := doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/intel/sources?window=24h", nil)
	if st != http.StatusOK || stub.aggCalls != 1 || stub.listCalls != 0 {
		t.Fatalf("expected SourceActivityAggregator with 0 List calls: st=%d agg=%d list=%d", st, stub.aggCalls, stub.listCalls)
	}
	if !strings.Contains(mustMarshal(srcResp), `"edge_forward_count":4`) {
		t.Fatalf("missing edge_forward_count in source activity: %#v", srcResp)
	}

	// Node queued_events persists (including 0) and updates metrics gauge.
	node := store.Node{Base: store.NewBase(), Name: "q-node", Status: "online", Role: protocol.AgentRoleFull}
	_ = api.db.Create(&node).Error
	client := &agentConnection{gateway: api.agents, nodeID: node.ID, conn: &potTestSocket{}}
	api.agents.mu.Lock()
	api.agents.connections[node.ID] = client
	api.agents.mu.Unlock()
	helloRaw, _ := json.Marshal(map[string]any{"role": protocol.AgentRoleEdgeLite, "queued_events": 17})
	api.agents.handleHello(client, AgentEnvelope{ID: "h1", Type: "hello", Payload: helloRaw})
	_ = api.db.First(&node, "id = ?", node.ID).Error
	if node.Role != protocol.AgentRoleEdgeLite || node.QueuedEvents != 17 {
		t.Fatalf("expected role=edge_lite queued_events=17, got role=%s queued=%d", node.Role, node.QueuedEvents)
	}
	api.refreshMetrics(context.Background())
	mRec := httptest.NewRecorder()
	api.ensureMetrics().Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mRec.Body.String(), "honeynet_agent_queued_events 17") {
		t.Fatalf("expected honeynet_agent_queued_events 17 in /metrics")
	}
	// Draining to 0 persists 0 cleanly.
	hbRaw, _ := json.Marshal(map[string]any{"healthy": true, "queued_events": 0})
	api.agents.handleHeartbeat(client, AgentEnvelope{ID: "hb1", Type: "heartbeat", Payload: hbRaw})
	_ = api.db.First(&node, "id = ?", node.ID).Error
	if node.QueuedEvents != 0 {
		t.Fatalf("expected queued_events drained to 0, got %d", node.QueuedEvents)
	}
}

func TestG06AllProposalActionKindsRejectMCPStatusAndDomainIsolation(t *testing.T) {
	api, adminToken, opToken, _ := newServerWireTestEnv(t)
	api.cfg.AIMcpEnabled = true
	_ = api.db.AutoMigrate(&store.TractionLease{}, &store.TractionConnector{}, &store.PotInstance{}, &store.PotService{})
	console := api.consoleRouter()

	if proposalTTL != 10*time.Minute {
		t.Fatalf("proposalTTL = %v, want 10m", proposalTTL)
	}

	// GET /api/v1/mcp/status
	st, statusResp := doAuthedJSON(t, console, opToken, http.MethodGet, "/api/v1/mcp/status", nil)
	if st != http.StatusOK {
		t.Fatalf("mcp/status = %d %#v", st, statusResp)
	}
	sData := statusResp["data"].(map[string]any)
	if sData["enabled"] != true || sData["endpoint"] != "/api/v1/mcp" || sData["proposal_ttl_sec"].(float64) != 600 {
		t.Fatalf("unexpected mcp/status: %#v", sData)
	}

	node := store.Node{Base: store.NewBase(), Name: "mcp-node", Status: "online", OS: "linux", PrimaryDomainID: store.DefaultNetworkDomainID,
		Capabilities: datatypes.JSON(`["pot.ssh","pot.https","pot.redis","pot.postgresql"]`)}
	_ = api.db.Create(&node).Error
	pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http", Name: "http-1", Port: 8080, DesiredStatus: "running"}
	_ = api.db.Create(&pot).Error

	st, tokResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/auth/delegation-tokens", map[string]any{
		"ttl_seconds": 1800, "network_domain_id": store.DefaultNetworkDomainID,
		"scopes": []string{"investigation:read", "response:propose"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create token = %d %#v", st, tokResp)
	}
	delegToken := tokResp["data"].(map[string]any)["token"].(string)

	callMCP := func(name string, args map[string]any) store.ActionProposal {
		t.Helper()
		st, r := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
		if st != http.StatusOK || r["error"] != nil {
			t.Fatalf("MCP %s failed: st=%d resp=%#v", name, st, r)
		}
		txt := r["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		var p store.ActionProposal
		if err := json.Unmarshal([]byte(txt), &p); err != nil {
			t.Fatal(err)
		}
		if p.Status != store.ProposalStatusPendingConfirm {
			t.Fatalf("proposal %s status = %q, want %q", name, p.Status, store.ProposalStatusPendingConfirm)
		}
		return p
	}

	// 1. response.lease -> verify ?status=pending lists pending_confirm proposals -> reject flow.
	pResp := callMCP("propose_block_ingress", map[string]any{"node_id": node.ID, "attacker_ip": "203.0.113.11", "ttl_seconds": 600})
	if pResp.ActionKind != "response.lease" {
		t.Fatalf("expected action_kind response.lease, got %s", pResp.ActionKind)
	}
	st, pendResp := doAuthedJSON(t, console, opToken, http.MethodGet, "/api/v1/proposals?status=pending", nil)
	if st != http.StatusOK || !strings.Contains(mustMarshal(pendResp), pResp.ID) {
		t.Fatalf("GET /proposals?status=pending must include pending_confirm proposal %s: st=%d resp=%#v", pResp.ID, st, pendResp)
	}
	st, rejForb := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/proposals/"+pResp.ID+"/reject", map[string]any{"reason": "nope"})
	if st != http.StatusForbidden || rejForb["code"] != "DELEGATION_TOKEN_FORBIDDEN" {
		t.Fatalf("delegation reject = %d %#v", st, rejForb)
	}
	st, rejOK := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/proposals/"+pResp.ID+"/reject", map[string]any{"reason": "false positive"})
	if st != http.StatusOK {
		t.Fatalf("operator reject = %d %#v", st, rejOK)
	}
	var rejStored store.ActionProposal
	_ = api.db.First(&rejStored, "id = ?", pResp.ID).Error
	if rejStored.Status != store.ProposalStatusRejected || rejStored.RejectReason != "false positive" {
		t.Fatalf("unexpected rejected proposal: %+v", rejStored)
	}

	// 2. traction.lease execute.
	pTrac := callMCP("propose_traction_lease", map[string]any{
		"network_domain_id": store.DefaultNetworkDomainID, "attacker_ip": "203.0.113.12",
		"target_upstream": "http://198.51.100.10:8080", "ttl_seconds": 600,
	})
	st, r := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/proposals/"+pTrac.ID+"/execute", map[string]any{
		"confirm": true, "proposal_sha256": pTrac.ProposalSHA256,
	})
	if st != http.StatusOK {
		t.Fatalf("execute traction.lease = %d %#v", st, r)
	}

	// 3. persona.apply execute.
	pPers := callMCP("propose_persona_apply", map[string]any{"node_id": node.ID, "persona_id": protocol.PersonaLinuxApp})
	st, r = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/proposals/"+pPers.ID+"/execute", map[string]any{
		"confirm": true, "proposal_sha256": pPers.ProposalSHA256,
	})
	if st != http.StatusOK {
		t.Fatalf("execute persona.apply = %d %#v", st, r)
	}

	// 4. node.quarantine execute.
	pQuar := callMCP("propose_node_quarantine", map[string]any{"node_id": node.ID, "reason": "compromised"})
	st, r = doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/proposals/"+pQuar.ID+"/execute", map[string]any{
		"confirm": true, "proposal_sha256": pQuar.ProposalSHA256,
	})
	if st != http.StatusOK {
		t.Fatalf("execute node.quarantine = %d %#v", st, r)
	}

	// Cross-domain isolation for list_dossiers / get_dossier + new read tools.
	foreignDomain := "00000000-0000-4000-8300-000000000088"
	foreignDossier := store.AttackerDossier{Base: store.NewBase(), Status: "confirmed", MaxStage: "recon", FirstSeenAt: time.Now(), LastSeenAt: time.Now()}
	_ = api.db.Create(&foreignDossier).Error
	_ = api.db.Create(&store.AttackEpisode{
		Base: store.NewBase(), NetworkDomainID: foreignDomain, DossierID: foreignDossier.ID,
		SourceIP: "203.0.113.250", Stage: "recon", Status: "active", FirstSeenAt: time.Now(), LastSeenAt: time.Now(),
	}).Error
	for _, tc := range []struct {
		tool      string
		args      map[string]any
		bad       string
		wantError string
	}{
		{"list_dossiers", map[string]any{}, foreignDossier.ID, ""},
		{"get_dossier", map[string]any{"id": foreignDossier.ID}, foreignDossier.ID, "dossier not found"},
		{"get_canary_causal_chain", map[string]any{}, "secret_hash", ""},
		{"inspect_artifact_summary", map[string]any{}, "", ""},
		{"get_steering_and_response_posture", map[string]any{}, "md5_password", ""},
	} {
		st, resp := doAuthedJSON(t, console, delegToken, http.MethodPost, "/api/v1/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 9, "method": "tools/call",
			"params": map[string]any{"name": tc.tool, "arguments": tc.args},
		})
		if st != http.StatusOK {
			t.Fatalf("read tool %s HTTP failed: %d %#v", tc.tool, st, resp)
		}
		if tc.wantError != "" {
			if resp["error"] == nil || !strings.Contains(mustMarshal(resp["error"]), tc.wantError) {
				t.Fatalf("read tool %s expected error %q, got %#v", tc.tool, tc.wantError, resp)
			}
			continue
		}
		if resp["error"] != nil {
			t.Fatalf("read tool %s failed: %d %#v", tc.tool, st, resp)
		}
		if tc.bad != "" && strings.Contains(mustMarshal(resp), tc.bad) {
			t.Fatalf("read tool %s leaked %q: %#v", tc.tool, tc.bad, resp)
		}
	}
}

func TestG07ResponsePoliciesEscalationPCAPReceiptAndVaultArtifacts(t *testing.T) {
	api, _, opToken, vwToken := newServerWireTestEnv(t)
	console := api.consoleRouter()
	node := store.Node{Base: store.NewBase(), Name: "resp-node", Status: "online", PrimaryDomainID: store.DefaultNetworkDomainID}
	_ = api.db.Create(&node).Error

	// CRUD ResponsePolicy.
	st, polResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/response/policies", map[string]any{
		"name": "auto-block-pivot", "trigger_stage": "lateral_pivot", "min_risk_score": 80,
		"action": "block_ingress", "duration_sec": 600, "node_id": node.ID,
	})
	if st != http.StatusCreated {
		t.Fatalf("create policy = %d %#v", st, polResp)
	}
	polID := polResp["data"].(map[string]any)["id"].(string)
	st, updResp := doAuthedJSON(t, console, opToken, http.MethodPut, "/api/v1/response/policies/"+polID, map[string]any{
		"name": "auto-block-pivot-v2", "trigger_stage": "lateral_pivot", "min_risk_score": 70,
		"action": "block_ingress", "duration_sec": 900, "node_id": node.ID,
	})
	if st != http.StatusOK || updResp["data"].(map[string]any)["name"] != "auto-block-pivot-v2" {
		t.Fatalf("update policy = %d %#v", st, updResp)
	}

	// Auto-escalation triggers on qualifying episode, skips protected IP.
	var dom store.NetworkDomain
	_ = api.db.First(&dom, "id = ?", store.DefaultNetworkDomainID).Error
	dom.ProtectedAddrs = datatypes.JSON(`["198.51.100.123/32"]`)
	_ = api.db.Save(&dom).Error

	esc := api.evaluateResponsePoliciesOnEpisode(context.Background(), api.db, store.AttackEpisode{
		Base: store.Base{ID: "ep-ok"}, NetworkDomainID: store.DefaultNetworkDomainID, SourceIP: "203.0.113.70",
		Stage: "lateral_pivot", Status: "active", RiskScore: 85,
	}, node.ID)
	if len(esc) != 1 || esc[0].AttackerIP != "203.0.113.70" {
		t.Fatalf("expected 1 auto-escalated lease, got %+v", esc)
	}
	escProt := api.evaluateResponsePoliciesOnEpisode(context.Background(), api.db, store.AttackEpisode{
		Base: store.Base{ID: "ep-prot"}, NetworkDomainID: store.DefaultNetworkDomainID, SourceIP: "198.51.100.123",
		Stage: "lateral_pivot", Status: "active", RiskScore: 95,
	}, node.ID)
	if len(escProt) != 0 {
		t.Fatalf("protected IP must fail closed and NOT auto-escalate: %+v", escProt)
	}

	// ?attacker_ip= filter on GET /api/v1/response/leases.
	st, lResp := doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/response/leases?attacker_ip=203.0.113.70", nil)
	if st != http.StatusOK || lResp["data"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("attacker_ip filter = %d %#v", st, lResp)
	}

	// acceptResponseReceipt stamps PCAPArtifactSHA ONLY onto capture_pcap leases.
	active := true
	pcapLease := store.ResponseLease{
		Base: store.NewBase(), NodeID: node.ID, NetworkDomainID: store.DefaultNetworkDomainID,
		AttackerIP: "203.0.113.70", Action: protocol.ResponseActionCapturePCAP, ActiveSlot: &active, Status: "active",
		ExpiresAt: time.Now().Add(5 * time.Minute), Revision: 1,
	}
	_ = api.db.Create(&pcapLease).Error
	sha := strings.Repeat("b", 64)
	api.agents.acceptResponseReceipt(&agentConnection{nodeID: node.ID}, protocol.ResponseReceipt{
		NodeID: node.ID, Status: "applied", AppliedDigest: "abc", PCAPArtifactSHA: sha,
		ActiveLeaseIDs: []string{esc[0].ID, pcapLease.ID},
	})
	var blkCheck, pcapCheck store.ResponseLease
	_ = api.db.First(&blkCheck, "id = ?", esc[0].ID).Error
	_ = api.db.First(&pcapCheck, "id = ?", pcapLease.ID).Error
	if blkCheck.PCAPArtifactSHA != "" || pcapCheck.PCAPArtifactSHA != sha {
		t.Fatalf("PCAP SHA wrongly stamped: block=%q pcap=%q", blkCheck.PCAPArtifactSHA, pcapCheck.PCAPArtifactSHA)
	}

	// Vault object appears in GET /api/v1/events/artifacts with vault_stored=true.
	rawPCAP := []byte("pcap-bytes-demo-12345")
	sum := sha256.Sum256(rawPCAP)
	pcapSHA := hex.EncodeToString(sum[:])
	_, _, err := api.vault.PutStream(context.Background(), vault.ObjectHeader{
		ArtifactKind: vault.ArtifactKindPCAP, OriginalSHA256: pcapSHA, OriginalSize: int64(len(rawPCAP)),
		FirstNodeID: node.ID, CapturedAtUnix: time.Now().UTC().Unix(),
	}, bytes.NewReader(rawPCAP))
	if err != nil {
		t.Fatal(err)
	}
	st, artResp := doAuthedJSON(t, console, vwToken, http.MethodGet, "/api/v1/events/artifacts?kind=pcap_slice&sha256="+pcapSHA, nil)
	if st != http.StatusOK || !strings.Contains(mustMarshal(artResp), `"vault_stored":true`) || !strings.Contains(mustMarshal(artResp), pcapSHA) {
		t.Fatalf("expected HNVAULT1 pcap_slice in artifacts: %d %#v", st, artResp)
	}

	// Delete policy.
	st, _ = doAuthedJSON(t, console, opToken, http.MethodDelete, "/api/v1/response/policies/"+polID, nil)
	if st != http.StatusOK {
		t.Fatalf("delete policy = %d", st)
	}
}

func TestG08WebBundlePatchPreviewTicketAndProtectedClone(t *testing.T) {
	api, adminToken, opToken, _ := newServerWireTestEnv(t)
	console := api.consoleRouter()

	// Build a minimal valid ZIP archive and import it.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	f, _ := zw.Create("index.html")
	_, _ = f.Write([]byte(`<!doctype html><html><body><form action="/login" method="post"><input name="user"><input type="password" name="pass"></form></body></html>`))
	_ = zw.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("name", "demo-sso")
	fw, _ := mw.CreateFormFile("file", "demo.zip")
	_, _ = fw.Write(zipBuf.Bytes())
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web-bundles:import-archive", &body)
	req.Header.Set("Authorization", "Bearer "+opToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	console.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("import bundle = %d %s", rec.Code, rec.Body.String())
	}
	var imported struct {
		Data store.WebBundle `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &imported)

	// PATCH with shorthand []string, then full FormCaptureProfile object + ErrorProfile{status_code, content_type, body}.
	st, patched := doAuthedJSON(t, console, opToken, http.MethodPatch, "/api/v1/web-bundles/"+imported.Data.ID, map[string]any{
		"capture_fields": []string{"username", "otp"},
		"error_profile":  map[string]any{"status_code": 401, "message": "Invalid OTP"},
	})
	if st != http.StatusOK || !strings.Contains(mustMarshal(patched), `"otp"`) {
		t.Fatalf("PATCH web-bundle ([]string) = %d %#v", st, patched)
	}
	st, patchedObj := doAuthedJSON(t, console, opToken, http.MethodPatch, "/api/v1/web-bundles/"+imported.Data.ID, map[string]any{
		"capture_fields": map[string]any{
			"action_path":     "/auth/login",
			"method":          "POST",
			"username_fields": []string{"user"},
			"password_fields": []string{"pass"},
			"token_fields":    []string{"otp"},
		},
		"error_profile": map[string]any{
			"status_code":  403,
			"content_type": "text/html; charset=utf-8",
			"language":     "zh",
			"body":         "<div role=\"alert\">认证失败</div>",
		},
	})
	if st != http.StatusOK || !strings.Contains(mustMarshal(patchedObj), `"/auth/login"`) || !strings.Contains(mustMarshal(patchedObj), `"otp"`) {
		t.Fatalf("PATCH web-bundle (FormCaptureProfile) = %d %#v", st, patchedObj)
	}

	// Preview ticket + sandboxed HTML serve with strict CSP + POST honors ErrorProfile.Body/ContentType.
	st, ticketResp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/web-bundles/"+imported.Data.ID+"/preview-ticket", nil)
	if st != http.StatusOK {
		t.Fatalf("preview-ticket = %d %#v", st, ticketResp)
	}
	previewURL := ticketResp["data"].(map[string]any)["preview_url"].(string)
	pReq := httptest.NewRequest(http.MethodGet, previewURL, nil)
	pRec := httptest.NewRecorder()
	console.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK || !strings.Contains(pRec.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatalf("preview GET = %d csp=%q body=%s", pRec.Code, pRec.Header().Get("Content-Security-Policy"), pRec.Body.String())
	}
	postRec := httptest.NewRecorder()
	console.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, previewURL+"auth/login", strings.NewReader("user=a&pass=b")))
	if postRec.Code != http.StatusForbidden || !strings.Contains(postRec.Header().Get("Content-Type"), "text/html") || !strings.Contains(postRec.Body.String(), "认证失败") {
		t.Fatalf("preview POST = %d ct=%q body=%s", postRec.Code, postRec.Header().Get("Content-Type"), postRec.Body.String())
	}
	badRec := httptest.NewRecorder()
	console.ServeHTTP(badRec, httptest.NewRequest(http.MethodGet, "/api/v1/web-bundles/preview/bad.123."+strings.Repeat("0", 32)+"/", nil))
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("invalid ticket = %d, want 403", badRec.Code)
	}

	// Protected address clone returns 409 PROTECTED_ADDRESS.
	var dom store.NetworkDomain
	_ = api.db.First(&dom, "id = ?", store.DefaultNetworkDomainID).Error
	dom.ProtectedAddrs = datatypes.JSON(`["198.51.100.200/32"]`)
	_ = api.db.Save(&dom).Error
	st, cloneResp := doAuthedJSON(t, console, adminToken, http.MethodPost, "/api/v1/web-bundles:clone-url", map[string]any{
		"name": "blocked", "url": "http://198.51.100.200/login",
	})
	if st != http.StatusConflict || cloneResp["code"] != "PROTECTED_ADDRESS" {
		t.Fatalf("protected clone = %d %#v, want 409 PROTECTED_ADDRESS", st, cloneResp)
	}
}

func TestMultiShardPreCorrConcurrentNoRace(t *testing.T) {
	api, _, _, _ := newServerWireTestEnv(t)
	if sqlDB, err := api.db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	stub := &wave5AnalyticsStub{}
	api.analytics = stub
	api.cfg.WALDir = t.TempDir()
	api.cfg.WALMaxBytes = 8 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := api.initIngestPipeline(ctx); err != nil {
		t.Fatal(err)
	}

	const iterations = 12
	const shards = 8
	const perShard = 8
	now := time.Now().UTC()
	for iter := range iterations {
		var wg sync.WaitGroup
		for s := range shards {
			wg.Add(1)
			go func(iterIdx, shardIdx int) {
				defer wg.Done()
				proc := &serverIngestProcessor{api: api}
				items := make([]ingest.EventItem, 0, perShard)
				for j := range perShard {
					items = append(items, ingest.EventItem{
						EventID:   uuid.NewString(),
						NodeID:    "node-race",
						DomainID:  store.DefaultNetworkDomainID,
						Service:   "ssh",
						EventType: "ssh.connect",
						EventTime: now.Add(time.Duration(iterIdx) * time.Second),
						SourceIP:  "203.0.113." + string(byte('0'+((shardIdx+iterIdx)%9)+1)),
						TargetIP:  "192.0.2.1",
					})
					if j%2 == 1 {
						items[j].EventID = items[j-1].EventID // exercise duplicate cleanup path
					}
				}
				if iterIdx%2 == 0 {
					if err := api.preCorrelateWALBatch(ctx, shardIdx, items); err != nil {
						t.Errorf("iter %d preCorrelateWALBatch(%d): %v", iterIdx, shardIdx, err)
					}
				}
				if err := proc.ProcessBatch(ctx, shardIdx, items); err != nil {
					t.Errorf("iter %d ProcessBatch(%d): %v", iterIdx, shardIdx, err)
				}
			}(iter, s)
		}
		wg.Wait()
	}

	// Exercise explicit already-processed / len(toProcess)==0 early-return cleanup.
	dupID := uuid.NewString()
	_ = api.db.Create(&store.EventReceipt{EventID: dupID, NodeID: "node-race", ReceivedAt: now, ProcessedAt: &now}).Error
	dupItems := []ingest.EventItem{{EventID: dupID, NodeID: "node-race", DomainID: store.DefaultNetworkDomainID, Service: "ssh", EventType: "ssh.connect", EventTime: now, SourceIP: "203.0.113.99"}}
	api.preCorrMu.Lock()
	if api.preCorrByEvent == nil {
		api.preCorrByEvent = map[string]any{}
	}
	api.preCorrByEvent[dupID] = preCorrEntry{}
	api.preCorrMu.Unlock()
	if err := (&serverIngestProcessor{api: api}).ProcessBatch(ctx, 0, dupItems); err != nil {
		t.Fatalf("dup ProcessBatch: %v", err)
	}

	api.preCorrMu.Lock()
	rem := len(api.preCorrByEvent)
	api.preCorrMu.Unlock()
	if rem != 0 {
		t.Fatalf("expected api.preCorrByEvent completely drained (no leak), remaining=%d", rem)
	}
}

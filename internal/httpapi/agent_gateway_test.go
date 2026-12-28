package httpapi

import (
	"bytes"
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

func TestPotProtocolTargetIncludesTemplateVersionAndYAML(t *testing.T) {
	template := &store.PotTemplate{
		Base: store.Base{ID: "template-1"}, Name: "Fake OA", Version: 3,
		YAML: "name: fake-oa\nlisten: {port: 8080}\npages: [{path: /}]\n",
	}
	pot := store.PotInstance{
		Base: store.Base{ID: "pot-1"}, ServiceCode: "web-template", Name: "OA portal", Port: 8080,
		Config: datatypes.JSON(`{"bind":"127.0.0.1"}`), DesiredStatus: "running", Template: template,
	}

	target := potProtocolTarget(pot)
	if target.Template == nil || target.Template.ID != template.ID || target.Template.Version != 3 || target.Template.YAML != template.YAML {
		t.Fatalf("potProtocolTarget() template = %#v", target.Template)
	}
	if target.Config["bind"] != "127.0.0.1" {
		t.Fatalf("potProtocolTarget() config = %#v", target.Config)
	}
}

func TestDecoyProtocolTargetIncludesConfig(t *testing.T) {
	item := store.Decoy{Base: store.Base{ID: "decoy-1"}, Name: "Payroll", Type: "file", Status: "enabled", Config: datatypes.JSON(`{"path":"/tmp/payroll.xlsx"}`)}
	target := decoyProtocolTarget(item)
	if target.Config["path"] != "/tmp/payroll.xlsx" || target.Status != "enabled" {
		t.Fatalf("unexpected decoy target: %#v", target)
	}
}

func TestNodeQuarantineBlocksIngestWithholdsTractionSecretsAndSurvivesHeartbeatsAndRestart(t *testing.T) {
	api, adminToken := newAuthedConsoleTestEnv(t)
	if err := api.db.AutoMigrate(&store.DetectionRule{}); err != nil {
		t.Fatal(err)
	}
	consoleRouter := api.consoleRouter()

	viewer := store.User{Base: store.NewBase(), Username: "readonly-viewer", PasswordHash: "unused", Role: "viewer", Enabled: true, TokenVersion: 1}
	if err := api.db.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	viewerToken, _, err := api.tokens.Issue(AuthUser{ID: viewer.ID, Username: viewer.Username, Role: viewer.Role, TokenVersion: viewer.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}

	// Create node, active HTTP pot, and WAF TractionConnector carrying a sensitive HMAC secret.
	node := store.Node{
		Base:         store.NewBase(),
		Name:         "prod-file-decoy-host",
		Status:       "offline",
		IP:           "192.0.2.25",
		PotRevision:  2,
		Capabilities: normalizeCapabilities([]string{"pot.http", protocol.PotReceiptCapability}),
	}
	pot := store.PotInstance{
		Base:          store.NewBase(),
		NodeID:        node.ID,
		ServiceCode:   "http",
		Name:          "decoy-web",
		Port:          8080,
		Config:        datatypes.JSON(`{"bind":"0.0.0.0"}`),
		DesiredStatus: "running",
	}
	hmacSecret := "waf-top-secret-hmac-key-do-not-leak-to-rooted-node"
	connector := store.TractionConnector{
		Base:              store.NewBase(),
		Name:              "edge-openresty",
		DomainID:          store.DefaultNetworkDomainID,
		Kind:              "openresty",
		SyncMode:          "pull",
		Enabled:           true,
		TargetPotID:       &pot.ID,
		TargetUpstream:    "192.0.2.25:8080",
		TrustedProxyCIDRs: datatypes.JSON(`["192.0.2.1/32"]`),
		RequireSignature:  true,
		Config:            datatypes.JSON(`{"pull_token_hash":"abc","agent_hmac_secret":"` + hmacSecret + `"}`),
		Revision:          1,
	}
	for _, rec := range []any{&node, &pot, &connector} {
		if err := api.db.Create(rec).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Connect mock Agent WebSocket session before quarantine: verify normal node receives traction HMAC secret.
	sock := &potTestSocket{}
	client := &agentConnection{gateway: api.agents, nodeID: node.ID, conn: sock, handshaking: true}
	if err := api.agents.openSession(client, "192.0.2.25"); err != nil {
		t.Fatalf("initial openSession: %v", err)
	}
	initialWire, _ := json.Marshal(sock.sent)
	if !strings.Contains(string(initialWire), hmacSecret) {
		t.Fatalf("expected healthy session to receive traction HMAC secret before quarantine, sent=%s", string(initialWire))
	}

	// 1. Viewer role MUST be forbidden from quarantining a node.
	viewerReq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/quarantine", strings.NewReader(`{"reason":"unauthorized"}`))
	viewerReq.Header.Set("Authorization", "Bearer "+viewerToken)
	viewerReq.Header.Set("Content-Type", "application/json")
	viewerRec := httptest.NewRecorder()
	consoleRouter.ServeHTTP(viewerRec, viewerReq)
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer quarantine, got %d", viewerRec.Code)
	}

	// 2. Admin/operator quarantines the compromised node -> audited, status="quarantined", and live session stripped of secrets!
	sock.sent = nil
	qReq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/quarantine", strings.NewReader(`{"reason":"rootkit detected on host"}`))
	qReq.Header.Set("Authorization", "Bearer "+adminToken)
	qReq.Header.Set("Content-Type", "application/json")
	qRec := httptest.NewRecorder()
	consoleRouter.ServeHTTP(qRec, qReq)
	if qRec.Code != http.StatusOK {
		t.Fatalf("quarantine status=%d body=%s", qRec.Code, qRec.Body.String())
	}

	var auditCount int64
	api.db.Model(&store.AuditLog{}).Where("action = ? AND object = ?", http.MethodPost, "/api/v1/nodes/:id/quarantine").Count(&auditCount)
	if auditCount != 1 {
		t.Fatalf("expected quarantine action to be audited, auditCount=%d", auditCount)
	}

	// Verify live socket received sanitized teardown cmd.pot.apply with ZERO secrets and ZERO active pots.
	teardownWire, _ := json.Marshal(sock.sent)
	if strings.Contains(string(teardownWire), hmacSecret) || !strings.Contains(string(teardownWire), `"pots":[]`) {
		t.Fatalf("quarantine must push empty pot snapshot without secrets, got %s", string(teardownWire))
	}

	// Calling SendPotApply directly while quarantined MUST still withhold traction HMAC secrets!
	sock.sent = nil
	if err := api.agents.SendPotApply(node.ID); err != nil {
		t.Fatal(err)
	}
	afterSendWire, _ := json.Marshal(sock.sent)
	if strings.Contains(string(afterSendWire), hmacSecret) {
		t.Fatalf("SendPotApply leaked traction HMAC secret to quarantined node: %s", string(afterSendWire))
	}

	// 3. Forged event upload from quarantined node MUST fail with HTTP 403 NODE_QUARANTINED and write 0 events.
	forgedBatch, _ := json.Marshal([]map[string]any{eventPayload(uuid.NewString(), time.Now().Unix())})
	ingRec := httptest.NewRecorder()
	ingCtx, _ := gin.CreateTestContext(ingRec)
	ingCtx.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/events:batch", bytes.NewReader(forgedBatch))
	ingCtx.Set("agent.node", store.Node{Base: store.Base{ID: node.ID}, Status: "quarantined"})
	api.ingestEvents(ingCtx)
	if ingRec.Code != http.StatusForbidden || !strings.Contains(ingRec.Body.String(), "NODE_QUARANTINED") {
		t.Fatalf("expected 403 NODE_QUARANTINED on quarantined ingest, got %d %s", ingRec.Code, ingRec.Body.String())
	}
	var receiptCount int64
	api.db.Model(&store.EventReceipt{}).Where("node_id = ?", node.ID).Count(&receiptCount)
	if receiptCount != 0 {
		t.Fatalf("quarantined node committed %d receipts", receiptCount)
	}

	// 4. WebSocket heartbeats, HTTP heartbeats, reconnects, and NewAgentGateway restarts MUST NOT overwrite "quarantined" back to "online"!
	hbPayload, _ := json.Marshal(map[string]any{"version": "1.0.0", "healthy": true})
	api.agents.receive(client, AgentEnvelope{ID: uuid.NewString(), Type: "heartbeat", TS: time.Now().Unix(), Payload: hbPayload})

	// Test HTTP heartbeat guard middleware
	httpHBRec := httptest.NewRecorder()
	httpHBRouter := gin.New()
	httpHBRouter.POST("/agent/v1/heartbeat", func(c *gin.Context) {
		c.Set("agent.node", store.Node{Base: store.Base{ID: node.ID}, Status: "quarantined"})
		c.Next()
	}, api.guardQuarantinedAgentHeartbeat(), api.agentHeartbeat)
	httpHBRouter.ServeHTTP(httpHBRec, httptest.NewRequest(http.MethodPost, "/agent/v1/heartbeat", strings.NewReader(`{"version":"1.0.0","healthy":true}`)))
	if httpHBRec.Code != http.StatusOK {
		t.Fatalf("guarded HTTP heartbeat code=%d", httpHBRec.Code)
	}

	// Simulate Server restart via NewAgentGateway AND fresh WebSocket reconnect from the quarantined node
	restartedGateway := NewAgentGateway(api.db, api.hub)
	if !restartedGateway.IsQuarantined(node.ID) {
		t.Fatal("NewAgentGateway did not preload quarantined node into fast lookup")
	}
	reconnectSock := &potTestSocket{}
	reconnectClient := &agentConnection{gateway: restartedGateway, nodeID: node.ID, conn: reconnectSock, handshaking: true}
	if err := restartedGateway.openSession(reconnectClient, "192.0.2.25"); err != nil {
		t.Fatal(err)
	}
	reconnectWire, _ := json.Marshal(reconnectSock.sent)
	if strings.Contains(string(reconnectWire), hmacSecret) {
		t.Fatalf("reconnect leaked traction HMAC secret while quarantined: %s", string(reconnectWire))
	}

	var checkNode store.Node
	if err := api.db.First(&checkNode, "id = ?", node.ID).Error; err != nil || checkNode.Status != "quarantined" {
		t.Fatalf("quarantined status was overwritten: status=%q err=%v", checkNode.Status, err)
	}

	// 5. Explicit DELETE /api/v1/nodes/:id/quarantine unquarantines, audits, restores config sync, and allows ingest!
	api.agents = restartedGateway
	reconnectSock.sent = nil
	unqReq := httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/"+node.ID+"/quarantine", nil)
	unqReq.Header.Set("Authorization", "Bearer "+adminToken)
	unqRec := httptest.NewRecorder()
	consoleRouter.ServeHTTP(unqRec, unqReq)
	if unqRec.Code != http.StatusOK {
		t.Fatalf("unquarantine status=%d body=%s", unqRec.Code, unqRec.Body.String())
	}

	var unqAuditCount int64
	api.db.Model(&store.AuditLog{}).Where("action = ? AND object = ?", http.MethodDelete, "/api/v1/nodes/:id/quarantine").Count(&unqAuditCount)
	if unqAuditCount != 1 {
		t.Fatalf("expected unquarantine action to be audited, count=%d", unqAuditCount)
	}
	if err := api.db.First(&checkNode, "id = ?", node.ID).Error; err != nil || checkNode.Status != "online" {
		t.Fatalf("expected connected node status to return to online after unquarantine, got %q", checkNode.Status)
	}
	restoredWire, _ := json.Marshal(reconnectSock.sent)
	if !strings.Contains(string(restoredWire), hmacSecret) {
		t.Fatalf("expected unquarantined live session to receive restored pot & traction config, got %s", string(restoredWire))
	}

	// Event upload now succeeds again
	validEventID := uuid.NewString()
	validBatch, _ := json.Marshal([]map[string]any{eventPayload(validEventID, time.Now().Unix())})
	okIngRec := httptest.NewRecorder()
	okIngCtx, _ := gin.CreateTestContext(okIngRec)
	okIngCtx.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/events:batch", bytes.NewReader(validBatch))
	okIngCtx.Set("agent.node", checkNode)
	api.ingestEvents(okIngCtx)
	if okIngRec.Code != http.StatusOK || !strings.Contains(okIngRec.Body.String(), validEventID) {
		t.Fatalf("expected unquarantined ingest to succeed, got %d %s", okIngRec.Code, okIngRec.Body.String())
	}
}

package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
)

func TestWAFTractionConnectorWireSecretTriggerFeedAndKillSwitch(t *testing.T) {
	env := newSteeringTestEnv(t)

	// Stand up a TLS webhook receiver to verify signed Push deliveries.
	var (
		pushMu      sync.Mutex
		pushBodies  [][]byte
		pushHeaders []http.Header
	)
	pushSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		pushMu.Lock()
		pushBodies = append(pushBodies, body)
		pushHeaders = append(pushHeaders, r.Header.Clone())
		pushMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer pushSrv.Close()
	env.api.steering.SetClient(pushSrv.Client())

	// Seed a domain with gateway 192.0.2.1 protected, plus a Honeynet node & HTTP pot.
	var dom networkDomainView
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":            "waf-dmz",
		"name":            "WAF 接入域",
		"kind":            "dmz",
		"cidrs":           []string{"192.0.2.0/24"},
		"protected_addrs": []string{"192.0.2.1"},
	}, http.StatusCreated, &dom)

	node := store.Node{
		Base:            store.NewBase(),
		Name:            "waf-pot-node",
		PrimaryDomainID: dom.ID,
		IP:              "192.0.2.20",
		AddressMode:     "custom",
		Status:          "online",
		Capabilities:    normalizeCapabilities([]string{"pot.http"}),
	}
	if err := env.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	pot := store.PotInstance{
		Base:          store.NewBase(),
		NodeID:        node.ID,
		ServiceCode:   "http",
		Name:          "deception-web",
		Port:          18080,
		Config:        []byte(`{"bind":"192.0.2.20"}`),
		DesiredStatus: "running",
	}
	if err := env.db.Create(&pot).Error; err != nil {
		t.Fatal(err)
	}
	_, agentSock := env.connectAgentSocket(node.ID, false)

	env.sqlTraces.Reset()
	var createdConn map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/traction/connectors", map[string]any{
		"name":                "openresty-edge",
		"network_domain_id":   dom.ID,
		"kind":                "openresty",
		"sync_mode":           "dual",
		"enabled":             true,
		"trusted_proxy_cidrs": []string{"198.51.100.10/32"},
		"require_signature":   true,
		"target_pot_id":       pot.ID,
		"config": map[string]any{
			"push_url": pushSrv.URL + "/honeynet/hook",
		},
	}, http.StatusCreated, &createdConn)

	connID, _ := createdConn["id"].(string)
	pullToken, _ := createdConn["pull_token"].(string)
	inboundSecret, _ := createdConn["inbound_secret"].(string)
	agentHMACSecret, _ := createdConn["agent_hmac_secret"].(string)
	if pullToken == "" || inboundSecret == "" || agentHMACSecret == "" {
		t.Fatalf("expected one-time plaintext secrets on create, got %+v", createdConn)
	}
	if strings.Contains(env.sqlTraces.String(), inboundSecret) || strings.Contains(env.sqlTraces.String(), agentHMACSecret) {
		t.Fatalf("connector secrets leaked into SQL logs: %s", env.sqlTraces.String())
	}

	// Subsequent GET must mask secrets and omit plaintext tokens.
	listRec := env.doJSON("viewer", http.MethodGet, "/api/v1/steering/traction/connectors?network_domain_id="+dom.ID, nil, http.StatusOK, nil)
	if strings.Contains(listRec.Body.String(), inboundSecret) || strings.Contains(listRec.Body.String(), agentHMACSecret) || strings.Contains(listRec.Body.String(), pullToken) {
		t.Fatalf("connector GET leaked secrets: %s", listRec.Body.String())
	}
	if !strings.Contains(listRec.Body.String(), alerting.Mask) {
		t.Fatalf("expected masked config fields in connector GET: %s", listRec.Body.String())
	}

	// Wire-only traction secret injection: Agent cmd.pot.apply receives traction HMAC secret,
	// whereas GET /api/v1/pots/:id and DB pot_instances.config NEVER store it!
	if len(agentSock.sent) == 0 {
		t.Fatal("expected cmd.pot.apply after creating enabled traction connector")
	}
	var potCmd protocol.PotApply
	if err := json.Unmarshal(agentSock.sent[len(agentSock.sent)-1].Payload, &potCmd); err != nil {
		t.Fatal(err)
	}
	wireTraction, ok := protocol.DecodeTractionWireConfig(potCmd.Pots[0].Config)
	if !ok || !wireTraction.Enabled || wireTraction.HMACSecret != agentHMACSecret || !wireTraction.RequireSignature {
		t.Fatalf("missing wire traction config on cmd.pot.apply: %+v", potCmd.Pots[0].Config)
	}
	potGetRec := env.doJSON("admin", http.MethodGet, "/api/v1/pots/"+pot.ID, nil, http.StatusOK, nil)
	if strings.Contains(potGetRec.Body.String(), agentHMACSecret) || strings.Contains(potGetRec.Body.String(), `"traction"`) {
		t.Fatalf("GET /pots/:id leaked wire-only traction config: %s", potGetRec.Body.String())
	}

	// Integration snippets endpoint includes exact v1 Lua signature contract.
	var snippets steering.IntegrationSnippets
	env.doJSON("operator", http.MethodGet, "/api/v1/steering/traction/connectors/"+connID+"/snippets", nil, http.StatusOK, &snippets)
	for _, want := range []string{"X-Honeynet-Traction-Sig", `"v1\n"`, "192.0.2.20:18080", "/integrations/waf/" + connID + "/feed"} {
		if !strings.Contains(snippets.OpenRestyLua, want) {
			t.Fatalf("OpenResty snippet missing %q:\n%s", want, snippets.OpenRestyLua)
		}
	}

	// Rotate secrets -> invalidates old pullToken and pushes new Agent HMAC secret.
	var rotated map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/traction/connectors/"+connID+"/rotate-secrets", nil, http.StatusOK, &rotated)
	newPullToken := rotated["pull_token"].(string)
	newInboundSecret := rotated["inbound_secret"].(string)
	newAgentSecret := rotated["agent_hmac_secret"].(string)
	if newPullToken == pullToken || newInboundSecret == inboundSecret || newAgentSecret == agentHMACSecret {
		t.Fatal("rotate-secrets did not generate fresh credentials")
	}

	oldFeedReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/waf/"+connID+"/feed", nil)
	oldFeedReq.Header.Set("Authorization", "Bearer "+pullToken)
	oldFeedRec := httptest.NewRecorder()
	env.console.ServeHTTP(oldFeedRec, oldFeedReq)
	if oldFeedRec.Code != http.StatusUnauthorized {
		t.Fatalf("rotated-out token returned %d", oldFeedRec.Code)
	}

	// Inbound WAF webhook trigger:
	// 1. Bad signature -> 401
	// 2. Protected gateway IP (192.0.2.1) or trusted proxy IP (198.51.100.10) -> 409 PROTECTED_ADDRESS
	// 3. Valid attacker IP (203.0.113.77) -> 201 + Push Webhook delivery
	sendTrigger := func(attackerIP, secret string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]any{
			"attacker_ip":   attackerIP,
			"attack_type":   "sqli",
			"rule_id":       "waf-sqli-101",
			"original_host": "portal.example.invalid",
			"original_uri":  "/login",
			"ttl_seconds":   600,
		})
		idem := uuid.NewString()
		ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		sig := steering.SignWebhookNotice(secret, ts, idem, raw)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/waf/"+connID+"/trigger", bytes.NewReader(raw))
		req.RemoteAddr = "198.51.100.10:54321"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idem)
		req.Header.Set("X-Honeynet-Timestamp", ts)
		req.Header.Set("X-Honeynet-Signature", sig)
		rec := httptest.NewRecorder()
		env.console.ServeHTTP(rec, req)
		return rec
	}

	if rec := sendTrigger("203.0.113.77", "wrong-secret-0123456789abcdef"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid HMAC, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, protectedIP := range []string{"192.0.2.1", "192.0.2.20", "198.51.100.10"} {
		rec := sendTrigger(protectedIP, newInboundSecret)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "PROTECTED_ADDRESS") {
			t.Fatalf("protected IP %s was not blocked (status=%d body=%s)", protectedIP, rec.Code, rec.Body.String())
		}
	}
	trigRec := sendTrigger("203.0.113.77", newInboundSecret)
	if trigRec.Code != http.StatusCreated {
		t.Fatalf("valid WAF trigger failed: %d %s", trigRec.Code, trigRec.Body.String())
	}

	// Process queued Push Webhook delivery and verify receiver HMAC signature!
	env.api.steering.ProcessDue(env.ctx)
	pushMu.Lock()
	if len(pushBodies) != 1 {
		pushMu.Unlock()
		t.Fatalf("expected 1 signed push webhook, got %d", len(pushBodies))
	}
	gotBody := pushBodies[0]
	gotHdr := pushHeaders[0]
	pushMu.Unlock()
	if err := steering.VerifyWebhookNotice(
		newInboundSecret,
		gotHdr.Get("X-Honeynet-Timestamp"),
		gotHdr.Get("Idempotency-Key"),
		gotHdr.Get("X-Honeynet-Signature"),
		gotBody,
		time.Now().UTC(),
		5*time.Minute,
	); err != nil {
		t.Fatalf("push webhook signature verification failed: %v", err)
	}

	// Pull Feed across formats + ETag 304 caching.
	var firstETag string
	for _, format := range []string{"json", "nginx_geo", "nginx_map", "openresty_lua", "envoy", "safeline"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/waf/"+connID+"/feed?format="+format, nil)
		req.Header.Set("Authorization", "Bearer "+newPullToken)
		rec := httptest.NewRecorder()
		env.console.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "203.0.113.77") || rec.Header().Get("X-Honeynet-Kill-Switch") != "0" {
			t.Fatalf("feed format %s failed: code=%d body=%s", format, rec.Code, rec.Body.String())
		}
		if format == "json" {
			firstETag = rec.Header().Get("ETag")
		}
	}
	condReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/waf/"+connID+"/feed?format=json", nil)
	condReq.Header.Set("Authorization", "Bearer "+newPullToken)
	condReq.Header.Set("If-None-Match", firstETag)
	condRec := httptest.NewRecorder()
	env.console.ServeHTTP(condRec, condReq)
	if condRec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", condRec.Code)
	}

	// Emergency kill-switch -> immediately empties pull feed with X-Honeynet-Kill-Switch: 1 and flushes push webhook!
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/traction/kill-switch", map[string]any{
		"connector_id":  connID,
		"kill_switch":   true,
		"revoke_active": true,
		"reason":        "误牵引演练熔断",
	}, http.StatusOK, nil)

	ksReq := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/waf/"+connID+"/feed?format=nginx_map", nil)
	ksReq.Header.Set("Authorization", "Bearer "+newPullToken)
	ksReq.Header.Set("If-None-Match", firstETag)
	ksRec := httptest.NewRecorder()
	env.console.ServeHTTP(ksRec, ksReq)
	if ksRec.Code != http.StatusOK || ksRec.Header().Get("X-Honeynet-Kill-Switch") != "1" || strings.Contains(ksRec.Body.String(), "203.0.113.77") {
		t.Fatalf("kill-switch feed did not clear active leases: code=%d hdr=%v body=%s", ksRec.Code, ksRec.Header(), ksRec.Body.String())
	}
	env.api.steering.ProcessDue(env.ctx)
	pushMu.Lock()
	totalPushes := len(pushBodies)
	lastPush := string(pushBodies[totalPushes-1])
	pushMu.Unlock()
	if totalPushes < 2 || !strings.Contains(lastPush, "honeynet.traction.flush") {
		t.Fatalf("expected kill-switch flush webhook, got %s", lastPush)
	}
}

func TestTractionInternalDetectionAutoTriggerAntiLoopAndEventProvenance(t *testing.T) {
	env := newSteeringTestEnv(t)

	node := store.Node{
		Base:         store.NewBase(),
		Name:         "default-pot-node",
		IP:           "192.0.2.30",
		AddressMode:  "custom",
		Status:       "online",
		Capabilities: normalizeCapabilities([]string{"pot.http"}),
	}
	if err := env.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	var policy map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/traction/policies", map[string]any{
		"name":            "高危检测自动牵引",
		"enabled":         true,
		"trigger_source":  "internal_detection",
		"target_upstream": "192.0.2.30:18080",
		"ttl_seconds":     900,
		"match_conditions": map[string]any{
			"min_severity":   "high",
			"event_types":    []string{"web.*"},
			"threshold":      1,
			"window_seconds": 60,
		},
	}, http.StatusCreated, &policy)

	// Verify target_pot_id can be bound and subsequently cleared via empty string "" on PUT.
	tempPot := store.PotInstance{
		Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http",
		Name: "temp-pot", Port: 18081, Config: []byte(`{"bind":"192.0.2.30"}`), DesiredStatus: "stopped",
	}
	if err := env.db.Create(&tempPot).Error; err != nil {
		t.Fatal(err)
	}
	polID := policy["id"].(string)
	env.doJSON("admin", http.MethodPut, "/api/v1/steering/traction/policies/"+polID, map[string]any{
		"target_pot_id":   tempPot.ID,
		"target_upstream": "192.0.2.30:18081",
		"revision":        1,
	}, http.StatusOK, &policy)
	if policy["target_pot_id"] != tempPot.ID {
		t.Fatalf("expected target_pot_id bound, got %+v", policy)
	}
	env.doJSON("admin", http.MethodPut, "/api/v1/steering/traction/policies/"+polID, map[string]any{
		"target_pot_id":   "",
		"target_upstream": "192.0.2.30:18080",
		"revision":        2,
	}, http.StatusOK, &policy)
	if policy["target_pot_id"] != nil {
		t.Fatalf("expected target_pot_id cleared when empty string sent, got %+v", policy["target_pot_id"])
	}

	// 1. Direct high-severity web attack event from 203.0.113.99 auto-triggers a TractionLease.
	now := time.Now().UTC().Add(-1 * time.Minute).Truncate(time.Second)
	directHits, _ := json.Marshal([]detection.Hit{{
		RuleKey: "sqli-union", Name: "SQLi", Severity: "high",
	}})
	directEv := store.AttackEvent{
		EventID:    uuid.NewString(),
		NodeID:     node.ID,
		Service:    "http",
		EventType:  "web.request",
		Timestamp:  now,
		SrcIP:      "203.0.113.99",
		SrcPort:    41000,
		DstIP:      "192.0.2.30",
		DstPort:    80,
		Payload:    []byte(`{"uri":"/products?id=1+UNION+SELECT"}`),
		Tags:       []byte(`["detected"]`),
		Detections: directHits,
		CreatedAt:  now,
	}
	if err := env.db.Create(&directEv).Error; err != nil {
		t.Fatal(err)
	}
	if err := env.db.Create(&store.EventReceipt{EventID: directEv.EventID, NodeID: node.ID, ReceivedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.api.processEventBusinessEffects(env.ctx, directEv); err != nil {
		t.Fatal(err)
	}

	var leases struct {
		Items []tractionLeaseView `json:"items"`
		Total int64               `json:"total"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/steering/traction/leases?status=active", nil, http.StatusOK, &leases)
	if leases.Total != 1 || leases.Items[0].AttackerIP != "203.0.113.99" || leases.Items[0].HitCount != 0 {
		t.Fatalf("expected 1 auto-triggered lease for 203.0.113.99, got %+v", leases)
	}
	leaseID := leases.Items[0].ID

	// 2. Diverted waf_traction follow-up event from 203.0.113.99 increments HitCount without creating new leases!
	protoEv := protocol.Event{
		Payload: map[string]any{"uri": "/admin"},
		Tags:    []string{"detected"},
	}
	protocol.AttachProvenance(&protoEv, protocol.Provenance{
		IngressMode:    protocol.IngressWAFTraction,
		DomainID:       store.DefaultNetworkDomainID,
		VerifiedBy:     "hmac",
		WAFID:          "openresty-edge",
		TractionRuleID: "waf-sqli-101",
		LeaseID:        leaseID,
		OriginalHost:   "shop.example.invalid",
		OriginalURI:    "/admin?token=secret",
	})
	divPayload, _ := json.Marshal(protoEv.Payload)
	divTags, _ := json.Marshal(protoEv.Tags)
	divertedEv := store.AttackEvent{
		EventID:    uuid.NewString(),
		NodeID:     node.ID,
		Service:    "http",
		EventType:  "web.request",
		Timestamp:  now.Add(5 * time.Second),
		SrcIP:      "203.0.113.99",
		SrcPort:    41001,
		DstIP:      "192.0.2.30",
		DstPort:    18080,
		Payload:    divPayload,
		Tags:       divTags,
		Detections: directHits,
		CreatedAt:  now.Add(5 * time.Second),
	}
	if err := env.db.Create(&divertedEv).Error; err != nil {
		t.Fatal(err)
	}
	if err := env.db.Create(&store.EventReceipt{EventID: divertedEv.EventID, NodeID: node.ID, ReceivedAt: now.Add(5 * time.Second)}).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.api.processEventBusinessEffects(env.ctx, divertedEv); err != nil {
		t.Fatal(err)
	}

	env.doJSON("viewer", http.MethodGet, "/api/v1/steering/traction/leases?status=active", nil, http.StatusOK, &leases)
	if leases.Total != 1 || leases.Items[0].HitCount != 1 || leases.Items[0].LastHitAt == nil {
		t.Fatalf("anti-loop hit counter mismatch: %+v", leases.Items)
	}

	// 3. Verify GET /api/v1/events?ingress_mode=waf_traction and GET /api/v1/intel/sources provenance fields!
	var evList struct {
		Items []attackEventView `json:"items"`
		Total int64             `json:"total"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/events?ingress_mode=waf_traction", nil, http.StatusOK, &evList)
	if evList.Total != 1 || evList.Items[0].IngressMode != protocol.IngressWAFTraction || evList.Items[0].Provenance == nil {
		t.Fatalf("expected 1 waf_traction event with provenance, got %+v", evList)
	}
	// Redaction check: viewer with default redaction strips query string from provenance.original_uri!
	if strings.Contains(evList.Items[0].Provenance.OriginalURI, "secret") {
		t.Fatalf("expected sensitive query string stripped from provenance.original_uri, got %q", evList.Items[0].Provenance.OriginalURI)
	}

	var sources struct {
		Items []struct {
			SrcIP            string `json:"src_ip"`
			WAFTractionCount int64  `json:"waf_traction_count"`
			DarkIPCount      int64  `json:"darkip_count"`
		} `json:"items"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/intel/sources", nil, http.StatusOK, &sources)
	if len(sources.Items) != 1 || sources.Items[0].SrcIP != "203.0.113.99" || sources.Items[0].WAFTractionCount != 1 {
		t.Fatalf("expected source activity waf_traction_count=1, got %+v", sources.Items)
	}
}

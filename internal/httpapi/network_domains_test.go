package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type steeringTestEnv struct {
	t         *testing.T
	ctx       context.Context
	cancel    context.CancelFunc
	db        *gorm.DB
	api       *API
	console   *gin.Engine
	agent     *gin.Engine
	authority *nodepki.Authority
	sqlTraces *bytes.Buffer
	tokens    map[string]string
}

func newSteeringTestEnv(t *testing.T) *steeringTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	db := nodeStabilityTestDB(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)

	cfg := config.Config{
		Version:               "test",
		PKIDir:                t.TempDir(),
		DownloadsDir:          t.TempDir(),
		PublicURL:             "https://192.0.2.250:8080",
		AgentPublicURL:        "https://192.0.2.250:8443",
		CORSOrigins:           []string{"https://192.0.2.250:8080"},
		JWTSecret:             "steering-test-jwt-secret-key-0123456789",
		AdminUsername:         "admin",
		AdminPassword:         "AdminPassword!234",
		RedactSensitiveEvents: true,
	}

	if err := store.MigrateAndSeed(db, cfg); err != nil {
		t.Fatal(err)
	}

	var traces bytes.Buffer
	tracedDB := db.Session(&gorm.Session{
		Logger: logger.New(log.New(&traces, "", 0), logger.Config{
			LogLevel:                  logger.Info,
			IgnoreRecordNotFoundError: true,
		}),
	})

	authority, err := nodepki.LoadOrCreate(cfg.PKIDir, []string{"127.0.0.1", "192.0.2.250"}, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := agentupdate.LoadOrCreateSigner(cfg.PKIDir)
	if err != nil {
		t.Fatal(err)
	}

	api := &API{
		cfg:          cfg,
		db:           tracedDB,
		tokens:       NewTokenManager(cfg.JWTSecret, time.Hour).WithUserStore(tracedDB),
		hub:          NewHub(),
		alerts:       alerting.NewDispatcher(tracedDB, cfg.PublicURL),
		pki:          authority,
		updateSigner: signer,
		detection:    &detectionRuntime{},
		loginLimiter: newLoginAttemptLimiter(),
	}
	api.agents = NewAgentGateway(tracedDB, api.hub)
	api.agents.decryptTractionConfig = api.decryptTractionConfigBytes
	api.alerts.SetConfigDecryptor(api.decryptAlertChannelConfig)
	api.steering = steering.NewDispatcher(tracedDB, api.resolveSteeringEndpoint)
	api.steering.SetOnUpdate(api.onSteeringDeliveryUpdated)
	api.agents.protectedResolver = func(tx *gorm.DB, domainID string) []string {
		guard, _, gErr := api.buildDomainProtectedSet(tx, domainID, "")
		if gErr != nil || guard == nil {
			return nil
		}
		return guard.ProtectedCIDRStrings()
	}
	api.agents.onConflictRollback = api.enqueueConflictRollback
	api.agents.wakeSteering = func() {
		if api.steering != nil {
			api.steering.Notify()
		}
	}
	if err := api.refreshDetectionMatcher(); err != nil {
		t.Fatal(err)
	}

	env := &steeringTestEnv{
		t:         t,
		ctx:       ctx,
		cancel:    cancel,
		db:        tracedDB,
		api:       api,
		console:   api.consoleRouter(),
		agent:     api.agentRouter(),
		authority: authority,
		sqlTraces: &traces,
		tokens:    map[string]string{},
	}

	for _, role := range []string{"admin", "operator", "viewer"} {
		var u store.User
		if role == "admin" {
			if err := db.Where("username = ?", "admin").First(&u).Error; err != nil {
				t.Fatal(err)
			}
		} else {
			u = store.User{
				Base:         store.NewBase(),
				Username:     role + "_user",
				DisplayName:  role,
				Role:         role,
				PasswordHash: "unused",
				Enabled:      true,
				TokenVersion: 1,
			}
			if err := db.Create(&u).Error; err != nil {
				t.Fatal(err)
			}
		}
		tok, _, err := api.tokens.Issue(AuthUser{ID: u.ID, Username: u.Username, Role: u.Role, TokenVersion: u.TokenVersion})
		if err != nil {
			t.Fatal(err)
		}
		env.tokens[role] = tok
	}
	return env
}

func (e *steeringTestEnv) doJSON(role, method, path string, body any, wantStatus int, out any) *httptest.ResponseRecorder {
	e.t.Helper()
	var payload []byte
	if body != nil {
		switch v := body.(type) {
		case string:
			payload = []byte(v)
		case []byte:
			payload = v
		default:
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				e.t.Fatal(err)
			}
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if role != "" {
		req.Header.Set("Authorization", "Bearer "+e.tokens[role])
	}
	rec := httptest.NewRecorder()
	e.console.ServeHTTP(rec, req)
	if rec.Code != wantStatus {
		e.t.Fatalf("%s %s (role=%s): status=%d want=%d body=%s", method, path, role, rec.Code, wantStatus, rec.Body.String())
	}
	if out != nil {
		var env struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			e.t.Fatalf("decode envelope %s %s: %v (%s)", method, path, err, rec.Body.String())
		}
		if err := json.Unmarshal(env.Data, out); err != nil {
			e.t.Fatalf("decode data %s %s: %v (%s)", method, path, err, string(env.Data))
		}
	}
	return rec
}

func (e *steeringTestEnv) connectAgentSocket(nodeID string, supportsDarkIP bool) (*agentConnection, *potTestSocket) {
	g := e.api.agents
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nextGeneration++
	sock := &potTestSocket{}
	client := &agentConnection{
		nodeID:         nodeID,
		generation:     g.nextGeneration,
		conn:           sock,
		supportsDarkIP: supportsDarkIP,
	}
	g.connections[nodeID] = client
	g.generations[nodeID] = client.generation
	return client, sock
}

func TestNetworkDomainsCRUDRBACAndRelayInstall(t *testing.T) {
	env := newSteeringTestEnv(t)

	// Default domain is seeded automatically and cannot be deleted.
	var list struct {
		Items []networkDomainView `json:"items"`
		Total int64               `json:"total"`
	}
	env.doJSON("admin", http.MethodGet, "/api/v1/network-domains", nil, http.StatusOK, &list)
	if list.Total != 1 || list.Items[0].ID != store.DefaultNetworkDomainID {
		t.Fatalf("expected seeded default domain, got %+v", list)
	}
	delDefault := env.doJSON("admin", http.MethodDelete, "/api/v1/network-domains/"+store.DefaultNetworkDomainID+"?revision=1", nil, http.StatusConflict, nil)
	if !strings.Contains(delDefault.Body.String(), "DOMAIN_IN_USE") {
		t.Fatalf("expected DOMAIN_IN_USE on default domain delete, got %s", delDefault.Body.String())
	}

	env.sqlTraces.Reset()
	vlan10 := 10
	var dmz networkDomainView
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":               "dmz-vlan10",
		"name":               "DMZ 业务区",
		"kind":               "dmz",
		"vlan":               vlan10,
		"vrf":                "vrf-dmz",
		"cidrs":              []string{"198.51.100.0/24"},
		"protected_addrs":    []string{"198.51.100.1", "198.51.100.2/31"},
		"known_active_addrs": []string{"198.51.100.20", "198.51.100.10"},
		"relay_meta": map[string]any{
			"agent_public_url": "https://relay.example.invalid:8443",
			"proxy_url":        "http://proxy.example.invalid:3128",
			"nat_egress_ips":   []string{"203.0.113.10"},
		},
	}, http.StatusCreated, &dmz)

	if strings.Contains(env.sqlTraces.String(), "198.51.100.20") || strings.Contains(env.sqlTraces.String(), "198.51.100.1") {
		t.Fatalf("protected/known IP inventory leaked into SQL logs: %s", env.sqlTraces.String())
	}
	if dmz.ProtectedCount != 2 || dmz.KnownActiveCount != 2 || dmz.KnownActiveAddrs[0] != "198.51.100.10" {
		t.Fatalf("unexpected normalized domain view: %+v", dmz)
	}

	// Non-admin roles must only see counts, never protected_addrs or known_active_addrs.
	for _, role := range []string{"operator", "viewer"} {
		rec := env.doJSON(role, http.MethodGet, "/api/v1/network-domains/"+dmz.ID, nil, http.StatusOK, nil)
		if strings.Contains(rec.Body.String(), "198.51.100.10") || strings.Contains(rec.Body.String(), "198.51.100.1") {
			t.Fatalf("role %s leaked protected/known addresses: %s", role, rec.Body.String())
		}
		env.doJSON(role, http.MethodPost, "/api/v1/network-domains", map[string]any{"slug": "x", "name": "x"}, http.StatusForbidden, nil)
	}

	// Optimistic revision check + CSV/text known-assets import (including subnet CIDR!) by operator.
	var importRes struct {
		Revision int64 `json:"revision"`
		Added    int   `json:"added"`
		Total    int   `json:"total"`
	}
	env.doJSON("operator", http.MethodPost, "/api/v1/network-domains/"+dmz.ID+"/known-assets:import", map[string]any{
		"csv":      "ip,comment\n198.51.100.30,erp\n198.51.100.64/28,subnet\n198.51.100.10,dup\n",
		"mode":     "merge",
		"revision": 1,
	}, http.StatusOK, &importRes)
	if importRes.Revision != 2 || importRes.Added != 2 || importRes.Total != 4 {
		t.Fatalf("unexpected import result: %+v", importRes)
	}
	// Stale revision 1 now fails with 409.
	env.doJSON("admin", http.MethodPut, "/api/v1/network-domains/"+dmz.ID, map[string]any{
		"slug":     "dmz-vlan10",
		"name":     "Stale Edit",
		"revision": 1,
	}, http.StatusConflict, nil)

	// Create node in dmz domain -> installer commands inherit relay_meta & expose multi-platform keys.
	var createdNode struct {
		Node            store.Node     `json:"node"`
		AgentURL        string         `json:"agent_url"`
		InstallCommands map[string]any `json:"install_commands"`
	}
	env.doJSON("operator", http.MethodPost, "/api/v1/nodes", map[string]any{
		"name":              "dmz-sensor-01",
		"ip":                "198.51.100.50",
		"primary_domain_id": dmz.ID,
	}, http.StatusCreated, &createdNode)
	if createdNode.AgentURL != "https://relay.example.invalid:8443" {
		t.Fatalf("expected relay agent_url override, got %q", createdNode.AgentURL)
	}
	for _, platform := range []string{"linux", "darwin", "windows", "docker"} {
		cmdText, _ := createdNode.InstallCommands[platform].(string)
		if !strings.Contains(cmdText, "relay.example.invalid:8443") || !strings.Contains(cmdText, "proxy.example.invalid:3128") {
			t.Fatalf("%s installer missing relay/proxy flags: %s", platform, cmdText)
		}
	}
	dockerCmd, _ := createdNode.InstallCommands["docker"].(string)
	envPos := strings.Index(dockerCmd, "-e HTTPS_PROXY=")
	imgPos := strings.Index(dockerCmd, "honeynet/agent:latest")
	argPos := strings.Index(dockerCmd, "--proxy ")
	if envPos < 0 || imgPos < 0 || argPos < 0 || envPos > imgPos || argPos < imgPos {
		t.Fatalf("docker command placed -e HTTPS_PROXY after image name or --proxy before image: %s", dockerCmd)
	}

	// Bind secondary NIC via PUT /nodes/:id/domains and filter GET /nodes?network_domain_id=...
	var updatedView nodeView
	env.doJSON("operator", http.MethodPut, "/api/v1/nodes/"+createdNode.Node.ID+"/domains", map[string]any{
		"primary_domain_id": dmz.ID,
		"bindings": []map[string]any{
			{"domain_id": store.DefaultNetworkDomainID, "interface_name": "eth1", "bind_ips": []string{"192.0.2.50"}},
		},
	}, http.StatusOK, &updatedView)
	if updatedView.PrimaryDomainID != dmz.ID || len(updatedView.DomainBindings) != 1 {
		t.Fatalf("unexpected node domain bindings: %+v", updatedView)
	}

	// Referenced domain cannot be deleted (409 DOMAIN_IN_USE).
	inUseRec := env.doJSON("admin", http.MethodDelete, fmt.Sprintf("/api/v1/network-domains/%s?revision=%d", dmz.ID, importRes.Revision), nil, http.StatusConflict, nil)
	if !strings.Contains(inUseRec.Body.String(), "DOMAIN_IN_USE") {
		t.Fatalf("expected DOMAIN_IN_USE, got %s", inUseRec.Body.String())
	}

	// Unbind node and delete domain cleanly.
	env.doJSON("operator", http.MethodPut, "/api/v1/nodes/"+createdNode.Node.ID+"/domains", map[string]any{
		"primary_domain_id": store.DefaultNetworkDomainID,
		"bindings":          []any{},
	}, http.StatusOK, nil)
	env.doJSON("admin", http.MethodDelete, fmt.Sprintf("/api/v1/network-domains/%s?revision=%d", dmz.ID, importRes.Revision), nil, http.StatusOK, nil)
}

func TestDomainScopedCoverageVerificationOverlappingCIDRs(t *testing.T) {
	env := newSteeringTestEnv(t)

	var domA, domB networkDomainView
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":  "plant-a",
		"name":  "厂区 A",
		"kind":  "vlan",
		"cidrs": []string{"192.0.2.0/24"},
	}, http.StatusCreated, &domA)
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":  "plant-b",
		"name":  "厂区 B",
		"kind":  "vlan",
		"cidrs": []string{"192.0.2.0/24"},
	}, http.StatusCreated, &domB)

	// Both domains have a distinct node claiming the SAME overlapping private IP 192.0.2.10!
	setupDomainPot := func(domainID, suffix string) (store.Node, store.PotInstance) {
		node := store.Node{
			Base:            store.NewBase(),
			Name:            "node-" + suffix,
			PrimaryDomainID: domainID,
			IP:              "192.0.2.10",
			AddressMode:     "custom",
			Status:          "online",
			Capabilities:    normalizeCapabilities([]string{"pot.http"}),
		}
		if err := env.db.Create(&node).Error; err != nil {
			t.Fatal(err)
		}
		pot := store.PotInstance{
			Base:          store.NewBase(),
			Name:          "pot-" + suffix,
			NodeID:        node.ID,
			ServiceCode:   "http",
			Port:          8080,
			Config:        []byte(`{"bind":"192.0.2.10"}`),
			DesiredStatus: "running",
		}
		if err := env.db.Create(&pot).Error; err != nil {
			t.Fatal(err)
		}
		client, sock := env.connectAgentSocket(node.ID, false)
		if err := env.api.agents.SendDetectionRules(node.ID); err != nil {
			t.Fatal(err)
		}
		r := client.rules
		rawRuleRes, _ := json.Marshal(gin.H{
			"operation": "rules", "ref_id": r.refID, "success": true,
			"revision": r.revision, "rule_count": r.count, "digest": r.digest,
		})
		env.api.agents.receive(client, AgentEnvelope{Type: "result", Payload: rawRuleRes})

		if err := env.api.agents.SendPotApply(node.ID); err != nil {
			t.Fatal(err)
		}
		lastEnv := sock.sent[len(sock.sent)-1]
		var cmd protocol.PotApply
		_ = json.Unmarshal(lastEnv.Payload, &cmd)
		rawPotRes, _ := json.Marshal(protocol.PotReceipt{
			Operation: "pot", NodeID: node.ID, Revision: cmd.Revision, RefID: lastEnv.ID, Success: true,
			Results: []protocol.PotResult{{PotID: pot.ID, Status: "running", Success: true}},
		})
		env.api.agents.receive(client, AgentEnvelope{Type: "result", Payload: rawPotRes})

		rawHB, _ := json.Marshal(gin.H{
			"healthy": true, "queued_events": 0, "rule_revision": r.revision, "rule_count": r.count,
			"pot_revision": cmd.Revision, "pot_ref_id": lastEnv.ID,
			"pots":     []potObservation{{ID: pot.ID, Status: "running"}},
			"delivery": protocol.DeliveryStatus{Rate: 1},
		})
		env.api.agents.receive(client, AgentEnvelope{Type: "heartbeat", Payload: rawHB})
		return node, pot
	}

	setupDomainPot(domA.ID, "a")
	setupDomainPot(domB.ID, "b")

	// Same scope name and overlapping IP 192.0.2.10 in Domain A and Domain B must NOT collide or report ambiguous!
	var scopeA, scopeB store.CoverageScope
	env.doJSON("admin", http.MethodPost, "/api/v1/operations/coverage-scopes", map[string]any{
		"name":              "核心段核查",
		"network_domain_id": domA.ID,
		"cidr":              "192.0.2.0/24",
		"addresses":         []string{"192.0.2.10"},
	}, http.StatusCreated, &scopeA)
	env.doJSON("admin", http.MethodPost, "/api/v1/operations/coverage-scopes", map[string]any{
		"name":              "核心段核查",
		"network_domain_id": domB.ID,
		"cidr":              "192.0.2.0/24",
		"addresses":         []string{"192.0.2.10"},
	}, http.StatusCreated, &scopeB)

	for _, sc := range []struct {
		id         string
		domainID   string
		domainName string
	}{
		{scopeA.ID, domA.ID, "厂区 A"},
		{scopeB.ID, domB.ID, "厂区 B"},
	} {
		var detail scopeDetail
		env.doJSON("admin", http.MethodGet, "/api/v1/operations/coverage-scopes/"+sc.id, nil, http.StatusOK, &detail)
		if detail.Scope.Confirmed != 1 || detail.Scope.NetworkDomainID != sc.domainID || detail.Scope.NetworkDomainName != sc.domainName {
			t.Fatalf("expected confirmed=1 in isolated domain %s, got %+v (items=%+v)", sc.domainName, detail.Scope, detail.Items)
		}
		if len(detail.Items) != 1 || detail.Items[0].Status != "confirmed" {
			t.Fatalf("expected address status=confirmed without cross-domain ambiguity, got %+v", detail.Items)
		}
	}

	var filtered struct {
		Items []scopeSummary `json:"items"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/operations/coverage-scopes?network_domain_id="+domA.ID, nil, http.StatusOK, &filtered)
	if len(filtered.Items) != 1 || filtered.Items[0].ID != scopeA.ID {
		t.Fatalf("domain filter failed on coverage-scopes: %+v", filtered.Items)
	}
}

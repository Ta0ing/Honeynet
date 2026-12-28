package httpapi

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/cryptoenv"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/datatypes"
)

func TestWave13EnvelopeEncryptionAndLegacyPlaintextCompatibility(t *testing.T) {
	env := newSteeringTestEnv(t)
	if err := env.db.AutoMigrate(&store.AlertChannel{}, &store.AlertDelivery{}, &store.BGPPeer{}, &store.AlertRule{}, &store.Alert{}); err != nil {
		t.Fatal(err)
	}
	dataKey, err := cryptoenv.DeriveKey([]byte("wave13-dedicated-kek-material"), cryptoenv.DomainDBSecrets)
	if err != nil {
		t.Fatal(err)
	}
	env.api.dataKey = dataKey
	env.api.dataKeySet = true
	env.api.alerts = alerting.NewDispatcher(env.db, "http://localhost")
	env.api.alerts.SetConfigDecryptor(env.api.decryptAlertChannelConfig)
	env.api.agents.decryptTractionConfig = env.api.decryptTractionConfigBytes

	// 1. AlertChannel secrets encrypted at rest, transparently decrypted for Test/delivery.
	var ch map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":    "enc-hook",
		"type":    "webhook",
		"enabled": true,
		"config": map[string]any{
			"url":     "https://hooks.example.invalid/alert",
			"secret":  "whsec-plain-secret-123",
			"headers": map[string]string{"Authorization": "Bearer hdr-token-456"},
		},
	}, http.StatusCreated, &ch)
	var storedCh store.AlertChannel
	if err := env.db.First(&storedCh, "id = ?", ch["id"]).Error; err != nil {
		t.Fatal(err)
	}
	rawCh := string(storedCh.Config)
	if strings.Contains(rawCh, "whsec-plain-secret-123") || strings.Contains(rawCh, "hdr-token-456") || !strings.Contains(rawCh, cryptoenv.Prefix) {
		t.Fatalf("AlertChannel.Config was not encrypted at rest: %s", rawCh)
	}
	decCh, err := env.api.decryptAlertChannelConfig(storedCh.Config)
	if err != nil || !strings.Contains(string(decCh), "whsec-plain-secret-123") || !strings.Contains(string(decCh), "hdr-token-456") {
		t.Fatalf("decryptAlertChannelConfig failed: %s err=%v", decCh, err)
	}
	// Corrupt ciphertext must fail closed in Dispatcher.Test (never transmitting enc:v1:...).
	corrupt := store.AlertChannel{
		Base:    store.NewBase(),
		Type:    "webhook",
		Enabled: true,
		Config:  datatypes.JSON(`{"url":"enc:v1:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4","secret":"s"}`),
	}
	if err := env.api.alerts.Test(t.Context(), corrupt); err == nil || !strings.Contains(err.Error(), "decryption failed") {
		t.Fatalf("expected fail-closed decrypt error, got %v", err)
	}

	// 2. TractionConnector secrets encrypted at rest + transparent decrypt for wire push and legacy plaintext rows.
	node := store.Node{Base: store.NewBase(), Name: "enc-node", IP: "192.0.2.50", Status: "online", Capabilities: normalizeCapabilities([]string{"pot.http"})}
	if err := env.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http", Name: "enc-web", Port: 18090, Config: []byte(`{"bind":"192.0.2.50"}`), DesiredStatus: "running"}
	if err := env.db.Create(&pot).Error; err != nil {
		t.Fatal(err)
	}
	var connView map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/traction/connectors", map[string]any{
		"name":                "enc-waf",
		"kind":                "openresty",
		"sync_mode":           "dual",
		"enabled":             true,
		"trusted_proxy_cidrs": []string{"198.51.100.50/32"},
		"require_signature":   true,
		"target_pot_id":       pot.ID,
		"config": map[string]any{
			"push_url":          "https://waf.example.invalid/hook",
			"inbound_secret":    "inbound-secret-plain-0123456789abcdef",
			"agent_hmac_secret": "agent-hmac-plain-0123456789abcdef",
		},
	}, http.StatusCreated, &connView)
	var storedConn store.TractionConnector
	if err := env.db.First(&storedConn, "id = ?", connView["id"]).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(storedConn.Config), "inbound-secret-plain") || strings.Contains(string(storedConn.Config), "agent-hmac-plain") || !strings.Contains(string(storedConn.Config), cryptoenv.Prefix) {
		t.Fatalf("TractionConnector.Config was not encrypted at rest: %s", storedConn.Config)
	}
	var wireTarget protocol.PotTarget
	injectWireTractionConfigWithDecrypt(env.db, pot, &wireTarget, env.api.agents.decryptTractionConfig)
	wireCfg, ok := protocol.DecodeTractionWireConfig(wireTarget.Config)
	if !ok || wireCfg.HMACSecret != "agent-hmac-plain-0123456789abcdef" {
		t.Fatalf("expected decrypted AgentHMACSecret on wire snapshot, got %+v", wireCfg)
	}
	// Legacy plaintext TractionConnector row still decrypts cleanly.
	legacySec, err := env.api.decodeTractionSecrets(datatypes.JSON(`{"inbound_secret":"legacy-plain-secret"}`))
	if err != nil || legacySec.InboundSecret != "legacy-plain-secret" {
		t.Fatalf("legacy TractionConnector decrypt = %+v err=%v", legacySec, err)
	}

	// 3. NetworkDevice secrets encrypted at rest + legacy plaintext passthrough.
	var devView map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/dark-ip/devices", map[string]any{
		"name":           "enc-router",
		"vendor":         "linux_pbr",
		"mode":           "l3_pbr",
		"enabled":        true,
		"connector_mode": "webhook",
		"config": map[string]any{
			"url":    "https://router.example.invalid/hook",
			"secret": "netdev-secret-plain-0123456789abcdef",
		},
	}, http.StatusCreated, &devView)
	var storedDev store.NetworkDevice
	if err := env.db.First(&storedDev, "id = ?", devView["id"]).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(storedDev.Config), "netdev-secret-plain") || !strings.Contains(string(storedDev.Config), cryptoenv.Prefix) {
		t.Fatalf("NetworkDevice.Config was not encrypted at rest: %s", storedDev.Config)
	}

	// 4. BGPPeer.MD5Password encrypted at rest + decrypted for speaker config + legacy plaintext passthrough.
	var peerView map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/bgp/peers", map[string]any{
		"name":          "enc-bgp",
		"enabled":       false,
		"peer_ip":       "192.0.2.254",
		"peer_port":     1179,
		"peer_asn":      64512,
		"local_asn":     64513,
		"router_id":     "192.0.2.1",
		"next_hop_mode": "self",
		"md5_password":  "bgp-md5-plain-key",
	}, http.StatusCreated, &peerView)
	var storedPeer store.BGPPeer
	if err := env.db.First(&storedPeer, "id = ?", peerView["id"]).Error; err != nil {
		t.Fatal(err)
	}
	if storedPeer.MD5Password == "bgp-md5-plain-key" || !cryptoenv.IsEncrypted(storedPeer.MD5Password) {
		t.Fatalf("BGPPeer.MD5Password was not encrypted at rest: %q", storedPeer.MD5Password)
	}
	parsedCfg, ok := env.api.parseStoredBGPPeerConfig(storedPeer)
	if !ok || parsedCfg.MD5Password != "bgp-md5-plain-key" {
		t.Fatalf("parseStoredBGPPeerConfig failed to decrypt MD5Password: ok=%v got=%q", ok, parsedCfg.MD5Password)
	}
	// Legacy plaintext MD5Password row stays readable.
	storedPeer.MD5Password = "legacy-md5"
	parsedLegacy, ok := env.api.parseStoredBGPPeerConfig(storedPeer)
	if !ok || parsedLegacy.MD5Password != "legacy-md5" {
		t.Fatalf("legacy plaintext BGP MD5Password failed: ok=%v got=%q", ok, parsedLegacy.MD5Password)
	}
}

func TestWave13DelegationTokenVersionAndOwnerRBAC(t *testing.T) {
	api, adminToken, opToken, _ := newServerWireTestEnv(t)
	api.cfg.AIMcpEnabled = true
	api.mcpLimiter = newMCPRateLimiter()
	console := api.consoleRouter()

	op2 := store.User{Base: store.NewBase(), Username: "op2", PasswordHash: "unused", Role: "operator", Enabled: true, TokenVersion: 1}
	if err := api.db.Create(&op2).Error; err != nil {
		t.Fatal(err)
	}
	op2Token, _, err := api.tokens.Issue(AuthUser{ID: op2.ID, Username: op2.Username, Role: op2.Role, TokenVersion: op2.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}

	st, resp1 := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/auth/delegation-tokens", map[string]any{"ttl_seconds": 600, "scopes": []string{scopeInvestigationRead}})
	if st != http.StatusCreated {
		t.Fatalf("op1 create token = %d %#v", st, resp1)
	}
	op1DelegTok := resp1["data"].(map[string]any)["token"].(string)
	op1DelegID := resp1["data"].(map[string]any)["id"].(string)

	st, resp2 := doAuthedJSON(t, console, op2Token, http.MethodPost, "/api/v1/auth/delegation-tokens", map[string]any{"ttl_seconds": 600, "scopes": []string{scopeInvestigationRead}})
	if st != http.StatusCreated {
		t.Fatalf("op2 create token = %d %#v", st, resp2)
	}
	op2DelegID := resp2["data"].(map[string]any)["id"].(string)

	// Operator sees only own token; admin sees both.
	st, opList := doAuthedJSON(t, console, opToken, http.MethodGet, "/api/v1/auth/delegation-tokens", nil)
	if st != http.StatusOK || len(opList["data"].([]any)) != 1 {
		t.Fatalf("operator should list only own token: status=%d resp=%#v", st, opList)
	}
	st, admList := doAuthedJSON(t, console, adminToken, http.MethodGet, "/api/v1/auth/delegation-tokens", nil)
	if st != http.StatusOK || len(admList["data"].([]any)) != 2 {
		t.Fatalf("admin should list all tokens: status=%d resp=%#v", st, admList)
	}

	// Operator cannot revoke another operator's token (403).
	st, _ = doAuthedJSON(t, console, opToken, http.MethodDelete, "/api/v1/auth/delegation-tokens/"+op2DelegID, nil)
	if st != http.StatusForbidden {
		t.Fatalf("cross-operator revoke = %d, want 403", st)
	}
	// Admin can revoke any operator's token.
	st, _ = doAuthedJSON(t, console, adminToken, http.MethodDelete, "/api/v1/auth/delegation-tokens/"+op2DelegID, nil)
	if st != http.StatusOK {
		t.Fatalf("admin revoke = %d, want 200", st)
	}

	// TokenVersion bump revokes delegation token in authenticateMCP.
	var stored store.DelegationToken
	if err := api.db.First(&stored, "id = ?", op1DelegID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.UserTokenVersion != 1 {
		t.Fatalf("stored UserTokenVersion = %d, want 1", stored.UserTokenVersion)
	}
	st, _ = doAuthedJSON(t, console, op1DelegTok, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if st != http.StatusOK {
		t.Fatalf("active delegation token ping = %d, want 200", st)
	}
	if err := api.db.Model(&store.User{}).Where("id = ?", stored.UserID).Update("token_version", 2).Error; err != nil {
		t.Fatal(err)
	}
	st, revoked := doAuthedJSON(t, console, op1DelegTok, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"})
	if st != http.StatusUnauthorized || revoked["code"] != "TOKEN_REVOKED" {
		t.Fatalf("delegation token after TokenVersion bump = %d %#v, want 401 TOKEN_REVOKED", st, revoked)
	}
}

func TestWave13LoginLockoutKeyedByUsernameAndIP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := authTestDB(t)
	pw := "CorrectHorseBatteryStaple!"
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	admin := store.User{Base: store.NewBase(), Username: "admin-dos-test", Role: "admin", Enabled: true, PasswordHash: string(hash), TokenVersion: 1}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	api := &API{db: db, hub: NewHub(), loginLimiter: newLoginAttemptLimiter(), authAuditLimiter: newAuthAuditRateLimiter(), tokens: NewTokenManager("jwt-secret", time.Hour).WithUserStore(db)}
	api.cfg.CORSOrigins = []string{"http://localhost"}
	router := api.consoleRouter()

	postLogin := func(ip, username, password string) int {
		body, _ := json.Marshal(map[string]string{"username": username, "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(string(body)))
		req.RemoteAddr = ip + ":44444"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	// Attacker IP hits threshold on real username -> locked out at accountFailureLimit.
	for i := 1; i < accountFailureLimit; i++ {
		if code := postLogin("203.0.113.99", admin.Username, "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d got %d, want 401", i, code)
		}
	}
	if code := postLogin("203.0.113.99", admin.Username, "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("attacker attempt %d got %d, want 429", accountFailureLimit, code)
	}

	// Unknown username from a different IP locks at the EXACT same threshold (no enumeration).
	for i := 1; i < accountFailureLimit; i++ {
		if code := postLogin("203.0.113.100", "no-such-user", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("unknown attempt %d got %d, want 401", i, code)
		}
	}
	if code := postLogin("203.0.113.100", "no-such-user", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("unknown attempt %d got %d, want 429", accountFailureLimit, code)
	}

	// Legitimate admin from a clean IP is NOT globally locked out!
	if code := postLogin("198.51.100.10", admin.Username, pw); code != http.StatusOK {
		t.Fatalf("legitimate admin from clean IP was globally locked out: got %d, want 200", code)
	}
}

func TestWave13CheckWebSocketOriginExactMatch(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string
		tls    bool
		want   bool
	}{
		{"empty allowed", "", "console.example", false, true},
		{"exact match", "http://localhost:8080", "localhost:8080", false, true},
		{"case insensitive host", "https://CONSOLE.EXAMPLE", "console.example", true, true},
		{"default https port", "https://console.example:443", "console.example", true, true},
		{"tls proxy https on plain backend", "https://console.example", "console.example", false, true},
		{"substring prefix bypass blocked", "https://evil.example?r=localhost:8080", "localhost:8080", false, false},
		{"subdomain suffix bypass blocked", "https://localhost:8080.evil.example", "localhost:8080", false, false},
		{"port mismatch blocked", "https://console.example:8443", "console.example", true, false},
		{"scheme downgrade on TLS blocked", "http://console.example", "console.example", true, false},
		{"userinfo rejected", "https://console.example@evil.example", "console.example", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/api/v1/ws", nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if got := checkWebSocketOrigin(r); got != tc.want {
				t.Fatalf("checkWebSocketOrigin(origin=%q host=%q tls=%v) = %v, want %v", tc.origin, tc.host, tc.tls, got, tc.want)
			}
		})
	}
}

func TestWave13WAFFailClosedEmptyProxyAndReplayGuard(t *testing.T) {
	env := newSteeringTestEnv(t)
	if isIPInProxyList("198.51.100.1", nil) || isIPInProxyList("198.51.100.1", []string{}) {
		t.Fatal("isIPInProxyList must fail closed when TrustedProxyCIDRs is empty")
	}

	// Connector with empty TrustedProxyCIDRs rejects /trigger fail-closed.
	emptyConn := store.TractionConnector{
		Base:              store.NewBase(),
		Name:              "empty-proxy",
		DomainID:          store.DefaultNetworkDomainID,
		Kind:              "openresty",
		SyncMode:          "pull",
		Enabled:           true,
		TrustedProxyCIDRs: datatypes.JSON(`[]`),
		Config:            datatypes.JSON(`{"inbound_secret":"0123456789abcdef0123456789abcdef"}`),
		Revision:          1,
	}
	if err := env.db.Create(&emptyConn).Error; err != nil {
		t.Fatal(err)
	}
	reqEmpty := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/waf/"+emptyConn.ID+"/trigger", strings.NewReader(`{}`))
	reqEmpty.RemoteAddr = "198.51.100.10:1234"
	recEmpty := httptest.NewRecorder()
	env.console.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusForbidden {
		t.Fatalf("empty TrustedProxyCIDRs trigger = %d, want 403", recEmpty.Code)
	}

	// Valid connector rejects replayed Idempotency-Key within active window.
	secret := "0123456789abcdef0123456789abcdef"
	conn := store.TractionConnector{
		Base:              store.NewBase(),
		Name:              "replay-waf",
		DomainID:          store.DefaultNetworkDomainID,
		Kind:              "openresty",
		SyncMode:          "pull",
		Enabled:           true,
		TrustedProxyCIDRs: datatypes.JSON(`["198.51.100.10/32"]`),
		TargetUpstream:    "192.0.2.30:18080",
		Config:            datatypes.JSON(`{"inbound_secret":"` + secret + `"}`),
		Revision:          1,
	}
	if err := env.db.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"attacker_ip": "203.0.113.55", "attack_type": "sqli", "ttl_seconds": 600})
	idem := uuid.NewString()
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := steering.SignWebhookNotice(secret, ts, idem, raw)
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/waf/"+conn.ID+"/trigger", strings.NewReader(string(raw)))
		req.RemoteAddr = "198.51.100.10:5555"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idem)
		req.Header.Set("X-Honeynet-Timestamp", ts)
		req.Header.Set("X-Honeynet-Signature", sig)
		rec := httptest.NewRecorder()
		env.console.ServeHTTP(rec, req)
		return rec
	}
	if rec := send(); rec.Code != http.StatusCreated {
		t.Fatalf("first trigger = %d %s, want 201", rec.Code, rec.Body.String())
	}
	if rec := send(); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "REPLAYED_EVENT_ID") {
		t.Fatalf("replayed trigger = %d %s, want 409 REPLAYED_EVENT_ID", rec.Code, rec.Body.String())
	}
}

func TestWave13EdgeRoutesCapsAndIntelExportAudit(t *testing.T) {
	api, adminToken, opToken, _ := newServerWireTestEnv(t)
	if err := api.db.AutoMigrate(&store.NetworkDomain{}, &store.AttackEvent{}, &store.DarkIPLease{}, &store.TractionConnector{}, &store.BGPPeer{}, &store.ResponseLease{}, &store.IOC{}); err != nil {
		t.Fatal(err)
	}
	console := api.consoleRouter()

	edgeNode := store.Node{Base: store.NewBase(), Name: "edge-cap", Status: "online", IP: "192.0.2.30", PrimaryDomainID: store.DefaultNetworkDomainID}
	sbxNode := store.Node{Base: store.NewBase(), Name: "sbx-cap", Status: "online", IP: "192.0.2.31", PrimaryDomainID: store.DefaultNetworkDomainID}
	_ = api.db.Create(&edgeNode).Error
	_ = api.db.Create(&sbxNode).Error

	// Reject > maxEdgeTunnels.
	many := make([]map[string]any, maxEdgeTunnels+1)
	for i := range many {
		many[i] = map[string]any{"listen_mode": "port_bind", "listen_port": 10000 + i, "sandbox_node_id": sbxNode.ID, "target_pot_id": "missing", "target_port": 80}
	}
	st, resp := doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/nodes/"+edgeNode.ID+"/edge-routes", map[string]any{"tunnels": many})
	if st != http.StatusBadRequest || resp["code"] != "TOO_MANY_TUNNELS" {
		t.Fatalf("oversized edge-routes = %d %#v, want 400 TOO_MANY_TUNNELS", st, resp)
	}

	// Reject nonexistent target_pot_id.
	st, resp = doAuthedJSON(t, console, opToken, http.MethodPost, "/api/v1/nodes/"+edgeNode.ID+"/edge-routes", map[string]any{
		"tunnels": []map[string]any{{"listen_mode": "port_bind", "listen_port": 2222, "sandbox_node_id": sbxNode.ID, "target_pot_id": "does-not-exist", "target_port": 22}},
	})
	if st != http.StatusBadRequest || resp["code"] != "TARGET_POT_NOT_FOUND" {
		t.Fatalf("missing pot edge-routes = %d %#v, want 400 TARGET_POT_NOT_FOUND", st, resp)
	}

	// edgeNodeHasRouteToSandbox enforces exact sandbox route authorization.
	if edgeNodeHasRouteToSandbox(datatypes.JSON(`{"_edge_routes":[{"sandbox_node_id":"sbx-1"}]}`), "sbx-2") {
		t.Fatal("unauthorized sandbox matched edge route")
	}
	if !edgeNodeHasRouteToSandbox(datatypes.JSON(`{"_edge_routes":[{"sandbox_node_id":"sbx-1"}]}`), "sbx-1") {
		t.Fatal("authorized sandbox did not match edge route")
	}

	// Intel EDL and STIX exports emit EXPORT audit log entries.
	for _, path := range []string{"/api/v1/intel/export/edl", "/api/v1/intel/export/stix"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		rec := httptest.NewRecorder()
		console.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var n int64
		if err := api.db.Model(&store.AuditLog{}).Where("action = ? AND object = ?", "EXPORT", path).Count(&n).Error; err != nil || n != 1 {
			t.Fatalf("expected 1 EXPORT audit for %s, got %d err=%v", path, n, err)
		}
	}
}

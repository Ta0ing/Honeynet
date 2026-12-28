package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/threatintel"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestThreatIntelligenceStatusAndInvalidQuery(t *testing.T) {
	db := testHTTPDB(t)
	api := &API{cfg: config.Config{}, db: db, threatIntel: mustThreatIntelManager(t, threatintel.Config{})}
	router := testAuthedRouter(t, api)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/intel/database/status", nil)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"enabled":false`) {
		t.Fatalf("status response = %d %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/intel/database/query?ip=not-an-ip", nil)
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "INVALID_IP") {
		t.Fatalf("query response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestThreatIntelligenceEnrichmentPreservesExistingEventTags(t *testing.T) {
	manager := mustThreatIntelManager(t, threatintel.Config{})
	api := &API{threatIntel: manager}
	event := store.AttackEvent{EventID: "00000000-0000-4000-8000-000000000099", SrcIP: "203.0.113.8", Timestamp: time.Now(), Tags: datatypes.JSON(`["existing"]`)}
	views := api.enrichEventThreatIntelligence([]attackEventView{{AttackEvent: event}})
	var tags []string
	if err := json.Unmarshal(views[0].Tags, &tags); err != nil || len(tags) != 1 || tags[0] != "existing" {
		t.Fatalf("event tags changed without a loaded database: %#v, %v", tags, err)
	}
}

func TestThreatIntelEDLAndSTIXExportsEnforceProtectedIPFailClosedExclusion(t *testing.T) {
	api, _ := newAuthedConsoleTestEnv(t)
	router := api.consoleRouter()

	viewer := store.User{Base: store.NewBase(), Username: "soc-viewer", PasswordHash: "unused", Role: "viewer", Enabled: true, TokenVersion: 1}
	if err := api.db.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	viewerToken, _, err := api.tokens.Issue(AuthUser{ID: viewer.ID, Username: viewer.Username, Role: viewer.Role, TokenVersion: viewer.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated request MUST be rejected.
	unauthRec := httptest.NewRecorder()
	router.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/edl", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauthRec.Code)
	}

	// Seed two NetworkDomains with protected_addrs and known_active_addrs.
	domASlug := "prod-dmz"
	domA := store.NetworkDomain{
		Base:             store.NewBase(),
		Slug:             domASlug,
		SlugKey:          &domASlug,
		Name:             "Prod DMZ",
		Kind:             "vlan",
		CIDRs:            datatypes.JSON(`["10.20.0.0/16"]`),
		ProtectedAddrs:   datatypes.JSON(`["10.20.1.0/24", "2001:db8:cafe::/48"]`),
		KnownActiveAddrs: datatypes.JSON(`["198.51.100.77"]`),
		RelayMeta:        datatypes.JSON(`{"nat_egress_ips":["198.51.100.88"]}`),
		Revision:         1,
	}
	domBSlug := "corp-lan"
	domB := store.NetworkDomain{
		Base:             store.NewBase(),
		Slug:             domBSlug,
		SlugKey:          &domBSlug,
		Name:             "Corp LAN",
		Kind:             "vlan",
		CIDRs:            datatypes.JSON(`["172.20.0.0/16"]`),
		ProtectedAddrs:   datatypes.JSON(`["198.51.100.99"]`),
		KnownActiveAddrs: datatypes.JSON(`["203.0.113.77"]`),
		RelayMeta:        datatypes.JSON(`{}`),
		Revision:         1,
	}
	if err := api.db.Create(&domA).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&domB).Error; err != nil {
		t.Fatal(err)
	}

	// Seed a registered Node (with IP, PublicIP, PrivateIPs, Interfaces) and a BGPPeer.
	node := store.Node{
		Base:            store.NewBase(),
		Name:            "dmz-sensor-01",
		Status:          "online",
		PrimaryDomainID: domA.ID,
		IP:              "198.51.100.10",
		PublicIP:        "203.0.113.10",
		PrivateIPs:      datatypes.JSON(`["172.16.9.10"]`),
		PublicIPs:       datatypes.JSON(`["203.0.113.11"]`),
		Interfaces:      datatypes.JSON(`[{"name":"eth0","ipv4_cidrs":["192.0.2.55/24"],"ipv6_cidrs":["2001:db8:feed::55/64"]}]`),
	}
	bgpPeer := store.BGPPeer{
		Base:        store.NewBase(),
		Name:        "core-rtr-01",
		DomainID:    domB.ID,
		Enabled:     true,
		PeerIP:      "198.51.100.254",
		RouterID:    "198.51.100.253",
		PeerASN:     65001,
		LocalASN:    65002,
		Communities: datatypes.JSON(`[]`),
	}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&bgpPeer).Error; err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	malwareSHA := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	ja3Hash := "e7d705a3286e19ea42f587b344ee6865"
	hasshHash := "ec7378c1a92f5a8dde7e8b7a1ddf33d1"

	insertEvent := func(srcIP, service, eventType string, ts time.Time, tags []string, hits []detection.Hit, payload map[string]any) {
		t.Helper()
		rawTags, _ := json.Marshal(tags)
		rawHits, _ := json.Marshal(hits)
		rawPayload, _ := json.Marshal(payload)
		ev := store.AttackEvent{
			EventID:    uuid.NewString(),
			NodeID:     node.ID,
			Service:    service,
			EventType:  eventType,
			Timestamp:  ts,
			SrcIP:      srcIP,
			SrcPort:    44123,
			DstIP:      "192.0.2.100",
			DstPort:    22,
			Payload:    datatypes.JSON(rawPayload),
			Tags:       datatypes.JSON(rawTags),
			Detections: datatypes.JSON(rawHits),
			CreatedAt:  ts,
		}
		if err := api.db.Create(&ev).Error; err != nil {
			t.Fatal(err)
		}
	}

	// 1. Confirmed external IPv4 attacker (canary-pivot + artifact + C2 URL + protected URL + HASSH client_fp)
	insertEvent("198.51.100.42", "ssh", "ssh.upload", now.Add(-2*time.Hour),
		[]string{protocol.TagCanaryPivot},
		[]detection.Hit{{RuleKey: "custom:ssh-drop", Name: "SSH Dropper", Severity: "critical", Stage: "server", MITRETechniques: []string{"T1078"}}},
		map[string]any{
			"client_fp": map[string]any{"kind": "hassh", "hash": hasshHash, "raw": "curve25519-sha256;aes128-ctr;hmac-sha2-256;none"},
			"artifacts": []map[string]any{
				{"kind": "file", "name": "implant.elf", "sha256": malwareSHA, "size": 4096, "urls": []string{
					"http://203.0.113.200:8080/stage2.elf",
					"http://10.20.1.9/internal-protected-never-export",
					"http://127.0.0.1/local-never-export",
				}},
			},
		},
	)
	insertEvent("198.51.100.42", "https", "web.request", now.Add(-time.Hour),
		[]string{protocol.TagWAFTraction},
		nil,
		map[string]any{
			"client_fp": map[string]any{"kind": "ja3", "hash": ja3Hash, "raw": "771,4865-4866-4867,0-23-65281,29-23-24,0"},
		},
	)

	// 2. Confirmed external IPv6 attacker (darkip-migration)
	insertEvent("2001:db8:dead::beef", "darkip", protocol.DarkIPCatchAllEventType, now.Add(-30*time.Minute),
		[]string{protocol.TagDarkIPMigration}, nil, map[string]any{"protocol": "udp"},
	)

	// 3. Low-confidence single ambient scan (must NOT appear in EDL or STIX IP indicators)
	insertEvent("203.0.113.199", "http", "web.request", now.Add(-20*time.Minute),
		nil, []detection.Hit{{RuleKey: "low", Name: "Info", Severity: "low", Stage: "server"}}, map[string]any{"path": "/robots.txt"},
	)

	// 4. Stale attacker outside ?hours=24 window
	insertEvent("203.0.113.150", "ssh", "ssh.credential", now.Add(-72*time.Hour),
		[]string{protocol.TagCanaryPivot}, nil, map[string]any{},
	)

	// 5. Internal Dark-IP conflict yield event & alert (must NEVER be exported as attacker!)
	insertEvent("203.0.113.180", "darkip", protocol.DarkIPConflictEvent, now.Add(-10*time.Minute),
		[]string{protocol.TagDarkIPMigration}, nil, map[string]any{},
	)
	if err := api.db.Create(&store.Alert{
		Base: store.NewBase(), Fingerprint: uuid.NewString(), Title: "空闲 IP 冲突自动让位：203.0.113.181",
		Level: "high", Status: "new", SourceIP: "203.0.113.181", NodeID: node.ID, Service: "darkip",
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 6. CRITICAL SAFETY INVARIANT: Simulate forged/accidental critical canary-pivot events from EVERY protected/infrastructure/bogon category!
	protectedOrSpecialIPs := []string{
		"10.20.1.45",         // domA protected_addrs CIDR
		"::ffff:10.20.1.45",  // IPv4-mapped IPv6 bypass attempt against domA protected CIDR!
		"2001:db8:cafe:1::9", // domA IPv6 protected_addrs CIDR
		"198.51.100.77",      // domA known_active_addrs
		"198.51.100.88",      // domA relay_meta nat_egress_ips
		"198.51.100.99",      // domB protected_addrs (must STILL be excluded even when filtering ?network_domain_id=domA!)
		"203.0.113.77",       // domB known_active_addrs
		"198.51.100.10",      // registered Node.IP
		"203.0.113.10",       // registered Node.PublicIP
		"172.16.9.10",        // registered Node.PrivateIPs
		"203.0.113.11",       // registered Node.PublicIPs
		"192.0.2.55",         // registered Node.Interfaces IPv4
		"2001:db8:feed::55",  // registered Node.Interfaces IPv6
		"198.51.100.254",     // BGPPeer.PeerIP
		"198.51.100.253",     // BGPPeer.RouterID
		"127.0.0.1",          // IPv4 loopback
		"::1",                // IPv6 loopback
		"::ffff:127.0.0.1",   // IPv4-mapped loopback
		"0.0.0.0",            // IPv4 unspecified
		"::",                 // IPv6 unspecified
		"224.0.0.1",          // IPv4 multicast
		"ff02::1",            // IPv6 multicast
		"169.254.10.20",      // IPv4 link-local
		"fe80::1234",         // IPv6 link-local
	}
	for _, forbiddenIP := range protectedOrSpecialIPs {
		insertEvent(forbiddenIP, "ssh", "ssh.credential", now.Add(-15*time.Minute),
			[]string{protocol.TagCanaryPivot},
			[]detection.Hit{{RuleKey: "crit", Name: "Crit", Severity: "critical", Stage: "server"}},
			map[string]any{
				"artifacts": []map[string]any{
					{"kind": "file", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
				},
			},
		)
	}

	// Query EDL as viewer with ?hours=24&network_domain_id=<domA.ID>
	edlReq := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/edl?hours=24&network_domain_id="+domA.ID, nil)
	edlReq.Header.Set("Authorization", "Bearer "+viewerToken)
	edlRec := httptest.NewRecorder()
	router.ServeHTTP(edlRec, edlReq)
	if edlRec.Code != http.StatusOK {
		t.Fatalf("EDL status=%d body=%s", edlRec.Code, edlRec.Body.String())
	}
	if ct := edlRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("unexpected EDL Content-Type: %q", ct)
	}
	lines := strings.Fields(edlRec.Body.String())
	wantEDL := []string{"198.51.100.42", "2001:db8:dead::beef"}
	if !slices.Equal(lines, wantEDL) {
		t.Fatalf("EDL lines = %#v, want %#v", lines, wantEDL)
	}

	// Verify ?min_events=2 narrows EDL to 198.51.100.42 (which had 2 qualifying events)
	edlMinReq := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/edl?hours=24&min_events=2", nil)
	edlMinReq.Header.Set("Authorization", "Bearer "+viewerToken)
	edlMinRec := httptest.NewRecorder()
	router.ServeHTTP(edlMinRec, edlMinReq)
	if edlMinRec.Code != http.StatusOK || strings.TrimSpace(edlMinRec.Body.String()) != "198.51.100.42" {
		t.Fatalf("EDL min_events=2 = %d %q", edlMinRec.Code, edlMinRec.Body.String())
	}

	// Query STIX 2.1 bundle as viewer
	stixReq := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/stix?hours=24", nil)
	stixReq.Header.Set("Authorization", "Bearer "+viewerToken)
	stixRec := httptest.NewRecorder()
	router.ServeHTTP(stixRec, stixReq)
	if stixRec.Code != http.StatusOK {
		t.Fatalf("STIX status=%d body=%s", stixRec.Code, stixRec.Body.String())
	}
	if ct := stixRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/stix+json") {
		t.Fatalf("unexpected STIX Content-Type: %q", ct)
	}

	rawSTIX := stixRec.Body.String()
	for _, forbidden := range []string{
		"10.20.1.45", "10.20.1.9", "198.51.100.77", "198.51.100.88", "198.51.100.99",
		"203.0.113.77", "198.51.100.10", "203.0.113.10", "172.16.9.10", "192.0.2.55",
		"198.51.100.254", "198.51.100.253", "127.0.0.1", "203.0.113.199", "203.0.113.180", "203.0.113.181",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		if strings.Contains(rawSTIX, forbidden) {
			t.Fatalf("STIX bundle leaked protected/excluded indicator %q:\n%s", forbidden, rawSTIX)
		}
	}

	var bundle struct {
		Type    string           `json:"type"`
		ID      string           `json:"id"`
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(stixRec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode STIX bundle: %v", err)
	}
	if bundle.Type != "bundle" || !strings.HasPrefix(bundle.ID, "bundle--") {
		t.Fatalf("invalid STIX bundle header: type=%q id=%q", bundle.Type, bundle.ID)
	}

	patterns := make([]string, 0, len(bundle.Objects))
	hasIdentity := false
	hasJA3Meta := false
	hasHASSHMeta := false
	for _, obj := range bundle.Objects {
		if obj["spec_version"] != "2.1" {
			t.Fatalf("STIX object missing spec_version 2.1: %#v", obj)
		}
		switch obj["type"] {
		case "identity":
			if obj["name"] == "Honeynet Deception Sensor" {
				hasIdentity = true
			}
		case "indicator":
			p, _ := obj["pattern"].(string)
			patterns = append(patterns, p)
			if fpMeta, ok := obj["x_honeynet_client_fp"].(map[string]any); ok {
				if fpMeta["kind"] == "ja3" && fpMeta["hash"] == ja3Hash {
					hasJA3Meta = true
				}
				if fpMeta["kind"] == "hassh" && fpMeta["hash"] == hasshHash {
					hasHASSHMeta = true
				}
			}
		}
	}
	if !hasIdentity || !hasJA3Meta || !hasHASSHMeta {
		t.Fatalf("missing STIX identity or client_fp metadata: identity=%v ja3=%v hassh=%v", hasIdentity, hasJA3Meta, hasHASSHMeta)
	}
	requiredPatterns := []string{
		"[ipv4-addr:value = '198.51.100.42']",
		"[ipv6-addr:value = '2001:db8:dead::beef']",
		"[file:hashes.'SHA-256' = '" + malwareSHA + "']",
		"[url:value = 'http://203.0.113.200:8080/stage2.elf']",
	}
	for _, reqPat := range requiredPatterns {
		if !slices.Contains(patterns, reqPat) {
			t.Fatalf("missing expected STIX indicator pattern %q in %#v", reqPat, patterns)
		}
	}

	// Deterministic ID check across repeated STIX export calls
	stixRec2 := httptest.NewRecorder()
	stixReq2 := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/stix?hours=24", nil)
	stixReq2.Header.Set("Authorization", "Bearer "+viewerToken)
	router.ServeHTTP(stixRec2, stixReq2)
	var bundle2 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(stixRec2.Body.Bytes(), &bundle2)
	if bundle2.ID != bundle.ID {
		t.Fatalf("expected deterministic STIX bundle ID, got %q vs %q", bundle.ID, bundle2.ID)
	}

	// Fail-Closed DB failure check: if guardrail table read fails, EDL & STIX MUST return 503 and NEVER emit unfiltered IPs!
	cbName := "test:fail_guardrail_read"
	if err := api.db.Callback().Query().Before("gorm:query").Register(cbName, func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "bgp_peers" {
			tx.AddError(errors.New("simulated guardrail storage outage"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = api.db.Callback().Query().Remove(cbName) }()

	for _, path := range []string{"/api/v1/intel/export/edl", "/api/v1/intel/export/stix"} {
		failReq := httptest.NewRequest(http.MethodGet, path, nil)
		failReq.Header.Set("Authorization", "Bearer "+viewerToken)
		failRec := httptest.NewRecorder()
		router.ServeHTTP(failRec, failReq)
		if failRec.Code != http.StatusServiceUnavailable || strings.Contains(failRec.Body.String(), "198.51.100.42") {
			t.Fatalf("%s did not fail closed on guardrail DB error: code=%d body=%s", path, failRec.Code, failRec.Body.String())
		}
	}
}

type intelClickHouseStub struct {
	analytics.Store
	items []analytics.Event
}

func (s *intelClickHouseStub) List(_ context.Context, _ analytics.EventFilter) (analytics.EventPage, error) {
	return analytics.EventPage{Items: s.items, Total: uint64(len(s.items))}, nil
}

func TestThreatIntelExportsWithAnalyticsStoreBackend(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	now := time.Now().UTC()

	// Protect 10.55.0.0/16 in default domain
	if err := api.db.Model(&store.NetworkDomain{}).Where("id = ?", store.DefaultNetworkDomainID).
		Update("protected_addrs", datatypes.JSON(`["10.55.0.0/16"]`)).Error; err != nil {
		t.Fatal(err)
	}

	evAllowed := store.AttackEvent{
		EventID: uuid.NewString(), Service: "ssh", EventType: "ssh.credential", Timestamp: now,
		SrcIP: "198.51.100.210", Tags: datatypes.JSON(`["canary-pivot"]`), Payload: datatypes.JSON(`{}`), Detections: datatypes.JSON(`[]`),
	}
	evProtected := store.AttackEvent{
		EventID: uuid.NewString(), Service: "ssh", EventType: "ssh.credential", Timestamp: now,
		SrcIP: "10.55.1.20", Tags: datatypes.JSON(`["canary-pivot"]`), Payload: datatypes.JSON(`{}`), Detections: datatypes.JSON(`[]`),
	}
	api.analytics = &intelClickHouseStub{
		items: []analytics.Event{analytics.FromAttackEvent(evAllowed), analytics.FromAttackEvent(evProtected)},
	}
	router := api.consoleRouter()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/edl?format=cidr", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "198.51.100.210/32" {
		t.Fatalf("unexpected ClickHouse-backed EDL output: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func mustThreatIntelManager(t *testing.T, cfg threatintel.Config) *threatintel.Manager {
	t.Helper()
	if cfg.DatabasePath == "" {
		cfg.DatabasePath = filepath.Join(t.TempDir(), "threat-intelligence.db")
	}
	manager, err := threatintel.NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func testHTTPDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&store.User{}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func testAuthedRouter(t *testing.T, api *API) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	user := store.User{Base: store.NewBase(), Username: "admin", PasswordHash: "unused", Role: "admin", Enabled: true, TokenVersion: 1}
	if err := api.db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	api.tokens = NewTokenManager("a-test-secret-that-is-long-enough", time.Minute).WithUserStore(api.db)
	token, _, err := api.tokens.Issue(AuthUser{ID: user.ID, Username: user.Username, Role: user.Role, TokenVersion: user.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Request.Header.Set("Authorization", "Bearer "+token) })
	group := router.Group("/api/v1")
	group.Use(api.tokens.Middleware())
	group.GET("/intel/database/status", api.threatIntelStatus)
	group.GET("/intel/database/query", api.queryThreatIntel)
	return router
}

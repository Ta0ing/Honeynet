package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const scopesPath = "/operations/coverage-scopes"

type scopeDetail struct {
	Scope     scopeSummary
	Items     []scopeAddress
	Total     int
	Listeners scopeListeners
}

func scopeRouter(api *API, user *AuthUser) *gin.Engine {
	router := gin.New()
	api.coverageScopeRoutes(router.Group("", func(c *gin.Context) { c.Set(userContextKey, *user) }, api.audit()))
	return router
}

func TestCoverageScopes(t *testing.T) {
	api, _ := newIngestTestAPI(t, nil)
	var traces bytes.Buffer
	api.db = api.db.Session(&gorm.Session{Logger: logger.New(log.New(&traces, "", 0), logger.Config{LogLevel: logger.Warn})})
	pool, err := api.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// Serialize writes in the SQLite fixture. The same API race also runs
	// against MySQL with independent database connections.
	pool.SetMaxOpenConns(1)
	checkCoverageScopes(t, api)
	if strings.Contains(traces.String(), "2001:db8") {
		t.Fatal("IP inventory leaked to SQL error logs")
	}
}

// Called from the Linux MySQL rehearsal as well as the SQLite suite.
func checkCoverageScopes(t *testing.T, api *API) {
	t.Helper()
	db := api.db
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.AutoMigrate(&store.CoverageScope{}, &store.AuditLog{}, &store.Node{}, &store.PotInstance{}, &store.DetectionRule{}))
	user := AuthUser{ID: store.NewBase().ID, Role: "admin"}
	router := scopeRouter(api, &user)
	name := "inventory-" + user.ID
	body := fmt.Sprintf(`{"name":%q,"cidr":"2001:db8:1::/64","vlan":100,"addresses":["2001:db8:1::2","2001:db8:1::01","2001:db8:1::1"]}`, name)
	var scope store.CoverageScope
	operationsRequest(t, router, "POST", scopesPath, body, 201, &scope)
	if scope.ID == "" || scope.Revision != 1 || scope.VLAN == nil || *scope.VLAN != 100 {
		t.Fatalf("invalid scope: %+v", scope)
	}
	path := scopesPath + "/" + scope.ID
	operationsRequest(t, router, "POST", scopesPath, strings.Replace(body, "inventory-", "Inventory-", 1), 409, nil)
	var detail scopeDetail
	read := func(query string) string {
		detail = scopeDetail{}
		return operationsRequest(t, router, "GET", path+query, "", 200, &detail)
	}
	read("?page=2&page_size=1")
	if detail.Total != 2 || len(detail.Items) != 1 || detail.Items[0].IP.String() != "2001:db8:1::2" || len(detail.Scope.Addresses) != 2 {
		t.Fatalf("lost or duplicated IPv6 addresses: %+v", detail)
	}
	update := strings.Replace(body, `"vlan":100`, `"revision":1`, 1)
	for _, role := range []string{"viewer", "operator"} {
		user.Role = role
		if strings.Contains(read("?page_size=1"), "2001:db8:1::2") {
			t.Fatal("read-only account received an off-page address")
		}
		operationsRequest(t, router, "GET", scopesPath, "", 200, nil)
		operationsRequest(t, router, "POST", scopesPath, body, 403, nil)
		operationsRequest(t, router, "PUT", path, update, 403, nil)
		operationsRequest(t, router, "DELETE", path+"?revision=1", "", 403, nil)
	}
	user.Role = "admin"
	operationsRequest(t, router, "PUT", path, body, 400, nil)
	start, results := make(chan struct{}), make(chan int, 2)
	for range 2 {
		go func() {
			request := httptest.NewRequest("PUT", path, strings.NewReader(update))
			rec := httptest.NewRecorder()
			<-start
			router.ServeHTTP(rec, request)
			results <- rec.Code
		}()
	}
	close(start)
	if x, y := <-results, <-results; min(x, y) != 200 || max(x, y) != 409 {
		t.Fatalf("concurrent writes to one revision: %d, %d", x, y)
	}
	operationsRequest(t, router, "DELETE", path+"?revision=1", "", 409, nil)
	read("")
	if detail.Scope.Revision != 2 || detail.Scope.VLAN != nil {
		t.Fatal("VLAN removal or revision increment failed")
	}
	// Use a real current-session command receipt and heartbeat.
	node := store.Node{Base: store.NewBase(), Name: "ipv6", IP: "2001:db8:1::1", AddressMode: "custom", Capabilities: normalizeCapabilities([]string{"pot.http"})}
	pot := store.PotInstance{Base: store.NewBase(), Name: "test", NodeID: node.ID, Port: 8080, ServiceCode: "http",
		Config: []byte(`{"bind":"2001:db8:1::1","banner":"private-banner"}`), DesiredStatus: "running"}
	must(db.Where("code = ?", "http").FirstOrCreate(&store.PotService{Code: "http", Name: "HTTP"}).Error)
	must(db.Create(&node).Error)
	must(db.Create(&pot).Error)
	t.Cleanup(func() {
		_ = db.Unscoped().Delete(&pot).Error
		_ = db.Unscoped().Delete(&node).Error
	})
	api.agents = NewAgentGateway(db, api.hub)
	h := &potHarness{T: t, db: db, api: api, nodeID: node.ID, potID: pot.ID}
	h.connect()
	must(api.agents.SendDetectionRules(h.nodeID))
	r := h.client.rules
	h.receive("result", gin.H{"operation": "rules", "ref_id": r.refID, "success": true,
		"revision": r.revision, "rule_count": r.count, "digest": r.digest})
	h.send()
	_, receipt := h.latest()
	h.receive("result", receipt)
	h.receive("heartbeat", gin.H{"healthy": true, "queued_events": 0, "rule_revision": r.revision, "rule_count": r.count,
		"pot_revision": receipt.Revision, "pot_ref_id": receipt.RefID,
		"pots": []potObservation{{ID: pot.ID, Status: "running"}}, "delivery": protocol.DeliveryStatus{Rate: 2}})
	if strings.Contains(read("?page=2&page_size=1"), "private-banner") || detail.Scope.Confirmed != 1 || detail.Items[0].Status != "unmanaged" {
		t.Fatalf("page incorrectly changed denominator or coverage: %+v", detail)
	}
	read("")
	if item := detail.Items[0]; item.Matches != 1 || item.ObservedAt == nil || item.NodeID != node.ID || detail.Listeners.Explicit < 1 {
		t.Fatalf("missing exact bind evidence: %+v", detail)
	}
	user.Role = "viewer"
	if strings.Contains(read("?view=gaps&page_size=1"), "2001:db8:1::1") || detail.Total != 1 || len(detail.Items) != 1 ||
		detail.Items[0].Status != "unmanaged" || detail.Scope.Count != 2 || detail.Scope.Confirmed != 1 {
		t.Fatalf("filtered page leaked a confirmed address or changed the inventory: %+v", detail)
	}
	user.Role = "admin"
	operationsRequest(t, router, "GET", path+"?view=invalid", "", 400, nil)
	operationsRequest(t, router, "GET", scopesPath+"?view=gaps", "", 400, nil)
	// A duplicate IP on the same VLAN is fine. An incompatible VLAN
	// declaration outside this detail page must invalidate the evidence.
	must(db.Model(&scope).Update("vlan", 100).Error)
	other, err := (coverageScopeInput{Name: "other-" + user.ID, CIDR: "2001:db8:1::/64", VLAN: new(100), Addresses: []string{"2001:db8:1::01"}}).normalize()
	must(err)
	other.Base, other.Revision = store.NewBase(), 1
	must(db.Create(&other).Error)
	read("?view=gaps")
	if detail.Total != 1 || len(detail.Scope.Addresses) != 2 {
		t.Fatalf("same-VLAN duplicate changed coverage or truncated editor: %+v", detail)
	}
	must(db.Model(&other).Update("vlan", 101).Error)
	read("?view=gaps")
	if detail.Total != 2 || detail.Scope.Confirmed != 0 || detail.Items[0].Reason != "vlan_conflict" || detail.Items[0].NodeID != "" {
		t.Fatalf("conflicting VLANs were not isolated: %+v", detail)
	}
	must(db.Delete(&other).Error)
	read("?page=9223372036854775807")
	if len(detail.Items) != 0 || detail.Total != 2 || detail.Scope.Confirmed != 1 {
		t.Fatal("overflowing page returned data")
	}
	operationsRequest(t, router, "DELETE", path+"?revision=2", "", 200, nil)
	operationsRequest(t, router, "GET", path, "", 404, nil)
	var logs []store.AuditLog
	must(db.Where("user_id = ? AND action <> ?", user.ID, "AUTH_DENIED").Find(&logs).Error)
	if len(logs) != 3 {
		t.Fatalf("unexpected audit row count %d", len(logs))
	}
	for _, log := range logs {
		if raw := string(log.Detail); !strings.Contains(raw, scope.ID) || strings.Contains(raw, "2001:db8") {
			t.Fatalf("unexpected audit details %s", raw)
		}
	}
	operationsRequest(t, router, "POST", scopesPath, body, 201, &scope)
	operationsRequest(t, router, "DELETE", scopesPath+"/"+scope.ID+"?revision=1", "", 200, nil)
}

func TestCoverageScopeValidation(t *testing.T) {
	h, _ := operationsFixture(t)
	router := scopeRouter(h.api, &AuthUser{ID: "fixture", Role: "admin"})
	for _, raw := range []string{
		`{}`, `{"name":"bad","cidr":"10.0.0.1/24","addresses":["10.0.0.2"]}`,
		`{"name":"bad","cidr":"::/0","addresses":["::"]}`,
		`{"name":"bad","cidr":"::/0","addresses":["::1"]}`,
		`{"name":"bad","cidr":"127.0.0.0/8","addresses":["127.22.33.44"]}`,
		`{"name":"bad","cidr":"::/0","addresses":["::ffff:192.0.2.1"]}`,
		`{"name":"bad","cidr":"::/0","addresses":["2001:db8::1%eth0"]}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.0.255"]}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.1.1"]}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.0.1"],"vlan":0}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.0.1"],"vlan":4095}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.0.1"],"extra":true}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.0.1"]} {}`,
		`{"name":"bad","cidr":"10.0.0.0/24","addresses":[` + strings.Repeat(`"10.0.0.1",`, 256) + `"10.0.0.2"]}`,
		strings.Repeat(" ", 16<<10) + `{"name":"bad","cidr":"10.0.0.0/24","addresses":["10.0.0.1"]}`,
	} {
		operationsRequest(t, router, "POST", scopesPath, raw, 400, nil)
	}
}

func TestCoverageScopeEvidence(t *testing.T) {
	h, beat := operationsFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.db.AutoMigrate(&store.CoverageScope{}))
	router := scopeRouter(h.api, &AuthUser{ID: "fixture", Role: "admin"})
	var s store.CoverageScope
	operationsRequest(t, router, "POST", scopesPath, `{"name":"Office","cidr":"10.0.0.0/24","addresses":["10.0.0.1","10.0.0.2"]}`, 201, &s)
	path := scopesPath + "/" + s.ID
	check := func(want string) scopeDetail {
		t.Helper()
		var data scopeDetail
		operationsRequest(t, router, "GET", path, "", 200, &data)
		if len(data.Items) != 2 || data.Items[0].Status != want || data.Items[1].Status != "candidate" {
			t.Fatalf("want %s and candidate, got %+v", want, data.Items)
		}
		return data
	}
	must(h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).Updates(map[string]any{
		"ip": "10.0.0.1", "address_mode": "custom", "private_ips": encodeNodeIPs([]string{"10.0.0.1", "10.0.0.2"}),
	}).Error)
	checkBind := func(raw any, counts scopeListeners, reason string) {
		t.Helper()
		must(h.db.Model(&store.PotInstance{}).Where("id = ?", h.potID).Update("config", raw).Error)
		status := "no_binding"
		if counts.Unverified > 0 {
			status = "unverified"
		}
		data := check(status)
		if data.Listeners != counts || data.Scope.Confirmed != 0 ||
			data.Items[0].Reason != reason || data.Items[0].Matches != 0 {
			t.Fatalf("unexpected bind evidence for %v: %+v", raw, data)
		}
	}
	for _, raw := range []any{nil, `null`, `[]`, `{"bind":null}`, `{"bind":42}`, `{"bind":"invalid"}`} {
		checkBind(raw, scopeListeners{Unknown: 1}, "unknown_bind")
	}
	if h.db.Dialector.Name() == "sqlite" { // MySQL rejects malformed JSON on write.
		checkBind(`{"bind":"10.0.0.1"}trailing`, scopeListeners{Unknown: 1}, "unknown_bind")
	}
	for _, raw := range []string{`{}`, `{"title":"Portal"}`, `{"bind":"0.0.0.0"}`, `{"bind":"::"}`} {
		checkBind(raw, scopeListeners{Wildcard: 1}, "wildcard")
	}
	checkBind(`{"bind":"10.0.0.2"}`, scopeListeners{Explicit: 1}, "")
	must(h.db.Model(&store.PotInstance{}).Where("id = ?", h.potID).Update("config", `{"bind":"10.0.0.1"}`).Error)
	check("confirmed")
	other := store.Node{Base: store.NewBase(), Name: "other", IP: "10.0.0.1"}
	must(h.db.Create(&other).Error)
	check("ambiguous")
	must(h.db.Delete(&other).Error)
	check("confirmed")
	beat["pot_revision"] = 99
	h.receive("heartbeat", beat)
	check("unverified")
	checkBind(`{}`, scopeListeners{Unverified: 1}, "pots_unverified")
	must(h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).Update("status", "offline").Error)
	check("offline")
	must(h.db.Migrator().DropTable(&store.Decoy{}))
	operationsRequest(t, router, "GET", path, "", 503, nil)
}

func TestCoverageScopeLocalOnlyAndMixed(t *testing.T) {
	h, beat := operationsFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.db.AutoMigrate(&store.CoverageScope{}))
	must(h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).Updates(map[string]any{
		"ip": "192.0.2.10", "address_mode": "custom",
	}).Error)
	// The test socket records commands without opening any listeners.
	setBind := func(id, bind string) {
		t.Helper()
		h.request("PUT", "/pots/"+id, fmt.Sprintf(`{"config":{"bind":%q}}`, bind), 200)
	}
	setBind(h.potID, "127.0.0.1")
	for i, bind := range []string{"127.0.0.2", "127.255.0.7", "127.0.0.1", "::1"} {
		h.request("POST", "/pots", fmt.Sprintf(`{"name":"test","node_id":%q,"service_code":"http","port":%d,"desired_status":"running","config":{"bind":%q}}`, h.nodeID, 8100+i, bind), 201)
	}
	ack := func() []potObservation {
		t.Helper()
		command, receipt := h.latest()
		h.receive("result", receipt)
		var observed []potObservation
		for _, target := range command.Pots {
			observed = append(observed, potObservation{ID: target.ID, Status: "running"})
		}
		beat["pot_revision"], beat["pot_ref_id"], beat["pots"] = receipt.Revision, receipt.RefID, observed
		h.receive("heartbeat", beat)
		return observed
	}
	listeners := ack()
	r := scopeRouter(h.api, &AuthUser{ID: "fixture", Role: "admin"})
	var empty struct {
		Total     int
		Listeners scopeListeners
	}
	operationsRequest(t, r, "GET", scopesPath, "", 200, &empty)
	if empty.Total != 0 || empty.Listeners != (scopeListeners{Loopback: 5}) {
		t.Fatalf("no inventory and local-only evidence: %+v", empty)
	}
	snapshot, err := h.api.operationsSnapshot(t.Context())
	must(err)
	if snapshot.Coverage.Confirmed != 1 {
		t.Fatal("node operation should still be confirmed")
	}
	var s store.CoverageScope
	operationsRequest(t, r, "POST", scopesPath, `{"name":"Office","cidr":"192.0.2.0/24","addresses":["192.0.2.10","192.0.2.11","192.0.2.12"]}`, 201, &s)
	path := scopesPath + "/" + s.ID
	check := func(want, reason string, counts scopeListeners, matches int) {
		t.Helper()
		var data scopeDetail
		operationsRequest(t, r, "GET", path, "", 200, &data)
		if data.Listeners != counts || len(data.Items) != 3 || data.Scope.Confirmed != min(1, matches) {
			t.Fatalf("invalid counts: %+v", data)
		}
		if item := data.Items[0]; item.Status != want || item.Reason != reason || item.Matches != matches || (item.ObservedAt != nil) != (matches > 0) {
			t.Fatalf("wanted %s / %s / %d matches, got %+v", want, reason, matches, item)
		}
	}
	check("no_binding", "loopback_only", scopeListeners{Loopback: 5}, 0)
	setBind(listeners[0].ID, "::")
	ack()
	check("no_binding", "wildcard", scopeListeners{Loopback: 4, Wildcard: 1}, 0)
	setBind(listeners[1].ID, "192.0.2.10")
	setBind(listeners[2].ID, "192.0.2.10")
	setBind(listeners[3].ID, "192.0.2.11")
	check("unverified", "pots_unverified", scopeListeners{Unverified: 5}, 0)
	ack()
	counts := scopeListeners{Loopback: 1, Wildcard: 1, Explicit: 3}
	check("confirmed", "", counts, 2)
	var gaps scopeDetail
	operationsRequest(t, r, "GET", path+"?view=gaps&page_size=1", "", 200, &gaps)
	if gaps.Total != 2 || len(gaps.Items) != 1 || gaps.Items[0].IP.String() != "192.0.2.11" || gaps.Items[0].Status != "candidate" {
		t.Fatalf("bind-only address or filtered pagination: %+v", gaps)
	}
	other := store.Node{Base: store.NewBase(), Name: "other", PublicIPs: encodeNodeIPs([]string{"192.0.2.10"})}
	must(h.db.Create(&other).Error)
	check("ambiguous", "", counts, 0)
	must(h.db.Model(&other).Update("public_ips", encodeNodeIPs(nil)).Error)
	otherPot := store.PotInstance{Base: store.NewBase(), NodeID: other.ID, ServiceCode: "http", Name: "pending",
		DesiredStatus: "running", ActualStatus: "pending", Config: []byte(`{"bind":"192.0.2.10"}`)}
	must(h.db.Create(&otherPot).Error)
	counts.Unverified = 1
	check("ambiguous", "", counts, 0)
	must(h.db.Model(&other).Update("status", "revoked").Error)
	counts.Unverified = 0
	check("confirmed", "", counts, 2)
	delete(beat, "delivery")
	h.receive("heartbeat", beat)
	check("unverified", "incomplete_heartbeat", scopeListeners{Unverified: 5}, 0)
	beat["delivery"] = protocol.DeliveryStatus{Rate: 2}
	h.receive("heartbeat", beat)
	check("confirmed", "", counts, 2)
	current := h.checkHealth("healthy", "ok")
	var obs nodeObservation
	must(json.Unmarshal(current.HealthObservation, &obs))
	obs.At = time.Now().Add(-2 * nodeObservationTTL).UTC()
	h.client.observedAt = obs.At
	raw, err := json.Marshal(obs)
	must(err)
	must(h.db.Model(&current.Node).Update("health_observation", string(raw)).Error)
	check("unverified", "stale_heartbeat", scopeListeners{Unverified: 5}, 0)
	h.receive("heartbeat", beat)
	check("confirmed", "", counts, 2)
	h.api.agents.disconnectGrace = 0
	h.api.agents.connectionClosed(h.client)
	check("offline", "", scopeListeners{Unverified: 5}, 0)
}

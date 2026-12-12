package httpapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func addBriefingScope(t *testing.T, db *gorm.DB, name string, vlan int, ips ...string) store.CoverageScope {
	t.Helper()
	scope, err := (coverageScopeInput{Name: name, CIDR: "192.0.2.0/24", VLAN: &vlan, Addresses: ips}).normalize()
	if err != nil {
		t.Fatal(err)
	}
	scope.Base = store.NewBase()
	if err := db.Create(&scope).Error; err != nil {
		t.Fatal(err)
	}
	return scope
}

func TestAddressBriefingAndFollowups(t *testing.T) {
	h, beat := operationsFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.db.AutoMigrate(&store.CoverageScope{}, &store.OperationFollowup{}, &store.User{}))
	operator := store.User{Base: store.NewBase(), Username: "operator", Enabled: true, Role: "operator", PasswordHash: "unused"}
	must(h.db.Create(&operator).Error)
	must(h.db.Model(&store.Node{}).Where("id = ?", h.nodeID).Updates(map[string]any{
		"ip": "192.0.2.77", "address_mode": "custom", "name": "private-node",
	}).Error)
	// All commands go to the in-memory agent socket. Each change requires a
	// full observation of the current revision before a bind can be counted.
	apply := func(config string) {
		t.Helper()
		h.request("PUT", "/pots/"+h.potID, `{"config":`+config+`}`, 200)
		command, receipt := h.latest()
		h.receive("result", receipt)
		var observed []potObservation
		for _, p := range command.Pots {
			observed = append(observed, potObservation{ID: p.ID, Status: "running"})
		}
		beat["pot_revision"], beat["pot_ref_id"], beat["pots"] = receipt.Revision, receipt.RefID, observed
		h.receive("heartbeat", beat)
	}
	for i := range 5 {
		h.request("POST", "/pots", fmt.Sprintf(`{"node_id":%q,"service_code":"http","port":%d,"name":"private-test","desired_status":"running","config":{"bind":"127.0.0.1"}}`, h.nodeID, 8100+i), 201)
	}
	apply(`{}`) // Agent default: wildcard, never a specific business address.
	router := operationsRouter(h.api, &AuthUser{ID: operator.ID, Role: operator.Role})
	post := func(path, body string, status int, target any) string {
		t.Helper()
		raw := operationsRequest(t, router, "POST", path, body, status, target)
		for _, private := range []string{"192.0.2.", "127.0.0.1", "private-", h.nodeID, h.potID, operator.ID} {
			if strings.Contains(raw, private) {
				t.Fatalf("sensitive evidence in %s", path)
			}
		}
		return raw
	}
	var report struct {
		RunID           string `json:"run_id"`
		Summary         string
		Recommendations []struct{ Topic, Path, Reason string }
		Records         []struct{ Metrics []piMetric }
	}
	brief := func() map[string]int64 {
		t.Helper()
		post("/operations/pi/snapshot", `{"objective":"coverage"}`, 200, &report)
		if len(report.Records) != 1 || report.RunID == "" {
			t.Fatal("missing coverage evidence")
		}
		counts := map[string]int64{}
		for _, m := range report.Records[0].Metrics {
			counts[m.Label] = m.Value
		}
		return counts
	}
	var follow struct {
		ID       string
		Baseline []piMetric
	}
	start := func() string {
		t.Helper()
		post(followupPath, fmt.Sprintf(`{"topic":"coverage","run_id":%q}`, report.RunID), 201, &follow)
		return followupPath + "/" + follow.ID
	}
	check := func(path, expected string, scheduled bool) {
		t.Helper()
		if scheduled {
			must(h.api.checkDueFollowups(t.Context(), time.Now().Add(10*time.Minute)))
		} else {
			post(path+"/check", "", 200, nil)
		}
		var row store.OperationFollowup
		must(h.db.First(&row, "id = ?", follow.ID).Error)
		var sample followupSample
		must(json.Unmarshal(row.CurrentSample, &sample))
		if len(sample.History) == 0 || sample.History[len(sample.History)-1].Change != expected {
			t.Fatalf("wanted %s, got %+v", expected, sample)
		}
		body := operationsRequest(t, router, "GET", followupPath, "", 200, nil)
		if strings.Contains(body, sample.Scope) || strings.Contains(body, "192.0.2.") || !strings.Contains(body, `"change":"`+expected+`"`) {
			t.Fatal("unsafe or inconsistent comparison", body)
		}
	}
	counts := brief()
	if len(counts) != 18 || counts["运行已核实节点"] != 1 || counts["仅本机监听实例"] != 5 || counts["通配监听实例"] != 1 ||
		counts["运行已核实 Web 蜜罐"] != 6 || counts["AI 探测防护已配置"] != 0 || counts["动态业务交互已配置"] != 0 ||
		counts["指定 IP 监听实例"] != 0 || counts["监听地址不明实例"] != 0 || counts["授权业务 IP（去重）"] != 0 || len(report.Recommendations) != 0 ||
		!strings.Contains(report.Summary, "暂无授权清单，业务 IP 覆盖未核实") {
		t.Fatalf("missing inventory confused with a failure or success: %+v", report)
	}
	path := start()
	check(path, "unknown", true)
	post(path+"/finish", `{"outcome":"verified","checks":1}`, 200, nil)
	if len(follow.Baseline) != 4 || follow.Baseline[3].Focus != "addresses" || follow.Baseline[3].Value != 0 {
		t.Fatal("unexpected empty baseline", follow.Baseline)
	}
	primary := addBriefingScope(t, h.db, "private-one", 217, "192.0.2.77", "192.0.2.78")
	duplicate := addBriefingScope(t, h.db, "private-two", 217, "192.0.2.77")
	counts = brief()
	if len(counts) != 20 || counts["授权业务 IP（去重）"] != 2 || counts["已确认覆盖 IP"] != 0 || counts["待核实业务 IP"] != 2 ||
		len(report.Recommendations) != 1 || report.Recommendations[0].Path != "/dashboard?check=addresses" {
		t.Fatalf("wildcard mistaken for a business address: %+v", report)
	}
	apply(`{"bind":"192.0.2.77"}`)
	path = start()
	if len(follow.Baseline) != 6 || follow.Baseline[5].Value != 2 {
		t.Fatal("follow-up did not freeze original gap")
	}
	must(h.db.Delete(&duplicate).Error)
	check(path, "decreased", false)
	must(h.db.Model(&primary).Update("addresses", `["192.0.2.77","192.0.2.79"]`).Error)
	check(path, "scope_changed", false)
	must(h.db.Model(&primary).Update("addresses", `["192.0.2.77"]`).Error)
	check(path, "scope_changed", true)
	post(path+"/finish", "", 200, nil)
	counts = brief()
	if counts["授权业务 IP（去重）"] != 1 || counts["已确认覆盖 IP"] != 1 || counts["待核实业务 IP"] != 0 ||
		len(report.Recommendations) != 0 || !strings.Contains(report.Summary, "1/1 个业务 IP 已确认覆盖") {
		t.Fatal("confirmed inventory misrepresented", report)
	}
	post(followupPath, fmt.Sprintf(`{"topic":"coverage","run_id":%q}`, report.RunID), 410, nil)
	conflict := addBriefingScope(t, h.db, "private-other", 218, "192.0.2.77")
	if counts = brief(); counts["待核实业务 IP"] != 1 || counts["已确认覆盖 IP"] != 0 {
		t.Fatal("VLAN conflict ignored", counts)
	}
	path = start()
	must(h.db.Delete(&conflict).Error)
	check(path, "scope_changed", false)
	must(h.db.Delete(&primary).Error)
	check(path, "scope_changed", false)
}

func TestAddressEvidenceOnlyWhenRequested(t *testing.T) {
	h, _ := operationsFixture(t)
	owner := AuthUser{ID: store.NewBase().ID, Role: "operator"}
	router := operationsRouter(h.api, &owner)
	snapshot := func(goal string, status int) string {
		t.Helper()
		return operationsRequest(t, router, "POST", "/operations/pi/snapshot", fmt.Sprintf(`{"objective":%q}`, goal), status, nil)
	}
	// A pre-inventory database still supports the original node-only contract.
	if strings.Contains(snapshot("coverage", 200), "授权业务 IP") {
		t.Fatal("legacy schema silently fabricated a denominator")
	}
	if err := h.db.AutoMigrate(&store.CoverageScope{}, &store.OperationFollowup{}, &store.User{}); err != nil {
		t.Fatal(err)
	}
	other := store.NewBase().ID
	for _, id := range []string{owner.ID, other} {
		user := store.User{Base: store.Base{ID: id}, Username: id, Role: owner.Role, Enabled: true, PasswordHash: "unused"}
		if err := h.db.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
	}
	scope := addBriefingScope(t, h.db, "private-one", 123, "192.0.2.50")
	var scans int
	if err := h.db.Callback().Row().Before("gorm:row").Register("test:coverage", func(tx *gorm.DB) {
		if tx.Statement.Table == "coverage_scopes" {
			scans++
		}
	}); err != nil {
		t.Fatal(err)
	}
	operationsRequest(t, router, "GET", "/operations/posture", "", 200, nil)
	snapshot("delivery", 200)
	for _, topic := range []string{"alerts", "delivery"} {
		operationsRequest(t, router, "POST", followupPath, fmt.Sprintf(`{"topic":%q}`, topic), 201, nil)
	}
	due := func() {
		t.Helper()
		if err := h.api.checkDueFollowups(t.Context(), time.Now().Add(10*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	due()
	if scans != 0 {
		t.Fatalf("unrelated requests read inventory %d times", scans)
	}
	operationsRequest(t, router, "POST", followupPath, `{"topic":"coverage"}`, 201, nil)
	owner.ID = other
	operationsRequest(t, router, "POST", followupPath, `{"topic":"coverage"}`, 201, nil)
	if scans != 2 {
		t.Fatalf("two manual baselines made %d inventory queries", scans)
	}
	if err := h.db.Model(&scope).Update("addresses", `["192.0.2.51"]`).Error; err != nil {
		t.Fatal(err)
	}
	due()
	if scans != 3 {
		t.Fatalf("combined check made %d inventory queries, want 1", scans-2)
	}
	var rows []store.OperationFollowup
	if err := h.db.Find(&rows).Error; err != nil || len(rows) != 4 {
		t.Fatalf("unexpected scheduled batch %d: %v", len(rows), err)
	}
	for _, row := range rows {
		view, err := followupView(row)
		want := "stable"
		if row.Topic == "coverage" {
			want = "scope_changed"
		}
		if err != nil || view["change"] != want {
			t.Fatalf("%s check should be %s: %v %v", row.Topic, want, view["change"], err)
		}
	}

	if err := h.db.Model(&scope).Update("addresses", `["outside"]`).Error; err != nil {
		t.Fatal(err)
	}
	scans = 0
	snapshot("delivery", 200)
	snapshot("coverage", 503)
	snapshot("shift", 503)
	operationsRequest(t, router, "POST", followupPath, `{"topic":"coverage"}`, 503, nil)
	if scans != 3 {
		t.Fatalf("expected one inventory query per coverage request, got %d", scans)
	}
	if err := h.db.Migrator().DropColumn(&store.CoverageScope{}, "vlan"); err != nil {
		t.Fatal(err)
	}
	snapshot("coverage", 503)
}

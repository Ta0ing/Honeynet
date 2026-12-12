package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
)

func TestNormalizePotConfigIPv4AndIPv6(t *testing.T) {
	for input, expected := range map[string]string{
		`{}`:                       "",
		`{"bind":"0.0.0.0"}`:       "0.0.0.0",
		`{"bind":"[2001:db8::1]"}`: "2001:db8::1",
		`{"bind":"::"}`:            "::",
	} {
		config, err := normalizePotConfig(json.RawMessage(input))
		if err != nil {
			t.Fatalf("normalize %s: %v", input, err)
		}
		if got, _ := config["bind"].(string); got != expected {
			t.Fatalf("normalize %s bind=%q want %q", input, got, expected)
		}
	}
}

func TestNormalizePotConfigRejectsInvalidOrOversizedInput(t *testing.T) {
	for _, input := range []json.RawMessage{json.RawMessage(`[]`), json.RawMessage(`{"bind":"all"}`), json.RawMessage(`{"bind":42}`), json.RawMessage(strings.Repeat("x", maxPotConfigBytes+1))} {
		if _, err := normalizePotConfig(input); err == nil {
			t.Fatalf("expected invalid config %q to fail", string(input[:min(len(input), 32)]))
		}
	}
}

func TestAIDefensePotAPI(t *testing.T) {
	db := nodeStabilityTestDB(t)
	if err := db.AutoMigrate(&store.PotService{}, &store.PotTemplate{}, &store.PotInstance{}); err != nil {
		t.Fatal(err)
	}
	node := store.Node{Base: store.NewBase(), Name: "node", Capabilities: normalizeCapabilities([]string{"pot.http", "pot.ssh"})}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"http", "ssh"} {
		if err := db.Create(&store.PotService{Code: code, Name: code, DefaultPort: 8080}).Error; err != nil {
			t.Fatal(err)
		}
	}
	api := &API{db: db, hub: NewHub(), agents: NewAgentGateway(db, nil)}
	router := gin.New()
	router.GET("/pots", api.listPots)
	router.GET("/pots/:id", api.getPot)
	router.POST("/pots", api.createPot)
	router.PUT("/pots/:id", api.updatePot)
	router.POST("/pots/:id/start", api.potAction("running"))
	send := func(method, path, body string, want int) []byte {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("%s %s %s: got %d, want %d: %s", method, path, body, rec.Code, want, rec.Body)
		}
		return rec.Body.Bytes()
	}
	create := `{"node_id":"` + node.ID + `","service_code":"http","name":"demo","config":{"ai_defense":true}}`
	send("POST", "/pots", create, 409)
	send("POST", "/pots", strings.Replace(create, "http", "ssh", 1), 400)
	for _, invalid := range []string{`"true"`, "1", "null", "{}", "[]"} {
		send("POST", "/pots", strings.Replace(create, "true", invalid, 1), 400)
	}
	send("POST", "/pots", strings.Replace(create, "true", "false", 1), 201)
	var pot store.PotInstance
	if err := db.First(&pot).Error; err != nil {
		t.Fatal(err)
	}
	const enable = `{"config":{"bind":"[::1]","title":"Portal","ai_defense":true}}`
	path := "/pots/" + pot.ID
	checkReadback := func(enabled bool) {
		t.Helper()
		type instance struct {
			Config map[string]any `json:"config"`
		}
		var detail struct {
			Data instance `json:"data"`
		}
		var list struct {
			Data struct {
				Items []instance `json:"items"`
			} `json:"data"`
		}
		if err := json.Unmarshal(send("GET", path, "", 200), &detail); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(send("GET", "/pots", "", 200), &list); err != nil || len(list.Data.Items) != 1 {
			t.Fatalf("unexpected instance list: %#v, %v", list, err)
		}
		for _, item := range []instance{detail.Data, list.Data.Items[0]} {
			if item.Config["ai_defense"] != enabled || item.Config["bind"] != "::1" || item.Config["title"] != "Portal" {
				t.Fatalf("unexpected instance config: %v", item.Config)
			}
		}
	}
	send("PUT", path, enable, 409)
	if err := db.Model(&node).Update("capabilities", normalizeCapabilities([]string{"pot.http", "web.ai_defense"})).Error; err != nil {
		t.Fatal(err)
	}
	send("PUT", path, strings.Replace(enable, "true", `"false"`, 1), 400)
	send("PUT", path, enable, 200)
	send("PUT", path, `{"name":"Updated"}`, 200)
	checkReadback(true)
	if err := db.First(&pot).Error; err != nil {
		t.Fatal(err)
	}
	if config := potProtocolTarget(pot).Config; config["ai_defense"] != true || config["bind"] != "::1" {
		t.Fatalf("unexpected Agent config: %v", config)
	}
	const interaction = `{"config":{"bind":"::1","title":"Portal","ai_defense":true,"ai_interaction":true}}`
	send("PUT", path, interaction, 409)
	if err := db.Model(&node).Update("capabilities", normalizeCapabilities([]string{"pot.http", "web.ai_defense", "web.ai_interaction"})).Error; err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"ai_interaction":true}`, `{"ai_defense":false,"ai_interaction":true}`,
		`{"ai_defense":true,"ai_interaction":"true"}`, `{"ai_interaction":null}`,
		`{"ai_interaction_url":"ignored"}`, `{"decoy_model_key":"ignored"}`,
		`{"ai_chat":true}`, `{"ai_defense":true,"ai_chat":true}`, `{"ai_chat":null}`,
		`{"ai_chat":1}`, `{"ai_terminal":"false"}`, `{"ai_terminal":true}`,
		`{"ai_chat_url":"ignored"}`, `{"AI_TERMINAL_MODEL":"ignored"}`,
	} {
		send("PUT", path, `{"config":`+bad+`}`, 400)
	}
	send("PUT", path, interaction, 200)
	send("POST", path+"/start", "", 200)
	if err := db.First(&pot).Error; err != nil || potProtocolTarget(pot).Config["ai_interaction"] != true {
		t.Fatalf("dynamic interaction did not reach the node target: %v", err)
	}
	chat := strings.Replace(interaction, "true}}", `true,"ai_chat":true}}`, 1)
	terminal := strings.Replace(strings.Replace(create, "http", "ssh", 1), "ai_defense", "ai_terminal", 1)
	capabilities := func(values ...string) {
		t.Helper()
		if err := db.Model(&node).Update("capabilities", normalizeCapabilities(append([]string{"pot.http", "pot.ssh"}, values...))).Error; err != nil {
			t.Fatal(err)
		}
	}
	capabilities("web.ai_defense", "web.ai_interaction")
	send("PUT", path, chat, 409)
	send("POST", "/pots", terminal, 409)
	capabilities("web.ai_chat", "terminal.ai_interaction")
	send("PUT", path, chat, 409)
	capabilities("web.ai_defense", "web.ai_interaction", "web.ai_chat", "terminal.ai_interaction")
	send("PUT", path, chat, 200)
	send("POST", path+"/start", "", 200)
	capabilities("web.ai_defense", "web.ai_interaction")
	send("POST", path+"/start", "", 409)
	send("PUT", path, interaction, 200)
	if err := db.Model(&node).Update("capabilities", normalizeCapabilities([]string{"pot.http", "web.ai_defense"})).Error; err != nil {
		t.Fatal(err)
	}
	send("POST", path+"/start", "", 409)
	send("PUT", path, enable, 200)
	if err := db.Model(&node).Update("capabilities", normalizeCapabilities([]string{"pot.http"})).Error; err != nil {
		t.Fatal(err)
	}
	send("POST", path+"/start", "", 409)
	send("PUT", path, strings.Replace(enable, "true", "false", 1), 200)
	checkReadback(false)
	capabilities("terminal.ai_interaction")
	terminal = strings.Replace(terminal, `"name":"demo"`, `"name":"queue","port":2222`, 1)
	send("POST", "/pots", terminal, 201)
	var shell store.PotInstance
	if err := db.First(&shell, "service_code = ?", "ssh").Error; err != nil || potProtocolTarget(shell).Config["ai_terminal"] != true {
		t.Fatalf("terminal settings missing: %v", err)
	}
	path = "/pots/" + shell.ID
	send("POST", path+"/start", "", 200)
	capabilities()
	send("POST", path+"/start", "", 409)
	send("PUT", path, `{"config":{"ai_terminal":false}}`, 200)
	send("POST", path+"/start", "", 200)
}

func TestPotActionPersistenceFailureStopsDispatch(t *testing.T) {
	db := nodeStabilityTestDB(t)
	if err := db.AutoMigrate(&store.PotInstance{}); err != nil {
		t.Fatal(err)
	}
	pot := store.PotInstance{Base: store.NewBase(), NodeID: "node", ServiceCode: "http", Name: "portal", Port: 8080, DesiredStatus: "running", ActualStatus: "running"}
	if err := db.Create(&pot).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TRIGGER reject_status BEFORE UPDATE OF desired_status ON pot_instances
		BEGIN SELECT RAISE(ABORT, 'write failed'); END`).Error; err != nil {
		t.Fatal(err)
	}
	// A failed write must return before reaching either the hub or the Agent gateway.
	api := &API{db: db}
	router := gin.New()
	router.POST("/pots/:id/stop", api.potAction("stopped"))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pots/"+pot.ID+"/stop", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"code":"UPDATE_FAILED"`) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	if err := db.First(&pot, "id = ?", pot.ID).Error; err != nil {
		t.Fatal(err)
	}
	if pot.DesiredStatus != "running" || pot.ActualStatus != "running" {
		t.Fatalf("unexpected state after failed update: %+v", pot)
	}
}

package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func TestHostPersonasApplyAndCoherenceAnalyzer(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	router := api.consoleRouter()

	// 1. GET /api/v1/personas returns all 9 built-in coherent host personas.
	code, resp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/personas", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/personas status = %d", code)
	}
	items := resp["data"].(map[string]any)["items"].([]any)
	if len(items) != 9 {
		t.Fatalf("len(personas) = %d, want 9", len(items))
	}

	// 2. Create a node advertising full capabilities and seed contradictory Windows + Linux pots on same IP.
	capsRaw, _ := json.Marshal([]string{
		"pot.ssh", "pot.https", "pot.http", "pot.redis", "pot.postgresql",
		"pot.smb", "pot.rdp", "pot.ldap", "pot.telnet", "pot.modbus", "pot.s7comm",
	})
	node := store.Node{
		Base:         store.NewBase(),
		Name:         "mixed-node-01",
		IP:           "192.0.2.50",
		OS:           "linux",
		Status:       "online",
		Capabilities: datatypes.JSON(capsRaw),
	}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	winHTTPS := store.PotInstance{
		Base: store.NewBase(), NodeID: node.ID, ServiceCode: "https", Name: "iis-web", Port: 443,
		Config:        datatypes.JSON(`{"bind":"192.0.2.210","tls_profile":"iis-windows","server_header":"Microsoft-IIS/10.0"}`),
		DesiredStatus: "running", ActualStatus: "running",
	}
	linuxSSH := store.PotInstance{
		Base: store.NewBase(), NodeID: node.ID, ServiceCode: "ssh", Name: "ubuntu-ssh", Port: 22,
		Config:        datatypes.JSON(`{"bind":"192.0.2.210","ssh_banner":"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"}`),
		DesiredStatus: "running", ActualStatus: "running",
	}
	if err := api.db.Create(&winHTTPS).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&linuxSSH).Error; err != nil {
		t.Fatal(err)
	}

	// 3. GET /api/v1/personas/coherence must flag OS_PERSONA_CONTRADICTION on 192.0.2.210!
	cCode, cResp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/personas/coherence?node_id="+node.ID, nil)
	if cCode != http.StatusOK {
		t.Fatalf("GET /api/v1/personas/coherence status = %d", cCode)
	}
	cData := cResp["data"].(map[string]any)
	cSummary := cData["summary"].(map[string]any)
	if int(cSummary["contradictory_nodes"].(float64)) != 1 {
		t.Fatalf("expected 1 contradictory bind group, got %+v", cSummary)
	}

	// 4. POST /api/v1/personas/apply with replace_existing=true on (node_id, bind_ip="192.0.2.210") resolves contradiction to 100!
	aCode, aResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/personas/apply", map[string]any{
		"node_id":          node.ID,
		"persona_id":       protocol.PersonaLinuxApp,
		"bind_ip":          "192.0.2.210",
		"replace_existing": true,
		"auto_start":       true,
		"deploy_decoys":    true,
	})
	if aCode != http.StatusOK {
		t.Fatalf("POST /api/v1/personas/apply status = %d, resp = %v", aCode, aResp)
	}
	aData := aResp["data"].(map[string]any)
	if int(aData["coherence_score"].(float64)) != 100 {
		t.Fatalf("expected coherence_score = 100 after applying linux-app-node, got %v", aData["coherence_score"])
	}
	if len(aData["applied_pots"].([]any)) != 4 || len(aData["applied_decoys"].([]any)) != 1 {
		t.Fatalf("unexpected applied pots/decoys count: %+v", aData)
	}

	var refreshedNode store.Node
	if err := api.db.First(&refreshedNode, "id = ?", node.ID).Error; err != nil {
		t.Fatal(err)
	}
	if refreshedNode.PotRevision < 1 {
		t.Fatalf("expected PotRevision advanced, got %d", refreshedNode.PotRevision)
	}

	// Re-check coherence endpoint -> coherent_nodes == 1, contradictory_nodes == 0!
	cCode2, cResp2 := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/personas/coherence?node_id="+node.ID, nil)
	if cCode2 != http.StatusOK {
		t.Fatalf("coherence recheck status = %d", cCode2)
	}
	cSummary2 := cResp2["data"].(map[string]any)["summary"].(map[string]any)
	if int(cSummary2["contradictory_nodes"].(float64)) != 0 || int(cSummary2["coherent_nodes"].(float64)) != 1 {
		t.Fatalf("expected coherent_nodes=1 contradictory_nodes=0 after persona apply, got %+v", cSummary2)
	}

	// 5. Wildcard bind_ip ("0.0.0.0" and "::") must be accepted cleanly as wildcard "" on dry-run & live apply!
	for _, wildcardBind := range []string{"0.0.0.0", "::"} {
		wCode, wResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/personas/apply", map[string]any{
			"node_id":    node.ID,
			"persona_id": protocol.PersonaEdgeAppliance,
			"bind_ip":    wildcardBind,
			"dry_run":    true,
			"port_overrides": map[string]int{
				"https":  18443,
				"ssh":    18022,
				"telnet": 18023,
			},
		})
		if wCode != http.StatusOK {
			t.Fatalf("wildcard bind_ip %q dry-run failed with status %d: %v", wildcardBind, wCode, wResp)
		}
		if wResp["data"].(map[string]any)["bind_ip"] != "" {
			t.Fatalf("expected wildcard bind_ip %q to normalize to \"\", got %v", wildcardBind, wResp["data"].(map[string]any)["bind_ip"])
		}
	}

	// 6. SSH banner RFC 4253 bounds: bare "SSH-2.0-" and >253-byte banners must be rejected with 400!
	if _, err := normalizePotConfig(json.RawMessage(`{"ssh_banner":"SSH-2.0-"}`)); err == nil {
		t.Fatal("expected bare SSH-2.0- banner without softwareversion to be rejected")
	}
	over253 := "SSH-2.0-" + strings.Repeat("a", 246) // 8 + 246 = 254 bytes
	if _, err := normalizePotConfig(json.RawMessage(`{"ssh_banner":"` + over253 + `"}`)); err == nil {
		t.Fatal("expected 254-byte ssh_banner (> 253 RFC 4253 max) to be rejected")
	}
	exact253 := "SSH-2.0-" + strings.Repeat("a", 245) // 8 + 245 = 253 bytes
	if _, err := normalizePotConfig(json.RawMessage(`{"ssh_banner":"` + exact253 + `"}`)); err != nil {
		t.Fatalf("expected 253-byte ssh_banner to succeed, got %v", err)
	}
}

func TestPersonaCoherenceDetectsL3L4KernelTCPStackOSMismatch(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	router := api.consoleRouter()

	capsRaw, _ := json.Marshal([]string{
		"pot.ssh", "pot.https", "pot.http", "pot.redis", "pot.postgresql",
		"pot.smb", "pot.rdp", "pot.ldap",
	})

	// 1. Linux kernel node running windows-domain-server exposes TTL=64 Linux TCP stack vs Windows L7 banners.
	linuxNode := store.Node{
		Base:         store.NewBase(),
		Name:         "linux-host-running-win-persona",
		IP:           "192.0.2.71",
		OS:           "linux",
		Status:       "online",
		Capabilities: datatypes.JSON(capsRaw),
	}
	if err := api.db.Create(&linuxNode).Error; err != nil {
		t.Fatal(err)
	}

	aCode, aResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/personas/apply", map[string]any{
		"node_id":          linuxNode.ID,
		"persona_id":       protocol.PersonaWindowsDomain,
		"bind_ip":          "192.0.2.221",
		"replace_existing": true,
		"auto_start":       true,
	})
	if aCode != http.StatusOK {
		t.Fatalf("apply windows-domain-server on linux node status=%d resp=%v", aCode, aResp)
	}
	warnings := aResp["data"].(map[string]any)["warnings"].([]any)
	if len(warnings) == 0 || !strings.Contains(warnings[0].(string), "TTL=64") {
		t.Fatalf("expected applyPersona L3/L4 TTL=64 warning on linux node, got %+v", warnings)
	}

	cCode, cResp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/personas/coherence?node_id="+linuxNode.ID, nil)
	if cCode != http.StatusOK {
		t.Fatalf("GET /api/v1/personas/coherence status=%d", cCode)
	}
	cData := cResp["data"].(map[string]any)
	summary := cData["summary"].(map[string]any)
	if int(summary["warning_nodes"].(float64)) != 1 {
		t.Fatalf("expected warning_nodes=1 for Linux host running Windows persona, got %+v", summary)
	}
	nodeView := cData["items"].([]any)[0].(map[string]any)
	if nodeView["status"] != "warning" {
		t.Fatalf("expected status=warning, got %v", nodeView["status"])
	}
	findings := nodeView["findings"].([]any)
	foundStackMismatch := false
	for _, rawF := range findings {
		f := rawF.(map[string]any)
		if f["code"] == "KERNEL_TCP_STACK_OS_MISMATCH" {
			foundStackMismatch = true
			if !strings.Contains(f["message"].(string), "TTL=64") || !strings.Contains(f["message"].(string), "TTL=128") || f["remediation"].(string) == "" {
				t.Fatalf("unexpected KERNEL_TCP_STACK_OS_MISMATCH finding details: %+v", f)
			}
		}
	}
	if !foundStackMismatch {
		t.Fatalf("expected KERNEL_TCP_STACK_OS_MISMATCH finding, got %+v", findings)
	}

	// 2. Genuine Windows node running windows-domain-server must achieve score=100 & coherent!
	winNode := store.Node{
		Base:         store.NewBase(),
		Name:         "native-win-host",
		IP:           "192.0.2.72",
		OS:           "windows",
		Status:       "online",
		Capabilities: datatypes.JSON(capsRaw),
	}
	if err := api.db.Create(&winNode).Error; err != nil {
		t.Fatal(err)
	}
	wApplyCode, wApplyResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/personas/apply", map[string]any{
		"node_id":          winNode.ID,
		"persona_id":       protocol.PersonaWindowsDomain,
		"bind_ip":          "192.0.2.222",
		"replace_existing": true,
		"auto_start":       true,
	})
	if wApplyCode != http.StatusOK || int(wApplyResp["data"].(map[string]any)["coherence_score"].(float64)) != 100 {
		t.Fatalf("expected score=100 for Windows persona on native Windows node, got code=%d resp=%v", wApplyCode, wApplyResp)
	}
}

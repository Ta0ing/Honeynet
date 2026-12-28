package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/store"
	gossh "golang.org/x/crypto/ssh"
	"gorm.io/datatypes"
)

func TestNetworkDecoyMatch(t *testing.T) {
	decoy := store.Decoy{Type: "network", Config: datatypes.JSON(`{"token":"backup-db-token-2026","description":"fake DSN"}`)}
	spec, matched, err := networkDecoyMatch(decoy, []byte(`{"path":"/?dsn=backup-db-token-2026"}`))
	if err != nil || !matched || spec.Token != "backup-db-token-2026" {
		t.Fatalf("networkDecoyMatch() = %#v, %v", spec, matched)
	}
	if _, matched, err := networkDecoyMatch(decoy, []byte(`{"path":"/normal"}`)); err != nil || matched {
		t.Fatal("networkDecoyMatch accepted unrelated payload")
	}
}

func TestCreateSSHConfigDecoyWithCanaryRedactsSecretsOnListAndPreservesOnUpdate(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	router := api.consoleRouter()

	node := store.Node{Base: store.NewBase(), Name: "ops-node-01", IP: "192.0.2.61", Status: "online"}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	code, resp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/decoys", map[string]any{
		"node_id":        node.ID,
		"name":           "bastion-ssh-config",
		"type":           "ssh_config",
		"canary_enabled": true,
		"config":         map[string]any{"path": "/opt/ops/ssh_config", "create_parent": true},
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /api/v1/decoys ssh_config status=%d resp=%v", code, resp)
	}
	data := resp["data"].(map[string]any)
	decoyID := data["id"].(string)
	plainPEM, _ := data["plaintext_token"].(string)
	if _, err := gossh.ParsePrivateKey([]byte(plainPEM)); err != nil {
		t.Fatalf("expected valid Ed25519 OpenSSH private key on ssh_config decoy create: %v", err)
	}

	// GET /api/v1/decoys must redact canary_ssh_private_key to "********".
	listCode, listResp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/decoys?node_id="+node.ID, nil)
	if listCode != http.StatusOK {
		t.Fatalf("GET /api/v1/decoys status=%d", listCode)
	}
	rawList, _ := json.Marshal(listResp)
	if strings.Contains(string(rawList), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("GET /api/v1/decoys leaked plaintext SSH private key: %s", rawList)
	}
	itemMap := listResp["data"].(map[string]any)["items"].([]any)[0].(map[string]any)
	redactedCfg := itemMap["config"].(map[string]any)
	if redactedCfg["canary_ssh_private_key"] != "********" {
		t.Fatalf("expected canary_ssh_private_key redacted to ********, got %v", redactedCfg["canary_ssh_private_key"])
	}

	// Round-tripping the redacted config via PUT /api/v1/decoys/:id must preserve the underlying private key in DB!
	upCode, upResp := doAuthedJSON(t, router, token, http.MethodPut, "/api/v1/decoys/"+decoyID, map[string]any{
		"name":   "bastion-ssh-config-renamed",
		"config": redactedCfg,
	})
	if upCode != http.StatusOK {
		t.Fatalf("PUT /api/v1/decoys/:id status=%d resp=%v", upCode, upResp)
	}
	var dbDecoy store.Decoy
	if err := api.db.First(&dbDecoy, "id = ?", decoyID).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dbDecoy.Config), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("PUT /api/v1/decoys/:id wiped stored canary_ssh_private_key: %s", dbDecoy.Config)
	}
}

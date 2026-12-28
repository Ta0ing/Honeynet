package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/nodepki"
)

func TestActivateAppliancePreservesCAAndRewritesConfigs(t *testing.T) {
	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pki")
	_, err := nodepki.LoadOrCreate(pkiDir, []string{"192.0.2.10", "localhost", "127.0.0.1", "::1"}, 400*24*time.Hour)
	if err != nil {
		t.Fatalf("seed PKI: %v", err)
	}
	origCA, err := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	origCAKey, err := os.ReadFile(filepath.Join(pkiDir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(origCA)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	wantCAFP := sha256.Sum256(caCert.Raw)

	cfgPath := filepath.Join(dir, "server.yaml")
	yamlContent := `# keep this comment
server:
  addr: ":8080"
  public_url: "https://192.0.2.10:8080"
  tls_enabled: true
agent:
  addr: ":8443"
  public_url: "https://192.0.2.10:8443"
  pki_dir: "` + pkiDir + `"
  tls_names:
    - "192.0.2.10"
    - "localhost"
database:
  dsn: "user:pass@tcp(127.0.0.1:3306)/honeynet"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	builtinPath := filepath.Join(dir, "builtin-agent.json")
	builtinContent := `{
  "server_url": "https://192.0.2.10:8080",
  "agent_url": "https://192.0.2.10:8443",
  "node_id": "00000000-0000-4000-8000-000000000001",
  "state_dir": "/var/lib/honeynet-agent",
  "custom_keep": "preserved"
}`
	if err := os.WriteFile(builtinPath, []byte(builtinContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Rebind to new IPv4 address.
	res, err := activateAppliance(activateOptions{
		NodeIP:     "198.51.100.55",
		ConfigPath: cfgPath,
	})
	if err != nil {
		t.Fatalf("activateAppliance IPv4: %v", err)
	}
	if !res.ServerCertUpdated {
		t.Fatal("expected server.crt to be regenerated with new IP SAN")
	}
	if res.PublicURL != "https://198.51.100.55:8080" || res.AgentPublicURL != "https://198.51.100.55:8443" {
		t.Fatalf("unexpected rewritten URLs: %+v", res)
	}
	if res.CAFingerprint != hex.EncodeToString(wantCAFP[:]) {
		t.Fatalf("CA fingerprint changed: got %s want %s", res.CAFingerprint, hex.EncodeToString(wantCAFP[:]))
	}

	afterCA, _ := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	afterCAKey, _ := os.ReadFile(filepath.Join(pkiDir, "ca.key"))
	if !bytes.Equal(origCA, afterCA) || !bytes.Equal(origCAKey, afterCAKey) {
		t.Fatal("CA trust anchor files were modified!")
	}

	updatedYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# keep this comment", "https://198.51.100.55:8080", "https://198.51.100.55:8443", "198.51.100.55", "user:pass@tcp(127.0.0.1:3306)/honeynet"} {
		if !strings.Contains(string(updatedYAML), want) {
			t.Fatalf("updated YAML missing %q:\n%s", want, string(updatedYAML))
		}
	}

	updatedJSON, err := os.ReadFile(builtinPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(updatedJSON, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["server_url"] != "https://198.51.100.55:8080" ||
		parsed["agent_url"] != "https://198.51.100.55:8443" ||
		parsed["tls_server_name"] != "198.51.100.55" ||
		parsed["custom_keep"] != "preserved" {
		t.Fatalf("unexpected builtin-agent.json: %#v", parsed)
	}

	// Rebind to IPv6 address and verify SAN passes.
	res6, err := activateAppliance(activateOptions{
		NodeIP:     "2001:db8::42",
		ConfigPath: cfgPath,
	})
	if err != nil {
		t.Fatalf("activateAppliance IPv6: %v", err)
	}
	if res6.AgentPublicURL != "https://[2001:db8::42]:8443" {
		t.Fatalf("unexpected IPv6 agent URL: %s", res6.AgentPublicURL)
	}
	if err := verifyServerCertSAN(filepath.Join(pkiDir, "server.crt"), caCert, "2001:db8::42"); err != nil {
		t.Fatalf("verify IPv6 SAN: %v", err)
	}
}

func TestActivateApplianceFailsClosedWithoutExistingCAAndHonorsLock(t *testing.T) {
	dir := t.TempDir()
	emptyPKI := filepath.Join(dir, "empty-pki")
	_ = os.MkdirAll(emptyPKI, 0o700)
	cfgPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte("agent:\n  pki_dir: \""+emptyPKI+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := activateAppliance(activateOptions{NodeIP: "198.51.100.1", ConfigPath: cfgPath}); err == nil {
		t.Fatal("expected activate to fail when CA cert/key are missing")
	}

	if _, err := activateAppliance(activateOptions{NodeIP: "not-an-ip", ConfigPath: cfgPath}); err == nil {
		t.Fatal("expected activate to reject invalid IP")
	}

	lockPath := filepath.Join(dir, "activate.lock")
	unlock, err := acquireActivateLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := acquireActivateLock(lockPath); err == nil {
		t.Fatal("expected second concurrent activate.lock acquisition to fail")
	}
}

func TestActivateCORSInstallStateExternalTLSAndReadiness(t *testing.T) {
	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pki")
	if _, err := nodepki.LoadOrCreate(pkiDir, []string{"192.0.2.10", "localhost"}, 400*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "server.yaml")
	extCert := filepath.Join(dir, "ext-missing.pem")
	yamlContent := `server:
  addr: ":8080"
  public_url: "https://192.0.2.10:8080"
  tls_enabled: true
  tls_cert_file: "` + extCert + `"
  tls_key_file: "` + extCert + `.key"
agent:
  addr: ":8443"
  public_url: "https://192.0.2.10:8443"
  pki_dir: "` + pkiDir + `"
  tls_names:
    - "192.0.2.10"
cors:
  origins:
    - "https://192.0.2.10:8080"
    - "https://console.example.com"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "install-state.json")
	if err := os.WriteFile(statePath, []byte(`{"node_ip":"192.0.2.10","phase":"done"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := activateAppliance(activateOptions{
		NodeIP:           "198.51.100.88",
		ConfigPath:       cfgPath,
		InstallStatePath: statePath,
	})
	if err != nil {
		t.Fatalf("activateAppliance: %v", err)
	}
	if res.CORSOriginsUpdated != 1 || res.InstallStatePath != statePath || len(res.Warnings) == 0 {
		t.Fatalf("unexpected activate result: %+v", res)
	}
	updatedYAML, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(updatedYAML), "https://198.51.100.88:8080") || !strings.Contains(string(updatedYAML), "https://console.example.com") {
		t.Fatalf("CORS rewrite failed:\n%s", string(updatedYAML))
	}
	stateRaw, _ := os.ReadFile(statePath)
	if !strings.Contains(string(stateRaw), `"node_ip": "198.51.100.88"`) {
		t.Fatalf("install-state.json not updated: %s", string(stateRaw))
	}
	if version != "1.0.0" {
		t.Fatalf("default server version = %q, want 1.0.0", version)
	}
}

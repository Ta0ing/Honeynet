package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave3ConfigDefaultsAndOverrides(t *testing.T) {
	t.Setenv("HONEYPOT_DATABASE_DSN", "user:pass@tcp(127.0.0.1:3306)/honeynet")
	t.Setenv("HONEYPOT_JWT_SECRET", "test-secret")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.AIMcpEnabled {
		t.Fatal("AIMcpEnabled must default to false")
	}
	if cfg.VaultQuotaBytes != 10<<30 {
		t.Fatalf("VaultQuotaBytes = %d, want %d", cfg.VaultQuotaBytes, int64(10<<30))
	}
	if cfg.WALMaxBytes != 512<<20 {
		t.Fatalf("WALMaxBytes = %d, want %d", cfg.WALMaxBytes, int64(512<<20))
	}
	if cfg.MetricsToken != "" || cfg.ServerID != "" {
		t.Fatalf("expected empty default MetricsToken/ServerID, got %q/%q", cfg.MetricsToken, cfg.ServerID)
	}
	if cfg.VaultDir != filepath.Join("data", "vault") || cfg.WALDir != filepath.Join("data", "ingest-wal") || cfg.WebBundleDir != filepath.Join("data", "web-bundles") {
		t.Fatalf("unexpected relative default dirs: vault=%q wal=%q bundles=%q", cfg.VaultDir, cfg.WALDir, cfg.WebBundleDir)
	}

	// Non-explicit dirs follow agent.pki_dir when pki_dir ends in "pki" (systemd layout).
	pkiYaml := filepath.Join(t.TempDir(), "systemd-server.yaml")
	pkiContent := `
database:
  dsn: "user:pass@tcp(127.0.0.1:3306)/honeynet"
auth:
  jwt_secret: "secret"
agent:
  pki_dir: "/var/lib/honeynet/pki"
`
	if err := os.WriteFile(pkiYaml, []byte(pkiContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(pkiYaml)
	if err != nil {
		t.Fatalf("Load systemd yaml: %v", err)
	}
	if cfg.VaultDir != filepath.Join("/var/lib/honeynet", "vault") ||
		cfg.WALDir != filepath.Join("/var/lib/honeynet", "ingest-wal") ||
		cfg.WebBundleDir != filepath.Join("/var/lib/honeynet", "web-bundles") {
		t.Fatalf("expected /var/lib/honeynet defaults, got vault=%q wal=%q bundles=%q", cfg.VaultDir, cfg.WALDir, cfg.WebBundleDir)
	}

	// Explicit non-pki PKIDir keeps relative data/* defaults.
	t.Setenv("HONEYPOT_PKI_DIR", t.TempDir())
	cfg, err = Load("")
	if err != nil {
		t.Fatalf("Load temp pki: %v", err)
	}
	if cfg.VaultDir != filepath.Join("data", "vault") || cfg.WALDir != filepath.Join("data", "ingest-wal") || cfg.WebBundleDir != filepath.Join("data", "web-bundles") {
		t.Fatalf("temp pki should keep relative data/* defaults, got vault=%q wal=%q bundles=%q", cfg.VaultDir, cfg.WALDir, cfg.WebBundleDir)
	}
	t.Setenv("HONEYPOT_PKI_DIR", "")

	yamlFile := filepath.Join(t.TempDir(), "server.yaml")
	content := `
server:
  id: "srv-alpha"
database:
  dsn: "user:pass@tcp(127.0.0.1:3306)/honeynet"
auth:
  jwt_secret: "secret"
observability:
  metrics_token: "metrics-secret-1"
vault:
  dir: "/tmp/hn-vault"
  quota_bytes: 1048576
ingest:
  wal_dir: "/tmp/hn-wal"
  wal_max_bytes: 2097152
web_bundles:
  dir: "/tmp/hn-web-bundles"
ai:
  mcp_enabled: true
`
	if err := os.WriteFile(yamlFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(yamlFile)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if cfg.ServerID != "srv-alpha" || cfg.MetricsToken != "metrics-secret-1" ||
		cfg.VaultDir != "/tmp/hn-vault" || cfg.VaultQuotaBytes != 1048576 ||
		cfg.WALDir != "/tmp/hn-wal" || cfg.WALMaxBytes != 2097152 ||
		cfg.WebBundleDir != "/tmp/hn-web-bundles" || !cfg.AIMcpEnabled {
		t.Fatalf("unexpected YAML config: %+v", cfg)
	}

	t.Setenv("HONEYPOT_WEB_BUNDLES_DIR", "/var/lib/honeynet/web-bundles-override")
	cfg, err = Load(yamlFile)
	if err != nil {
		t.Fatalf("Load yaml with env override: %v", err)
	}
	if cfg.WebBundleDir != "/var/lib/honeynet/web-bundles-override" {
		t.Fatalf("WebBundleDir env override = %q", cfg.WebBundleDir)
	}

	t.Setenv("HONEYPOT_VAULT_QUOTA_BYTES", "-1")
	if _, err := Load(yamlFile); err == nil {
		t.Fatal("expected negative vault quota to fail validation")
	}
}

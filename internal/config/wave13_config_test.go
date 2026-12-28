package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEnvelopeDataKeyConfigAndFallback(t *testing.T) {
	clearEnvironment(t)
	t.Setenv("HONEYPOT_JWT_SECRET", "")
	t.Setenv("HONEYPOT_DATA_KEY", "")
	t.Setenv("HONEYPOT_DATA_KEY_PATH", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	yamlBody := []byte(`
database:
  dsn: "user:pass@tcp(127.0.0.1:3306)/honeynet?parseTime=true"
auth:
  jwt_secret: "jwt-secret-value"
`)
	if err := os.WriteFile(path, yamlBody, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := cfg.EnvelopeMasterKey()
	if err != nil || string(fallback) != "jwt-secret-value" {
		t.Fatalf("expected fallback to JWTSecret, got %q err=%v", fallback, err)
	}

	// File path KEK takes precedence over JWTSecret fallback.
	keyBytes := bytes.Repeat([]byte{0x7a}, 32)
	keyFile := filepath.Join(dir, "data.key")
	if err := os.WriteFile(keyFile, keyBytes, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HONEYPOT_DATA_KEY_PATH", keyFile)
	cfgWithFile, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfgWithFile.EnvelopeMasterKey()
	if err != nil || !bytes.Equal(got, keyBytes) {
		t.Fatalf("expected key file KEK, got len=%d err=%v", len(got), err)
	}

	// Explicit inline data_key overrides data_key_path.
	t.Setenv("HONEYPOT_DATA_KEY", "inline-dedicated-kek")
	cfgWithInline, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	gotInline, err := cfgWithInline.EnvelopeMasterKey()
	if err != nil || string(gotInline) != "inline-dedicated-kek" {
		t.Fatalf("expected inline KEK, got %q err=%v", gotInline, err)
	}

	// Misconfigured explicit data_key_path fails fast at Load.
	t.Setenv("HONEYPOT_DATA_KEY", "")
	t.Setenv("HONEYPOT_DATA_KEY_PATH", filepath.Join(dir, "nonexistent.key"))
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for missing security.data_key_path")
	}
}

package cryptoenv

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeriveKeyDomainSeparation(t *testing.T) {
	master := []byte("master-key-material-for-unit-test")
	dbKey, err := DeriveKey(master, DomainDBSecrets)
	if err != nil {
		t.Fatal(err)
	}
	aiKey, err := DeriveKey(master, DomainAISettings)
	if err != nil {
		t.Fatal(err)
	}
	pvKey, err := DeriveKey(master, DomainPreviewTicket)
	if err != nil {
		t.Fatal(err)
	}
	if dbKey == aiKey || dbKey == pvKey || aiKey == pvKey {
		t.Fatal("HKDF subkeys must be distinct across domain labels")
	}
	if _, err := DeriveKey(nil, DomainDBSecrets); !errors.Is(err, ErrEmptyMasterKey) {
		t.Fatalf("expected ErrEmptyMasterKey, got %v", err)
	}
	if _, err := DeriveKey(master, "  "); !errors.Is(err, ErrEmptyInfo) {
		t.Fatalf("expected ErrEmptyInfo, got %v", err)
	}
}

func TestEncryptDecryptAndLegacyPlaintextPassthrough(t *testing.T) {
	key, err := DeriveKey([]byte("unit-test-master"), DomainDBSecrets)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := DeriveKey([]byte("other-master"), DomainDBSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if empty, err := Encrypt(key, ""); err != nil || empty != "" {
		t.Fatalf("empty Encrypt = %q err=%v", empty, err)
	}
	first, err := Encrypt(key, "super-secret-value")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encrypt(key, "super-secret-value")
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(first) || !strings.HasPrefix(first, Prefix) {
		t.Fatalf("missing %q prefix: %q", Prefix, first)
	}
	if first == second {
		t.Fatal("repeated encryptions must use fresh nonces")
	}
	if strings.Contains(first, "super-secret-value") {
		t.Fatal("ciphertext leaked plaintext")
	}
	dec, err := Decrypt(key, first)
	if err != nil || dec != "super-secret-value" {
		t.Fatalf("Decrypt = %q err=%v", dec, err)
	}
	if _, err := Decrypt(otherKey, first); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong key expected ErrDecryptFailed, got %v", err)
	}
	// Tampered ciphertext must fail closed.
	tampered := first[:len(first)-2] + "AA"
	if tampered == first {
		tampered = first[:len(first)-2] + "BB"
	}
	if _, err := Decrypt(key, tampered); err == nil {
		t.Fatal("tampered ciphertext must fail decryption")
	}
	if _, err := Decrypt(key, Prefix+"!not-base64!"); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("bad base64 expected ErrInvalidPayload, got %v", err)
	}
	if _, err := Decrypt(key, Prefix+"YWJj"); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("short payload expected ErrInvalidPayload, got %v", err)
	}
	// Legacy plaintext passes through transparently.
	legacy, err := Decrypt(key, "legacy-plaintext-password")
	if err != nil || legacy != "legacy-plaintext-password" {
		t.Fatalf("legacy passthrough = %q err=%v", legacy, err)
	}
}

func TestLoadMasterKey(t *testing.T) {
	if got, err := LoadMasterKey("", ""); err != nil || got != nil {
		t.Fatalf("empty LoadMasterKey = %v %v", got, err)
	}
	raw32 := bytes.Repeat([]byte{0x42}, 32)
	hexKey := hex.EncodeToString(raw32)
	got, err := LoadMasterKey(hexKey, "")
	if err != nil || !bytes.Equal(got, raw32) {
		t.Fatalf("hex LoadMasterKey failed: len=%d err=%v", len(got), err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "data.key")
	if err := os.WriteFile(path, raw32, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = LoadMasterKey("", path)
	if err != nil || !bytes.Equal(got, raw32) {
		t.Fatalf("file LoadMasterKey failed: len=%d err=%v", len(got), err)
	}
	emptyPath := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(emptyPath, []byte("  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMasterKey("", emptyPath); err == nil {
		t.Fatal("empty key file must fail")
	}
	if _, err := LoadMasterKey("", filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing key file must fail")
	}
}

func TestJSONFieldAndMapHelpers(t *testing.T) {
	key, err := DeriveKey([]byte("json-test-master"), DomainDBSecrets)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"url":"https://hook.example","secret":"s3cr3t","enabled":true,"headers":{"Authorization":"Bearer xyz"}}`)
	enc, err := EncryptJSONFields(key, plain, "url", "secret")
	if err != nil {
		t.Fatal(err)
	}
	enc, err = EncryptJSONStringMapField(key, enc, "headers")
	if err != nil {
		t.Fatal(err)
	}
	// Double-encrypt must be a no-op on already encrypted fields.
	encAgain, err := EncryptJSONFields(key, enc, "url", "secret")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(encAgain, &m); err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(m["url"].(string)) || !IsEncrypted(m["secret"].(string)) {
		t.Fatalf("expected encrypted fields: %+v", m)
	}
	if strings.Contains(string(encAgain), "s3cr3t") || strings.Contains(string(encAgain), "Bearer xyz") {
		t.Fatalf("encrypted JSON leaked secret: %s", encAgain)
	}
	hdrs := m["headers"].(map[string]any)
	if !IsEncrypted(hdrs["Authorization"].(string)) {
		t.Fatalf("expected encrypted header value: %+v", hdrs)
	}
	dec, err := DecryptJSONFields(key, encAgain, "url", "secret")
	if err != nil {
		t.Fatal(err)
	}
	dec, err = DecryptJSONStringMapField(key, dec, "headers")
	if err != nil {
		t.Fatal(err)
	}
	var round map[string]any
	if err := json.Unmarshal(dec, &round); err != nil {
		t.Fatal(err)
	}
	if round["url"] != "https://hook.example" || round["secret"] != "s3cr3t" || round["headers"].(map[string]any)["Authorization"] != "Bearer xyz" {
		t.Fatalf("unexpected decrypted JSON: %+v", round)
	}
	// Plaintext legacy JSON passes through unmodified.
	leg, err := DecryptJSONFields(key, plain, "url", "secret")
	if err != nil || !bytes.Equal(leg, plain) {
		t.Fatalf("legacy JSON modified: %s err=%v", leg, err)
	}
}

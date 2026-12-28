package cryptoenv

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// Prefix marks values encrypted with envelope format enc:v1:<base64url(nonce|ciphertext)>.
	Prefix = "enc:v1:"

	// Domain-separated HKDF info labels so distinct subsystems never share derived keys.
	DomainDBSecrets     = "honeynet/db-secrets/v1"
	DomainAISettings    = "honeynet/ai-settings/v1"
	DomainPreviewTicket = "honeynet/preview-ticket/v1"

	envelopeAAD = "honeynet/envelope/v1"
	keySize     = 32
)

var (
	ErrEmptyMasterKey = errors.New("cryptoenv: master key is required")
	ErrEmptyInfo      = errors.New("cryptoenv: key derivation domain info is required")
	ErrInvalidPayload = errors.New("cryptoenv: invalid encrypted payload")
	ErrDecryptFailed  = errors.New("cryptoenv: decryption authentication failed")
)

// DeriveKey derives a 256-bit domain-separated subkey using HKDF-SHA256.
func DeriveKey(master []byte, info string) ([keySize]byte, error) {
	var out [keySize]byte
	if len(master) == 0 {
		return out, ErrEmptyMasterKey
	}
	if strings.TrimSpace(info) == "" {
		return out, ErrEmptyInfo
	}
	derived, err := hkdf.Key(sha256.New, master, nil, info, keySize)
	if err != nil {
		return out, err
	}
	copy(out[:], derived)
	return out, nil
}

// LoadMasterKey resolves a dedicated KEK from an inline value or a file path.
// A 64-character hex string is decoded into 32 raw bytes; other non-empty
// values are used verbatim (after trimming surrounding whitespace).
// Returns nil, nil when neither source is configured.
func LoadMasterKey(inlineKey, keyPath string) ([]byte, error) {
	if trimmed := strings.TrimSpace(inlineKey); trimmed != "" {
		return parseKeyMaterial(trimmed), nil
	}
	if path := strings.TrimSpace(keyPath); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read data key file %q: %w", path, err)
		}
		if len(raw) == keySize {
			return append([]byte(nil), raw...), nil
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return nil, fmt.Errorf("data key file %q is empty", path)
		}
		return parseKeyMaterial(trimmed), nil
	}
	return nil, nil
}

func parseKeyMaterial(trimmed string) []byte {
	if len(trimmed) == keySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == keySize {
			return decoded
		}
	}
	return []byte(trimmed)
}

// IsEncrypted reports whether value uses the enc:v1: envelope prefix.
func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, Prefix)
}

// Encrypt seals plaintext with AES-256-GCM and a fresh random nonce.
// Empty strings pass through unchanged so optional secret columns remain empty.
func Encrypt(key [keySize]byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(envelopeAAD))
	return Prefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an enc:v1: envelope value. Legacy values without the enc:v1:
// prefix are returned verbatim so existing plaintext rows remain readable.
func Decrypt(key [keySize]byte, value string) (string, error) {
	if !IsEncrypted(value) {
		return value, nil
	}
	encoded := strings.TrimPrefix(value, Prefix)
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", ErrInvalidPayload
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) <= gcm.NonceSize() {
		return "", ErrInvalidPayload
	}
	nonce := raw[:gcm.NonceSize()]
	ciphertext := raw[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(envelopeAAD))
	if err != nil {
		return "", ErrDecryptFailed
	}
	return string(plaintext), nil
}

// EncryptJSONFields encrypts named non-empty string fields in a JSON object.
// Already-encrypted values (enc:v1:) are left untouched to prevent double wrapping.
func EncryptJSONFields(key [keySize]byte, raw []byte, fields ...string) ([]byte, error) {
	if len(raw) == 0 || len(fields) == 0 {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw, err
	}
	changed := false
	for _, field := range fields {
		v, ok := obj[field].(string)
		if !ok || v == "" || IsEncrypted(v) {
			continue
		}
		enc, err := Encrypt(key, v)
		if err != nil {
			return nil, err
		}
		obj[field] = enc
		changed = true
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(obj)
}

// DecryptJSONFields decrypts named string fields in a JSON object, transparently
// leaving legacy plaintext values untouched.
func DecryptJSONFields(key [keySize]byte, raw []byte, fields ...string) ([]byte, error) {
	if len(raw) == 0 || len(fields) == 0 {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw, err
	}
	changed := false
	for _, field := range fields {
		v, ok := obj[field].(string)
		if !ok || !IsEncrypted(v) {
			continue
		}
		dec, err := Decrypt(key, v)
		if err != nil {
			return nil, err
		}
		obj[field] = dec
		changed = true
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(obj)
}

// EncryptJSONStringMapField encrypts every non-empty string value inside a nested
// string-map field (such as webhook headers), skipping already-encrypted entries.
func EncryptJSONStringMapField(key [keySize]byte, raw []byte, field string) ([]byte, error) {
	if len(raw) == 0 || field == "" {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw, err
	}
	sub, ok := obj[field].(map[string]any)
	if !ok || len(sub) == 0 {
		return raw, nil
	}
	changed := false
	for k, val := range sub {
		s, isStr := val.(string)
		if !isStr || s == "" || IsEncrypted(s) {
			continue
		}
		enc, err := Encrypt(key, s)
		if err != nil {
			return nil, err
		}
		sub[k] = enc
		changed = true
	}
	if !changed {
		return raw, nil
	}
	obj[field] = sub
	return json.Marshal(obj)
}

// DecryptJSONStringMapField decrypts every enc:v1: string value inside a nested
// string-map field, transparently leaving legacy plaintext entries untouched.
func DecryptJSONStringMapField(key [keySize]byte, raw []byte, field string) ([]byte, error) {
	if len(raw) == 0 || field == "" {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw, err
	}
	sub, ok := obj[field].(map[string]any)
	if !ok || len(sub) == 0 {
		return raw, nil
	}
	changed := false
	for k, val := range sub {
		s, isStr := val.(string)
		if !isStr || !IsEncrypted(s) {
			continue
		}
		dec, err := Decrypt(key, s)
		if err != nil {
			return nil, err
		}
		sub[k] = dec
		changed = true
	}
	if !changed {
		return raw, nil
	}
	obj[field] = sub
	return json.Marshal(obj)
}

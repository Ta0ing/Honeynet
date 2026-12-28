package ai

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSettingsStoreKeySeparationAndLegacyDecrypt(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&store.AISetting{}); err != nil {
		t.Fatal(err)
	}

	const legacySecret = "legacy-jwt-secret"
	legacyKey := sha256.Sum256([]byte("honeynet/ai-settings/v1\x00" + legacySecret))
	legacyCT, err := sealAPIKey(legacyKey, "sk-legacy-api-key")
	if err != nil {
		t.Fatal(err)
	}
	row := store.AISetting{
		Base:             store.Base{ID: defaultSettingsID},
		Enabled:          true,
		Provider:         "openai-compatible",
		BaseURL:          "https://api.example/v1",
		Model:            "gpt-test",
		TimeoutSeconds:   30,
		APIKeyCiphertext: legacyCT,
		Revision:         1,
	}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}

	newSubkey := sha256.Sum256([]byte("hkdf-derived-ai-subkey"))
	ss, err := NewSettingsStoreWithKey(db, newSubkey, legacySecret)
	if err != nil {
		t.Fatal(err)
	}
	// Transparent fallback decrypts legacy JWTSecret-encrypted row.
	loaded, err := ss.Load(t.Context())
	if err != nil {
		t.Fatalf("Load legacy AI settings failed: %v", err)
	}
	if loaded.Config.APIKey != "sk-legacy-api-key" {
		t.Fatalf("unexpected legacy decrypted key: %q", loaded.Config.APIKey)
	}

	// Updating re-encrypts with the new HKDF subkey (no longer readable by legacy key).
	updatedKey := "sk-rotated-api-key"
	timeout := int((45 * time.Second) / time.Second)
	if _, err := ss.Update(t.Context(), SettingsUpdate{APIKey: &updatedKey, TimeoutSeconds: &timeout}); err != nil {
		t.Fatal(err)
	}
	var after store.AISetting
	if err := db.First(&after, "id = ?", defaultSettingsID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := openAPIKey(legacyKey, after.APIKeyCiphertext); err == nil {
		t.Fatal("updated ciphertext must not decrypt with legacy JWTSecret key")
	}
	got, err := openAPIKey(newSubkey, after.APIKeyCiphertext)
	if err != nil || got != updatedKey {
		t.Fatalf("updated ciphertext decrypt = %q err=%v", got, err)
	}
}

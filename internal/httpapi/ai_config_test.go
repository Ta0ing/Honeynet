package httpapi

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/store"
)

func TestAIConfigPublishesCommittedUpdatesInOrder(t *testing.T) {
	api, db := newIngestTestAPI(t, nil)
	if err := db.AutoMigrate(&store.AISetting{}); err != nil {
		t.Fatal(err)
	}
	settings, err := aimodule.NewSettingsStore(db, "test-only")
	if err != nil {
		t.Fatal(err)
	}
	start, err := settings.LoadOrCreate(t.Context(), aimodule.Config{
		BaseURL: "https://model.example.invalid", APIKey: testPiSecret, Model: "initial",
	})
	if err != nil {
		t.Fatal(err)
	}
	api.aiSettings = settings
	api.ai, err = aimodule.NewRuntime(start.Config)
	if err != nil || api.ai.Status().Enabled {
		t.Fatalf("disabled startup: %v", err)
	}
	router := gin.New()
	router.PUT("/config", api.updateAIConfig)
	const writers = 16
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			data := fmt.Sprintf(`{"model":"fixture-%d","enabled":%t}`, i, i%2 == 0)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest("PUT", "/config", strings.NewReader(data)))
			if rec.Code != 200 || strings.Contains(rec.Body.String(), testPiSecret) {
				t.Errorf("configuration update %d failed or exposed a key (HTTP %d)", i, rec.Code)
			}
		})
	}
	wg.Wait()
	current, err := settings.Load(t.Context())
	status := api.ai.Status()
	if err != nil || current.Revision != start.Revision+writers || status.Model != current.Config.Model || status.Enabled != current.Config.Enabled {
		t.Fatalf("provider out of sync at revision %d: %v", current.Revision, err)
	}
	operationsRequest(t, router, "PUT", "/config", `{"enabled":true,"clear_api_key":true}`, 400, nil)
	if api.ai.Status() != status {
		t.Fatal("invalid settings replaced the provider")
	}
	operationsRequest(t, router, "PUT", "/config", `{"enabled":false,"clear_api_key":true}`, 200, nil)
	if current := api.ai.Status(); current.Enabled || current.HasAPIKey {
		t.Fatal("provider stayed active after explicit disable")
	}
}

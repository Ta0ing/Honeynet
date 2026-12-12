package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/config"
)

func TestLocalOrderSchema(t *testing.T) {
	a := &API{}
	if a.localOrderSchema("topics", briefingTopics("shift")) != nil {
		t.Fatal("changed shared AI request format")
	}
	a.piLocal = &aimodule.Runtime{}
	for objective, n := range map[string]int{"shift": 6, "delivery": 1, "coverage": 1} {
		topics := briefingTopics(objective)
		schema := a.localOrderSchema("topics", topics)
		values := schema["properties"].(map[string]any)["topics"].(map[string]any)["enum"].([][]string)
		seen := map[string]bool{}
		for _, order := range values {
			encoded, _ := json.Marshal(order)
			seen[string(encoded)] = true
			if len(order) != len(topics) {
				t.Fatal("incomplete order")
			}
		}
		if len(values) != n || len(seen) != n || schema["additionalProperties"] != false {
			t.Fatal("invalid schema", schema)
		}
	}
}

func TestLocalBriefingOnly(t *testing.T) {
	const secret = "synthetic-test-provider-key"
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("unexpected model request")
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": "{}"}}}})
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "model-token")
	if err = os.WriteFile(file, []byte(secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HONEYPOT_PI_LOCAL_MODEL", "local-briefing")
	t.Setenv("HONEYPOT_PI_LOCAL_PORT", port)
	t.Setenv("HONEYPOT_PI_LOCAL_KEY_FILE", file)
	t.Setenv("HONEYPOT_DATABASE_DSN", "test")
	t.Setenv("HONEYPOT_JWT_SECRET", rand.Text())
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	api := &API{}
	api.ai, err = aimodule.NewRuntime(aimodule.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if api.piProvider() != api.ai {
		t.Fatal("unconfigured provider changed")
	}
	api.piLocal, err = localBriefingProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if api.piProvider() == api.ai || !api.piProvider().Status().Configured || api.piProvider().Status().SendRawPacket || api.ai.Status().Enabled {
		t.Fatal("provider isolation lost")
	}
	if _, err = api.piProvider().AnalyzeAt(t.Context(), aimodule.Request{}, api.piProvider().Status()); err != nil {
		t.Fatal(err)
	}
	if _, err = api.ai.Analyze(context.Background(), aimodule.Request{}); err == nil || requests.Load() != 1 {
		t.Fatal("regular AI unexpectedly enabled")
	}
}

func TestLocalBriefingNeverFallsBackOnInvalidConfig(t *testing.T) {
	general, err := aimodule.NewRuntime(aimodule.Config{Enabled: true, BaseURL: "https://provider.invalid/v1", Model: "general", APIKey: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := localBriefingProvider(config.Config{}); r != nil || err != nil {
		t.Fatal("expected provider opt-in")
	}
	file := filepath.Join(t.TempDir(), "invalid")
	if err := os.WriteFile(file, []byte("example-one\nexample-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(t.TempDir(), "readable")
	if err := os.WriteFile(public, []byte("synthetic-test-provider-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []config.Config{
		{PiLocalModel: "m", PiLocalPort: "8081", PiLocalKeyFile: public},
		{PiLocalPort: "1025"},
		{PiLocalModel: "m", PiLocalPort: "443", PiLocalKeyFile: file},
		{PiLocalModel: "m", PiLocalPort: "8081@host", PiLocalKeyFile: file},
		{PiLocalModel: "m", PiLocalPort: "99999", PiLocalKeyFile: file},
		{PiLocalModel: "m", PiLocalPort: "8081", PiLocalKeyFile: file + "-missing"},
		{PiLocalModel: "m", PiLocalPort: "8081", PiLocalKeyFile: file},
	} {
		local, err := localBriefingProvider(c)
		api := &API{ai: general, piLocal: local}
		if err == nil || api.piProvider().Status().Enabled {
			t.Fatal("invalid Pi configuration must stay offline")
		}
	}
}

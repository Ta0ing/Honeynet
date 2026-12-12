package httpapi

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/config"
)

// A dedicated loopback provider only receives the selected aggregate counters.
// Single-event analysis and automated rule review continue to use the global settings.
func (a *API) piProvider() *aimodule.Runtime {
	if a.piLocal != nil {
		return a.piLocal
	}
	return a.ai
}

func briefingTopics(objective string) []string {
	if objective == "shift" {
		return []string{"alerts", "coverage", "delivery"}
	}
	return []string{objective}
}

// The local model can only choose an ordering of the requested topics. The
// server still checks every topic and receipt even if a provider ignores this.
func (a *API) localOrderSchema(key string, topics []string) map[string]any {
	if a.piLocal == nil || len(topics) == 0 || len(topics) > 3 {
		return nil
	}
	var orders [][]string
	var visit func([]string)
	visit = func(prefix []string) {
		if len(prefix) == len(topics) {
			orders = append(orders, slices.Clone(prefix))
			return
		}
		for _, topic := range topics {
			if !slices.Contains(prefix, topic) {
				visit(append(prefix, topic))
			}
		}
	}
	visit(nil)
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{key: map[string]any{"enum": orders}},
		"required":             []string{key},
		"additionalProperties": false,
	}
}

// A bad local credential must not take the management plane down or send a
// briefing to a different model. A non-nil, disabled runtime fails closed.
func localBriefingProvider(c config.Config) (*aimodule.Runtime, error) {
	if c.PiLocalPort == "" && c.PiLocalKeyFile == "" && c.PiLocalModel == "" {
		return nil, nil
	}
	unavailable := func(reason string) (*aimodule.Runtime, error) {
		disabled, _ := aimodule.NewRuntime(aimodule.Config{})
		return disabled, errors.New(reason)
	}
	port, err := strconv.ParseUint(c.PiLocalPort, 10, 16)
	if err != nil || port < 1024 || !filepath.IsAbs(c.PiLocalKeyFile) ||
		c.PiLocalModel == "" || len(c.PiLocalModel) > 128 || strings.ContainsAny(c.PiLocalModel, "\r\n") {
		return unavailable("invalid loopback model settings")
	}
	info, err := os.Lstat(c.PiLocalKeyFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 || info.Mode().Perm()&0027 != 0 {
		return unavailable("missing or invalid local model credential")
	}
	f, err := os.Open(c.PiLocalKeyFile)
	if err != nil {
		return unavailable("unreadable local model credential")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	key := strings.TrimSpace(string(b))
	if err != nil || len(b) > 8192 || len(key) < 16 || strings.IndexFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) != -1 {
		return unavailable("invalid local model credential")
	}
	local, err := aimodule.NewRuntime(aimodule.Config{
		Enabled: true, Model: c.PiLocalModel, APIKey: key,
		BaseURL: "http://127.0.0.1:" + strconv.FormatUint(port, 10) + "/v1",
	})
	if err != nil {
		return unavailable("local model settings rejected")
	}
	return local, nil
}

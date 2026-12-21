//go:build operations_integration

package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/store"
)

// No browser API fixtures. One live Agent supplies the data for the visitor,
// the operator's timelines, Pi's local report and the final human review.
func TestInteractionBrowser(t *testing.T) {
	runInteractionBrowser(t, nil)
}

func runInteractionBrowser(t *testing.T, local *aimodule.Runtime) {
	t.Helper()
	source, reason := "fallback", "unconfigured"
	if os.Getenv("HONEYPOT_DECOY_INTEGRATION") == "1" {
		source, reason = "model", "ok"
	} else {
		for _, name := range []string{"HONEYPOT_DECOY_MODEL", "HONEYPOT_DECOY_MODEL_URL", "HONEYPOT_DECOY_MODEL_KEY"} {
			t.Setenv(name, "")
		}
	}
	api, origin, events := runInteractionScenes(t, source, reason)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := filepath.Abs("../..")
	must(err)
	api.cfg.WebDist = filepath.Join(root, "web/dist")
	_, err = os.Stat(filepath.Join(api.cfg.WebDist, "index.html"))
	must(err)
	db := api.db
	must(db.AutoMigrate(
		&store.NetworkDomain{}, &store.NodeDomainBinding{},
		&store.TractionConnector{}, &store.TractionPolicy{}, &store.TractionLease{},
		&store.NetworkDevice{}, &store.DarkIPLease{}, &store.BGPPeer{}, &store.SteeringDelivery{},
		&store.CanaryBreadcrumb{},
		&store.PlatformOEMSetting{}, &store.PotTemplate{}, &store.AIAnalysis{},
		&store.OperationFollowup{}, &store.CoverageScope{}, &store.AssetMarker{}, &store.AssetMarkerHit{},
		&store.Incident{}, &store.IncidentAlert{},
	))
	must(store.EnsureDefaultNetworkDomain(db))
	api.ai, err = aimodule.NewRuntime(aimodule.Config{})
	must(err)
	api.piLocal = local
	api.aiAgent, err = api.newAIAgent()
	must(err)
	user := store.User{Base: store.NewBase(), Username: "operator", Role: "operator", Enabled: true, TokenVersion: 1, PasswordHash: "unused"}
	must(db.Create(&user).Error)
	api.tokens = NewTokenManager(rand.Text()+rand.Text(), 3*time.Minute).WithUserStore(db)
	token, _, err := api.tokens.Issue(AuthUser{ID: user.ID, Username: user.Username, Role: user.Role, TokenVersion: 1})
	must(err)
	server := httptest.NewServer(api.consoleRouter())
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "scripts/smoke-interaction-live.mjs")
	cmd.Dir, cmd.Stdin = root, strings.NewReader(token)
	review := "snapshot"
	if local != nil {
		review = "model"
	}
	cmd.Env = append(os.Environ(), "CONSOLE_URL="+server.URL, "TEST_DECOY_URL="+origin, "TEST_RESPONSE_SOURCE="+source, "TEST_PI_REVIEW="+review,
		"TEST_HTTP_EVENT="+events["http"], "TEST_SSH_EVENT="+events["ssh"], "TEST_TELNET_EVENT="+events["telnet"],
		"HONEYPOT_DECOY_MODEL_KEY=")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	must(err)
	var row store.OperationFollowup
	must(db.Where("owner_id = ? AND topic = ?", user.ID, "interaction").First(&row).Error)
	var baseline, sample followupSample
	must(json.Unmarshal(row.Baseline, &baseline))
	must(json.Unmarshal(row.CurrentSample, &sample))
	if row.RunID == nil || baseline.Source != review || row.Active != nil || row.FinishedAt == nil || row.Checks != 1 ||
		sample.Outcome != "verified" || api.ai.Status().Enabled {
		t.Fatal("interaction review incomplete or global AI changed")
	}
}

package decoy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestManagerRendersCanaryDecoyTemplatesAndPreservesOwnershipGuard(t *testing.T) {
	cases := []struct {
		decoyType string
		filename  string
		wantSubs  []string
	}{
		{
			decoyType: TypeEnv,
			filename:  ".env.production",
			wantSubs:  []string{"DB_HOST=10.99.1.5", "DB_PORT=5432", "DB_USERNAME=prod_ro", "DB_PASSWORD=S3cr3tCanary!", "API_TOKEN=tok-env-1"},
		},
		{
			decoyType: TypeSSHConfig,
			filename:  "ssh_config",
			wantSubs:  []string{"Host prod-bastion", "HostName 10.99.1.5", "Port 2222", "User prod_ro", "tok-ssh-1"},
		},
		{
			decoyType: TypeKubeconfig,
			filename:  "kubeconfig.yaml",
			wantSubs:  []string{"apiVersion: v1", "kind: Config", "https://10.99.1.5:6443", "token: S3cr3tCanary!", "tok-kube-1"},
		},
		{
			decoyType: TypeGitCredentials,
			filename:  ".git-credentials",
			wantSubs:  []string{"https://prod_ro:S3cr3tCanary!@10.99.1.5:8443/tok-git-1"},
		},
		{
			decoyType: TypeDBProfile,
			filename:  "db_profile.ini",
			wantSubs:  []string{"[production]", "host = 10.99.1.5", "port = 3306", "user = prod_ro", "password = S3cr3tCanary!"},
		},
		{
			decoyType: TypeRDPProfile,
			filename:  "corp-jump.rdp",
			wantSubs:  []string{"full address:s:10.99.1.5:3389", "username:s:prod_ro", "token=tok-rdp-1"},
		},
		{
			decoyType: TypeFile,
			filename:  "runbook.txt",
			wantSubs:  []string{"endpoint=https://10.99.1.5:8443", "username=prod_ro", "secret=S3cr3tCanary!", "canary_token=tok-file-1"},
		},
	}

	root := t.TempDir()
	manager, err := New(filepath.Join(root, "state"), func(protocol.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Shutdown()

	ports := map[string]string{
		TypeEnv:            "5432",
		TypeSSHConfig:      "2222",
		TypeKubeconfig:     "6443",
		TypeGitCredentials: "8443",
		TypeDBProfile:      "3306",
		TypeRDPProfile:     "3389",
		TypeFile:           "8443",
	}
	tokens := map[string]string{
		TypeEnv:            "tok-env-1",
		TypeSSHConfig:      "tok-ssh-1",
		TypeKubeconfig:     "tok-kube-1",
		TypeGitCredentials: "tok-git-1",
		TypeDBProfile:      "tok-db-1",
		TypeRDPProfile:     "tok-rdp-1",
		TypeFile:           "tok-file-1",
	}

	targets := make([]protocol.DecoyTarget, 0, len(cases))
	for _, tc := range cases {
		p := filepath.Join(root, "decoys", tc.filename)
		targets = append(targets, protocol.DecoyTarget{
			ID:     "canary-" + tc.decoyType,
			Name:   "Canary " + tc.decoyType,
			Type:   tc.decoyType,
			Status: "enabled",
			Config: map[string]any{
				"path":            p,
				"create_parent":   true,
				"canary_username": "prod_ro",
				"canary_secret":   "S3cr3tCanary!",
				"canary_host":     "10.99.1.5",
				"canary_port":     ports[tc.decoyType],
				"canary_token":    tokens[tc.decoyType],
			},
		})
	}

	results := manager.Apply(context.Background(), targets)
	if len(results) != len(cases) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(cases))
	}
	for i, tc := range cases {
		if !results[i].Success || results[i].Status != "monitoring" {
			t.Fatalf("%s Apply() failed: %#v", tc.decoyType, results[i])
		}
		raw, err := os.ReadFile(results[i].ManagedPath)
		if err != nil {
			t.Fatalf("read %s: %v", tc.decoyType, err)
		}
		text := string(raw)
		for _, sub := range tc.wantSubs {
			if !strings.Contains(text, sub) {
				t.Errorf("%s content missing %q:\n%s", tc.decoyType, sub, text)
			}
		}
	}

	// Tamper with one canary file; SHA-256 ownership guard must preserve it on removal,
	// while removing all untouched Agent-owned canary files cleanly.
	tamperedPath := results[0].ManagedPath
	untouchedPath := results[1].ManagedPath
	if err := os.WriteFile(tamperedPath, []byte("attacker-modified"), 0600); err != nil {
		t.Fatal(err)
	}

	manager.Apply(context.Background(), nil)

	if _, err := os.Stat(tamperedPath); err != nil {
		t.Fatalf("tampered canary evidence should be preserved: %v", err)
	}
	if _, err := os.Stat(untouchedPath); !os.IsNotExist(err) {
		t.Fatalf("untouched Agent-owned canary should be removed: %v", err)
	}
}

func TestManagerCanaryExplicitContentOverridesTemplate(t *testing.T) {
	root := t.TempDir()
	manager, err := New(filepath.Join(root, "state"), func(protocol.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Shutdown()

	p := filepath.Join(root, "custom.env")
	target := protocol.DecoyTarget{
		ID:     "canary-custom",
		Name:   "Custom Env",
		Type:   TypeEnv,
		Status: "enabled",
		Config: map[string]any{
			"path":    p,
			"content": "CUSTOM_API_KEY=canary-custom-123\n",
		},
	}
	res := manager.Apply(context.Background(), []protocol.DecoyTarget{target})
	if len(res) != 1 || !res[0].Success {
		t.Fatalf("Apply() = %#v", res)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "CUSTOM_API_KEY=canary-custom-123\n" {
		t.Fatalf("got %q, want explicit content", string(raw))
	}
}

package decoy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/decoyconfig"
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
			wantSubs:  []string{"DB_HOST=10.99.1.5", "DB_PORT=5432", "DB_USERNAME=prod_ro", "DB_PASSWORD=S3cr3tCanary!", "API_TOKEN=sk_live_env_1"},
		},
		{
			decoyType: TypeSSHConfig,
			filename:  "ssh_config",
			wantSubs:  []string{"Host prod-bastion", "HostName 10.99.1.5", "Port 2222", "User prod_ro", "IdentityFile ", "_id_ed25519", "IdentitiesOnly yes"},
		},
		{
			decoyType: TypeKubeconfig,
			filename:  "kubeconfig.yaml",
			wantSubs:  []string{"apiVersion: v1", "kind: Config", "https://10.99.1.5:6443", "token: S3cr3tCanary!"},
		},
		{
			decoyType: TypeGitCredentials,
			filename:  ".git-credentials",
			wantSubs:  []string{"https://prod_ro:S3cr3tCanary!@10.99.1.5:8443"},
		},
		{
			decoyType: TypeDBProfile,
			filename:  "db_profile.ini",
			wantSubs:  []string{"[production]", "host = 10.99.1.5", "port = 3306", "user = prod_ro", "password = S3cr3tCanary!"},
		},
		{
			decoyType: TypeRDPProfile,
			filename:  "corp-jump.rdp",
			wantSubs:  []string{"full address:s:10.99.1.5:3389", "username:s:prod_ro", "authentication level:i:2"},
		},
		{
			decoyType: TypeFile,
			filename:  "runbook.txt",
			wantSubs:  []string{"endpoint=https://10.99.1.5:8443", "username=prod_ro", "secret=S3cr3tCanary!", "api_key=sk_live_file_1"},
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
		TypeEnv:            "sk_live_env_1",
		TypeSSHConfig:      "sk_live_ssh_1",
		TypeKubeconfig:     "sk_live_kube_1",
		TypeGitCredentials: "glpat-git1234567890",
		TypeDBProfile:      "sk_live_db_1",
		TypeRDPProfile:     "sk_live_rdp_1",
		TypeFile:           "sk_live_file_1",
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

func TestManagerDeploysAndCleansUpCompanionSSHPrivateKey(t *testing.T) {
	root := t.TempDir()
	manager, err := New(filepath.Join(root, "state"), func(protocol.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Shutdown()

	cfgPath := filepath.Join(root, "ssh", "ssh_config_bastion")
	keyPath := cfgPath + "_id_ed25519"
	fakePEM := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQ==\n-----END OPENSSH PRIVATE KEY-----\n"

	target := protocol.DecoyTarget{
		ID:     "canary-ssh-keypair",
		Name:   "Prod Bastion SSH",
		Type:   TypeSSHConfig,
		Status: "enabled",
		Config: map[string]any{
			"path":                   cfgPath,
			"create_parent":          true,
			"canary_username":        "ops_7f8e9a0b",
			"canary_host":            "10.88.1.10",
			"canary_port":            "22",
			"canary_ssh_private_key": fakePEM,
		},
	}

	res := manager.Apply(context.Background(), []protocol.DecoyTarget{target})
	if len(res) != 1 || !res[0].Success {
		t.Fatalf("Apply() failed: %#v", res)
	}
	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read ssh_config: %v", err)
	}
	if !strings.Contains(string(cfgRaw), "IdentityFile "+keyPath) {
		t.Fatalf("ssh_config did not reference companion key %s:\n%s", keyPath, cfgRaw)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat companion key: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0600 {
		t.Fatalf("companion key perm = %04o, want 0600", perm)
	}
	keyRaw, err := os.ReadFile(keyPath)
	if err != nil || string(keyRaw) != fakePEM {
		t.Fatalf("unexpected companion key content: %q, err=%v", keyRaw, err)
	}

	// Removing untouched decoy removes BOTH ssh_config and companion private key cleanly.
	manager.Apply(context.Background(), nil)
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected ssh_config removed, got %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expected untouched companion key removed, got %v", err)
	}

	// Re-apply, then tamper with companion key -> removal must preserve tampered companion key as evidence!
	res = manager.Apply(context.Background(), []protocol.DecoyTarget{target})
	if len(res) != 1 || !res[0].Success {
		t.Fatalf("re-Apply() failed: %#v", res)
	}
	if err := os.WriteFile(keyPath, []byte("attacker-tampered-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.Apply(context.Background(), nil)
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected tampered companion key preserved as evidence, got %v", err)
	}
}

func TestManagerLifecycleAndProcActorForNewCanaryTemplates(t *testing.T) {
	cases := []struct {
		decoyType string
		relPath   string
		port      string
		token     string
		wantSubs  []string
	}{
		{
			decoyType: TypeAWSCredentials,
			relPath:   ".aws/credentials",
			port:      "8443",
			token:     "AKIAIOSFODNN7EXAMPLE",
			wantSubs:  []string{"[default]", "[prod-readonly]", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "aws_secret_access_key = S3cr3tCanary!", "https://10.99.1.5:8443"},
		},
		{
			decoyType: TypeDockerConfig,
			relPath:   ".docker/config.json",
			port:      "5443",
			token:     "dckr_pat_example123",
			wantSubs:  []string{`"10.99.1.5:5443"`, `"identitytoken": "dckr_pat_example123"`},
		},
		{
			decoyType: TypeSpringApplicationYML,
			relPath:   "application-prod.yml",
			port:      "3307",
			token:     "jwt_secret_canary_99",
			wantSubs:  []string{"jdbc:mysql://10.99.1.5:3307/prod_core", "redis:", "nacos:", "jwt_secret_canary_99", "S3cr3tCanary!"},
		},
		{
			decoyType: TypeShellHistory,
			relPath:   ".bash_history",
			port:      "3309",
			token:     "sk_live_hist_12345",
			wantSubs:  []string{"ssh ", "mysql ", "curl ", "kubectl ", "10.99.1.5", "3309", "prod_ro", "S3cr3tCanary!", "sk_live_hist_12345"},
		},
		{
			decoyType: TypeNPMRC,
			relPath:   ".npmrc",
			port:      "4873",
			token:     "npm_canary_tok_987",
			wantSubs:  []string{"@corp:registry=https://10.99.1.5:4873/repository/npm-private/", ":_authToken=npm_canary_tok_987", ":username=prod_ro"},
		},
		{
			decoyType: TypeTerraformTFState,
			relPath:   "terraform.tfstate",
			port:      "5433",
			token:     "tf_api_canary_456",
			wantSubs:  []string{`"version": 4`, `"address": "10.99.1.5"`, `"port": 5433`, `"password": "S3cr3tCanary!"`, `"value": "tf_api_canary_456"`},
		},
	}

	root := t.TempDir()
	events := make(chan protocol.Event, 16)
	manager, err := New(filepath.Join(root, "state"), func(ev protocol.Event) { events <- ev })
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Shutdown()

	targets := make([]protocol.DecoyTarget, 0, len(cases))
	for _, tc := range cases {
		p := filepath.Join(root, "home", "ops", tc.relPath)
		targets = append(targets, protocol.DecoyTarget{
			ID:     "new-" + tc.decoyType,
			Name:   "Canary " + tc.decoyType,
			Type:   tc.decoyType,
			Status: "enabled",
			Config: map[string]any{
				"path":            p,
				"create_parent":   true,
				"canary_username": "prod_ro",
				"canary_secret":   "S3cr3tCanary!",
				"canary_host":     "10.99.1.5",
				"canary_port":     tc.port,
				"canary_token":    tc.token,
			},
		})
	}

	results := manager.Apply(context.Background(), targets)
	if len(results) != len(cases) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(cases))
	}
	for i, tc := range cases {
		res := results[i]
		if !res.Success || res.Status != "monitoring" {
			t.Fatalf("%s Apply() failed: %#v", tc.decoyType, res)
		}
		info, err := os.Stat(res.ManagedPath)
		if err != nil {
			t.Fatalf("stat %s: %v", tc.decoyType, err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Fatalf("%s perm = %04o, want 0600", tc.decoyType, perm)
		}
		raw, err := os.ReadFile(res.ManagedPath)
		if err != nil {
			t.Fatalf("read %s: %v", tc.decoyType, err)
		}
		wantBytes := decoyconfig.RenderCanary(tc.decoyType, targets[i].ID, targets[i].Name, decoyconfig.Spec{
			Path:           res.ManagedPath,
			CanaryUsername: "prod_ro",
			CanarySecret:   "S3cr3tCanary!",
			CanaryHost:     "10.99.1.5",
			CanaryPort:     tc.port,
			CanaryToken:    tc.token,
		})
		if string(raw) != string(wantBytes) {
			t.Fatalf("%s agent output drifted from decoyconfig.RenderCanary:\ngot:\n%s\nwant:\n%s", tc.decoyType, raw, wantBytes)
		}
		text := string(raw)
		for _, sub := range tc.wantSubs {
			if !strings.Contains(text, sub) {
				t.Errorf("%s content missing %q:\n%s", tc.decoyType, sub, text)
			}
		}
		for _, forbidden := range []string{"cny_", "canary_token=", "token=sk_live_", "hn-canary-"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("%s leaked giveaway marker %q:\n%s", tc.decoyType, forbidden, text)
			}
		}
		if tc.decoyType == TypeDockerConfig {
			var doc struct {
				Auths map[string]struct {
					Auth string `json:"auth"`
				} `json:"auths"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("docker_config JSON invalid: %v", err)
			}
			decoded, err := base64.StdEncoding.DecodeString(doc.Auths["10.99.1.5:5443"].Auth)
			if err != nil || string(decoded) != "prod_ro:S3cr3tCanary!" {
				t.Fatalf("docker_config auth decoded = %q, err=%v", decoded, err)
			}
		}

		// Verify realistic local reader processes are NOT misclassified as maintenance actors
		// and emit clean decoy.<type> events via Manager.processHit.
		actor := &AccessActor{PID: 4200 + i, Comm: "cat", Exe: "/bin/cat", Cmdline: "cat " + res.ManagedPath}
		if IsMaintenanceActor(actor) {
			t.Fatalf("reader actor for %s was wrongly classified as maintenance", tc.decoyType)
		}
		manager.mu.Lock()
		inst := manager.instances[targets[i].ID]
		manager.mu.Unlock()
		manager.processHit(inst, targets[i], false, true, res.ManagedPath, "opened", actor)
		select {
		case ev := <-events:
			if ev.EventType != "decoy."+tc.decoyType || ev.Payload["actor_comm"] != "cat" {
				t.Fatalf("unexpected event for %s: %#v", tc.decoyType, ev)
			}
			if _, hasMaint := ev.Payload["maintenance_actor"]; hasMaint {
				t.Fatalf("unexpected maintenance_actor tag for %s: %#v", tc.decoyType, ev.Payload)
			}
		default:
			t.Fatalf("expected decoy.%s event for reader actor", tc.decoyType)
		}
	}

	// Verify tamper preservation on one new template and clean removal of untouched others.
	tamperedPath := results[0].ManagedPath
	untouchedPath := results[1].ManagedPath
	if err := os.WriteFile(tamperedPath, []byte("attacker-modified\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.Apply(context.Background(), nil)
	if _, err := os.Stat(tamperedPath); err != nil {
		t.Fatalf("tampered aws_credentials should be preserved: %v", err)
	}
	if _, err := os.Stat(untouchedPath); !os.IsNotExist(err) {
		t.Fatalf("untouched docker_config should be removed: %v", err)
	}
}

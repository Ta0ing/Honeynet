package decoyconfig

import (
	"strings"
	"testing"
)

func TestParseCredentialAndRender(t *testing.T) {
	spec, err := Parse("credential", []byte(`{"path":"/opt/app/.env","username":"backup","password":"fake-secret","create_parent":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Mode != "0600" || !spec.CreateParent {
		t.Fatalf("unexpected normalized spec: %#v", spec)
	}
	content := string(Render("credential", "decoy-1", "Database backup", spec))
	if !strings.Contains(content, "DB_USERNAME=backup") || !strings.Contains(content, "honeynet-decoy-decoy-1") {
		t.Fatalf("unexpected rendered content: %q", content)
	}
}

func TestParseNetworkToken(t *testing.T) {
	spec, err := Parse("network", []byte(`{"token":"db-backup-token-2026","description":"嵌入连接串"}`))
	if err != nil || spec.Token != "db-backup-token-2026" {
		t.Fatalf("Parse(network) = %#v, %v", spec, err)
	}
}

func TestParseAcceptsWindowsPathOnAnyServerPlatform(t *testing.T) {
	spec, err := Parse("file", []byte(`{"path":"C:\\ProgramData\\Honeynet\\decoys\\report.txt"}`))
	if err != nil || spec.Path != `C:\ProgramData\Honeynet\decoys\report.txt` {
		t.Fatalf("Parse(Windows path) = %#v, %v", spec, err)
	}
	if _, err := Parse("file", []byte(`{"path":"C:\\"}`)); err == nil {
		t.Fatal("Parse accepted a Windows volume root")
	}
}

func TestParseRejectsUnsafeConfigs(t *testing.T) {
	tests := map[string]struct {
		kind string
		raw  string
	}{
		"relative path":  {"file", `{"path":"relative.txt"}`},
		"root path":      {"file", `{"path":"/"}`},
		"unsafe mode":    {"file", `{"path":"/tmp/decoy","mode":"0777"}`},
		"unknown field":  {"file", `{"path":"/tmp/decoy","command":"id"}`},
		"missing secret": {"credential", `{"path":"/tmp/.env","username":"admin"}`},
		"short token":    {"network", `{"token":"short"}`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(test.kind, []byte(test.raw)); err == nil {
				t.Fatal("Parse accepted unsafe config")
			}
		})
	}
}

func TestRenderCanaryWatermarkFreeAndCompanionSSHKey(t *testing.T) {
	pemKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n"
	sshSpec, err := Parse("ssh_config", []byte(`{"path":"/opt/ops/ssh_config","canary_username":"ops_7f8e9a0b","canary_host":"10.20.30.40","canary_port":"2222","canary_ssh_private_key":`+`"`+strings.ReplaceAll(pemKey, "\n", `\n`)+`"}`))
	if err != nil {
		t.Fatalf("Parse(ssh_config with canary_ssh_private_key): %v", err)
	}
	if !strings.HasSuffix(sshSpec.CanarySSHPrivateKey, "\n") {
		t.Fatalf("expected normalized trailing newline on CanarySSHPrivateKey")
	}
	if got := CompanionSSHKeyPath(sshSpec.Path); got != "/opt/ops/ssh_config_id_ed25519" {
		t.Fatalf("CompanionSSHKeyPath() = %q", got)
	}
	sshText := string(RenderCanary("ssh_config", "id1", "Bastion SSH", sshSpec))
	if !strings.Contains(sshText, "IdentityFile /opt/ops/ssh_config_id_ed25519") || !strings.Contains(sshText, "IdentitiesOnly yes") {
		t.Fatalf("ssh_config missing companion IdentityFile:\n%s", sshText)
	}

	for _, kind := range []string{"env", "ssh_config", "kubeconfig", "git_credentials", "db_profile", "rdp_profile", "file"} {
		rendered := string(RenderCanary(kind, "9f8e7d6c", "Prod Config", Spec{
			Path:           "/opt/app/cfg_" + kind,
			CanaryUsername: "svc_a1b2c3d4",
			CanarySecret:   "Kp9$mVx2!qLz8_wR4nYt",
			CanaryToken:    "sk_live_9a8B7c6D5e4F3g2H1j0K",
			CanaryHost:     "10.20.30.40",
		}))
		for _, forbidden := range []string{"cny_", "canary_token=", "token=sk_live_", "hn-canary-"} {
			if strings.Contains(rendered, forbidden) {
				t.Fatalf("RenderCanary(%s) leaked giveaway marker %q:\n%s", kind, forbidden, rendered)
			}
		}
	}
}

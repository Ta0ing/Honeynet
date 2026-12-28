package decoy

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/decoyconfig"
)

// Supported Canary-templated decoy types rendered locally on the Agent.
const (
	TypeFile                 = "file"
	TypeEnv                  = decoyconfig.KindEnv
	TypeSSHConfig            = decoyconfig.KindSSHConfig
	TypeKubeconfig           = decoyconfig.KindKubeconfig
	TypeGitCredentials       = decoyconfig.KindGitCredentials
	TypeDBProfile            = decoyconfig.KindDBProfile
	TypeRDPProfile           = decoyconfig.KindRDPProfile
	TypeAWSCredentials       = decoyconfig.KindAWSCredentials
	TypeDockerConfig         = decoyconfig.KindDockerConfig
	TypeSpringApplicationYML = decoyconfig.KindSpringApplicationYML
	TypeShellHistory         = decoyconfig.KindShellHistory
	TypeNPMRC                = decoyconfig.KindNPMRC
	TypeTerraformTFState     = decoyconfig.KindTerraformTFState
)

type canaryFields struct {
	Username      string
	Secret        string
	Host          string
	Port          string
	Token         string
	SSHPrivateKey string
}

func isCanaryTemplateType(kind string) bool {
	return decoyconfig.IsCanaryTemplateKind(kind)
}

func hasCanaryConfig(cfg map[string]any) bool {
	for k := range cfg {
		if strings.HasPrefix(k, "canary_") {
			return true
		}
	}
	return false
}

// parseTargetSpec parses a DecoyTarget into a decoyconfig.Spec plus rendered
// file content and file mode. Legacy types without canary_* keys delegate
// directly to decoyconfig.ParseMap/Render for 100% backward compatibility.
func parseTargetSpec(target protocol.DecoyTarget) (decoyconfig.Spec, []byte, uint32, error) {
	if !isCanaryTemplateType(target.Type) && !hasCanaryConfig(target.Config) {
		spec, err := decoyconfig.ParseMap(target.Type, target.Config)
		if err != nil {
			return decoyconfig.Spec{}, nil, 0, err
		}
		if target.Type == "network" {
			return spec, nil, 0, nil
		}
		mode, err := decoyconfig.FileMode(spec)
		if err != nil {
			return decoyconfig.Spec{}, nil, 0, err
		}
		return spec, decoyconfig.Render(target.Type, target.ID, target.Name, spec), mode, nil
	}

	if target.Type != TypeFile && target.Type != "credential" && !isCanaryTemplateType(target.Type) {
		return decoyconfig.Spec{}, nil, 0, errors.New("unsupported decoy type")
	}

	spec, canary, err := parseCanarySpec(target.Type, target.Config)
	if err != nil {
		return decoyconfig.Spec{}, nil, 0, err
	}
	mode, err := decoyconfig.FileMode(spec)
	if err != nil {
		return decoyconfig.Spec{}, nil, 0, err
	}
	content := renderCanaryContent(target.Type, target.ID, target.Name, spec, canary)
	return spec, content, mode, nil
}

func parseCanarySpec(kind string, cfg map[string]any) (decoyconfig.Spec, canaryFields, error) {
	if cfg == nil {
		return decoyconfig.Spec{}, canaryFields{}, errors.New("decoy config is required")
	}
	str := func(key string) string {
		v, ok := cfg[key]
		if !ok || v == nil {
			return ""
		}
		switch typed := v.(type) {
		case string:
			return strings.TrimSpace(typed)
		case int:
			return strconv.Itoa(typed)
		case int64:
			return strconv.FormatInt(typed, 10)
		case float64:
			return strconv.FormatInt(int64(typed), 10)
		default:
			return strings.TrimSpace(fmt.Sprint(typed))
		}
	}
	rawStr := func(key string) string {
		if v, ok := cfg[key].(string); ok {
			return v
		}
		return ""
	}
	boolVal := func(key string) (bool, error) {
		v, ok := cfg[key]
		if !ok || v == nil {
			return false, nil
		}
		b, ok := v.(bool)
		if !ok {
			return false, fmt.Errorf("%s must be a boolean", key)
		}
		return b, nil
	}

	createParent, err := boolVal("create_parent")
	if err != nil {
		return decoyconfig.Spec{}, canaryFields{}, err
	}
	monitorExisting, err := boolVal("monitor_existing")
	if err != nil {
		return decoyconfig.Spec{}, canaryFields{}, err
	}

	spec := decoyconfig.Spec{
		Path:            cleanCanaryPath(str("path")),
		Content:         rawStr("content"),
		Marker:          str("marker"),
		Username:        str("username"),
		Password:        str("password"),
		Mode:            str("mode"),
		CreateParent:    createParent,
		MonitorExisting: monitorExisting,
	}
	if spec.Path == "" || spec.Path == "." || len(spec.Path) > 4096 || strings.ContainsRune(spec.Path, 0) {
		return decoyconfig.Spec{}, canaryFields{}, errors.New("path must be a non-root absolute file path")
	}
	if len(spec.Content) > decoyconfig.MaxContentBytes {
		return decoyconfig.Spec{}, canaryFields{}, fmt.Errorf("content exceeds %d bytes", decoyconfig.MaxContentBytes)
	}
	if spec.Mode == "" {
		if kind == TypeFile {
			spec.Mode = "0644"
		} else {
			spec.Mode = "0600"
		}
	}
	mode, err := decoyconfig.FileMode(spec)
	if err != nil || (mode != 0400 && mode != 0440 && mode != 0600 && mode != 0640 && mode != 0644) {
		return decoyconfig.Spec{}, canaryFields{}, errors.New("mode must be one of 0400, 0440, 0600, 0640 or 0644")
	}

	sshKey := strings.TrimSpace(strings.ReplaceAll(rawStr("canary_ssh_private_key"), "\r\n", "\n"))
	if sshKey != "" {
		if len(sshKey) > decoyconfig.MaxSSHPrivateKeyBytes || strings.ContainsRune(sshKey, 0) || !strings.Contains(sshKey, "PRIVATE KEY-----") {
			return decoyconfig.Spec{}, canaryFields{}, errors.New("canary_ssh_private_key must be a valid PEM private key within size limits")
		}
		sshKey += "\n"
	}
	spec.CanarySSHPrivateKey = sshKey

	canary := canaryFields{
		Username:      firstNonEmpty(str("canary_username"), spec.Username),
		Secret:        firstNonEmpty(str("canary_secret"), spec.Password),
		Host:          str("canary_host"),
		Port:          str("canary_port"),
		Token:         firstNonEmpty(str("canary_token"), spec.Marker),
		SSHPrivateKey: sshKey,
	}
	for _, field := range []string{canary.Username, canary.Secret, canary.Host, canary.Port, canary.Token} {
		if len(field) > 512 || strings.ContainsAny(field, "\r\n\x00") {
			return decoyconfig.Spec{}, canaryFields{}, errors.New("canary config field contains invalid characters or exceeds length limit")
		}
	}
	return spec, canary, nil
}

func renderCanaryContent(kind, id, name string, spec decoyconfig.Spec, c canaryFields) []byte {
	if spec.Content != "" {
		return []byte(spec.Content)
	}
	shortID := strings.TrimSpace(id)
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	if shortID == "" {
		shortID = "prod01"
	}
	token := firstNonEmpty(c.Token, "sk_live_"+shortID)
	user := firstNonEmpty(c.Username, "svc_deploy")
	secret := firstNonEmpty(c.Secret, "Prod#"+shortID+"!9xQv")
	host := firstNonEmpty(c.Host, "10.240.12.18")

	switch kind {
	case TypeEnv:
		port := firstNonEmpty(c.Port, "5432")
		apiTok := firstNonEmpty(c.Token, secret)
		return []byte(fmt.Sprintf(
			"# %s\nAPP_ENV=production\nDB_HOST=%s\nDB_PORT=%s\nDB_USERNAME=%s\nDB_PASSWORD=%s\nAPI_TOKEN=%s\n",
			name, host, port, user, secret, apiTok,
		))
	case TypeSSHConfig:
		port := firstNonEmpty(c.Port, "22")
		identityPath := decoyconfig.CompanionSSHKeyPath(spec.Path)
		return []byte(fmt.Sprintf(
			"# %s\nHost prod-bastion\n    HostName %s\n    Port %s\n    User %s\n    IdentityFile %s\n    IdentitiesOnly yes\n    ServerAliveInterval 60\n",
			name, host, port, user, identityPath,
		))
	case TypeKubeconfig:
		port := firstNonEmpty(c.Port, "6443")
		kubeTok := firstNonEmpty(c.Secret, c.Token, token)
		return []byte(fmt.Sprintf(
			"# %s\napiVersion: v1\nkind: Config\ncurrent-context: prod-cluster\nclusters:\n- name: prod-cluster\n  cluster:\n    server: https://%s:%s\n    insecure-skip-tls-verify: true\ncontexts:\n- name: prod-cluster\n  context:\n    cluster: prod-cluster\n    user: %s\nusers:\n- name: %s\n  user:\n    token: %s\n",
			name, host, port, user, user, kubeTok,
		))
	case TypeGitCredentials:
		port := c.Port
		hostPort := host
		if port != "" && port != "443" {
			hostPort = host + ":" + port
		}
		return []byte(fmt.Sprintf("https://%s:%s@%s\n", user, secret, hostPort))
	case TypeDBProfile:
		port := firstNonEmpty(c.Port, "5432")
		return []byte(fmt.Sprintf(
			"# %s\n[production]\nhost = %s\nport = %s\nuser = %s\npassword = %s\ndatabase = prod_core\nsslmode = require\n",
			name, host, port, user, secret,
		))
	case TypeRDPProfile:
		port := firstNonEmpty(c.Port, "3389")
		return []byte(fmt.Sprintf(
			"full address:s:%s:%s\nusername:s:%s\nprompt for credentials:i:1\nadministrative session:i:1\nauthentication level:i:2\nscreen mode id:i:2\n",
			host, port, user,
		))
	case TypeAWSCredentials, TypeDockerConfig, TypeSpringApplicationYML, TypeShellHistory, TypeNPMRC, TypeTerraformTFState:
		renderSpec := spec
		renderSpec.CanaryUsername = c.Username
		renderSpec.CanarySecret = c.Secret
		renderSpec.CanaryHost = host
		renderSpec.CanaryPort = c.Port
		renderSpec.CanaryToken = c.Token
		renderSpec.CanarySSHPrivateKey = c.SSHPrivateKey
		return decoyconfig.RenderCanary(kind, id, name, renderSpec)
	default:
		port := firstNonEmpty(c.Port, "443")
		apiKey := firstNonEmpty(c.Token, secret)
		return []byte(fmt.Sprintf(
			"# %s\nendpoint=https://%s:%s\nusername=%s\nsecret=%s\napi_key=%s\n",
			name, host, port, user, secret, apiKey,
		))
	}
}

func cleanCanaryPath(value string) string {
	if strings.HasPrefix(value, "/") {
		return path.Clean(value)
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

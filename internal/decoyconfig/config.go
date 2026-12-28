package decoyconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

const (
	MaxConfigBytes        = 128 << 10
	MaxContentBytes       = 64 << 10
	MaxSSHPrivateKeyBytes = 8 << 10
)

// Supported Canary template kinds.
const (
	KindEnv                  = "env"
	KindSSHConfig            = "ssh_config"
	KindKubeconfig           = "kubeconfig"
	KindGitCredentials       = "git_credentials"
	KindDBProfile            = "db_profile"
	KindRDPProfile           = "rdp_profile"
	KindAWSCredentials       = "aws_credentials"
	KindDockerConfig         = "docker_config"
	KindSpringApplicationYML = "spring_application_yml"
	KindShellHistory         = "shell_history"
	KindNPMRC                = "npmrc"
	KindTerraformTFState     = "terraform_tfstate"
)

type Spec struct {
	Path                string `json:"path,omitempty"`
	Content             string `json:"content,omitempty"`
	Marker              string `json:"marker,omitempty"`
	Username            string `json:"username,omitempty"`
	Password            string `json:"password,omitempty"`
	Mode                string `json:"mode,omitempty"`
	CreateParent        bool   `json:"create_parent,omitempty"`
	MonitorExisting     bool   `json:"monitor_existing,omitempty"`
	Token               string `json:"token,omitempty"`
	Description         string `json:"description,omitempty"`
	CanaryUsername      string `json:"canary_username,omitempty"`
	CanarySecret        string `json:"canary_secret,omitempty"`
	CanaryHost          string `json:"canary_host,omitempty"`
	CanaryPort          string `json:"canary_port,omitempty"`
	CanaryToken         string `json:"canary_token,omitempty"`
	CanarySSHPrivateKey string `json:"canary_ssh_private_key,omitempty"`
}

// CompanionSSHKeyPath returns the companion OpenSSH private key path deployed
// alongside an ssh_config decoy file (mode 0600), or the conventional default
// path when no explicit decoy path is configured.
func CompanionSSHKeyPath(decoyPath string) string {
	trimmed := strings.TrimSpace(decoyPath)
	if trimmed == "" {
		return "~/.ssh/id_ed25519_prod"
	}
	return trimmed + "_id_ed25519"
}

func IsCanaryTemplateKind(kind string) bool {
	switch kind {
	case KindEnv, KindSSHConfig, KindKubeconfig, KindGitCredentials, KindDBProfile, KindRDPProfile,
		KindAWSCredentials, KindDockerConfig, KindSpringApplicationYML, KindShellHistory, KindNPMRC, KindTerraformTFState:
		return true
	default:
		return false
	}
}

func ValidKind(kind string) bool {
	switch kind {
	case "credential", "file", "network":
		return true
	default:
		return IsCanaryTemplateKind(kind)
	}
}

func Parse(kind string, raw []byte) (Spec, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > MaxConfigBytes || trimmed[0] != '{' {
		return Spec{}, fmt.Errorf("config must be a JSON object no larger than %d bytes", MaxConfigBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var spec Spec
	if err := decoder.Decode(&spec); err != nil {
		return Spec{}, fmt.Errorf("decode decoy config: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Spec{}, errors.New("decoy config must contain exactly one JSON object")
	}
	if err := normalize(kind, &spec); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

func ParseMap(kind string, config map[string]any) (Spec, error) {
	raw, err := json.Marshal(config)
	if err != nil {
		return Spec{}, err
	}
	return Parse(kind, raw)
}

func Canonical(spec Spec) []byte {
	raw, _ := json.Marshal(spec)
	return raw
}

func FileMode(spec Spec) (uint32, error) {
	value, err := strconv.ParseUint(spec.Mode, 8, 32)
	if err != nil {
		return 0, errors.New("mode must be an octal file mode")
	}
	return uint32(value), nil
}

func Render(kind, id, name string, spec Spec) []byte {
	if spec.Content != "" {
		return []byte(spec.Content)
	}
	if IsCanaryTemplateKind(kind) || spec.hasCanaryFields() {
		return RenderCanary(kind, id, name, spec)
	}
	marker := spec.Marker
	if marker == "" {
		marker = "honeynet-decoy-" + id
	}
	if kind == "credential" {
		return []byte(fmt.Sprintf("# %s\n# Managed deception credential; not a production secret.\nDB_USERNAME=%s\nDB_PASSWORD=%s\nHONEYNET_MARKER=%s\n", name, spec.Username, spec.Password, marker))
	}
	return []byte(fmt.Sprintf("%s\nHoneynet managed decoy document.\nmarker=%s\n", name, marker))
}

func (s Spec) hasCanaryFields() bool {
	return s.CanaryUsername != "" || s.CanarySecret != "" || s.CanaryHost != "" || s.CanaryPort != "" || s.CanaryToken != "" || s.CanarySSHPrivateKey != ""
}

// RenderCanary renders deterministic, watermark-free synthetic credential bait
// files matching the Agent decoy template renderer.
func RenderCanary(kind, id, name string, spec Spec) []byte {
	if spec.Content != "" {
		return []byte(spec.Content)
	}
	first := func(values ...string) string {
		for _, v := range values {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	shortID := strings.TrimSpace(id)
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	if shortID == "" {
		shortID = "prod01"
	}
	token := first(spec.CanaryToken, spec.Marker, "sk_live_"+shortID)
	user := first(spec.CanaryUsername, spec.Username, "svc_deploy")
	secret := first(spec.CanarySecret, spec.Password, "Prod#"+shortID+"!9xQv")
	host := first(spec.CanaryHost, "192.0.2.40")
	switch kind {
	case "env":
		port := first(spec.CanaryPort, "5432")
		apiTok := first(spec.CanaryToken, secret)
		return []byte(fmt.Sprintf("# %s\nAPP_ENV=production\nDB_HOST=%s\nDB_PORT=%s\nDB_USERNAME=%s\nDB_PASSWORD=%s\nAPI_TOKEN=%s\n", name, host, port, user, secret, apiTok))
	case "ssh_config":
		port := first(spec.CanaryPort, "22")
		identityPath := CompanionSSHKeyPath(spec.Path)
		return []byte(fmt.Sprintf("# %s\nHost prod-bastion\n    HostName %s\n    Port %s\n    User %s\n    IdentityFile %s\n    IdentitiesOnly yes\n    ServerAliveInterval 60\n", name, host, port, user, identityPath))
	case "kubeconfig":
		port := first(spec.CanaryPort, "6443")
		kubeTok := first(spec.CanarySecret, spec.CanaryToken, token)
		return []byte(fmt.Sprintf("# %s\napiVersion: v1\nkind: Config\ncurrent-context: prod-cluster\nclusters:\n- name: prod-cluster\n  cluster:\n    server: https://%s:%s\n    insecure-skip-tls-verify: true\ncontexts:\n- name: prod-cluster\n  context:\n    cluster: prod-cluster\n    user: %s\nusers:\n- name: %s\n  user:\n    token: %s\n", name, host, port, user, user, kubeTok))
	case "git_credentials":
		hostPort := host
		if spec.CanaryPort != "" && spec.CanaryPort != "443" {
			hostPort = host + ":" + spec.CanaryPort
		}
		return []byte(fmt.Sprintf("https://%s:%s@%s\n", user, secret, hostPort))
	case "db_profile":
		port := first(spec.CanaryPort, "5432")
		return []byte(fmt.Sprintf("# %s\n[production]\nhost = %s\nport = %s\nuser = %s\npassword = %s\ndatabase = prod_core\nsslmode = require\n", name, host, port, user, secret))
	case KindRDPProfile:
		port := first(spec.CanaryPort, "3389")
		return []byte(fmt.Sprintf("full address:s:%s:%s\nusername:s:%s\nprompt for credentials:i:1\nadministrative session:i:1\nauthentication level:i:2\nscreen mode id:i:2\n", host, port, user))
	case KindAWSCredentials:
		port := first(spec.CanaryPort, "443")
		accessKey := first(spec.CanaryToken, defaultAWSAccessKeyID(shortID))
		safeName := sanitizeSingleLine(name)
		return []byte(fmt.Sprintf(
			"# %s\n[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\n\n[prod-readonly]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\nrole_session_name = %s\nendpoint_url = https://%s:%s\n",
			safeName, accessKey, secret, accessKey, secret, user, host, port,
		))
	case KindDockerConfig:
		port := first(spec.CanaryPort, "5000")
		registry := host + ":" + port
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + secret))
		entry := struct {
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken,omitempty"`
		}{
			Auth:          auth,
			IdentityToken: spec.CanaryToken,
		}
		doc := struct {
			Auths map[string]any `json:"auths"`
		}{
			Auths: map[string]any{registry: entry},
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		return append(raw, '\n')
	case KindSpringApplicationYML:
		port := first(spec.CanaryPort, "3306")
		apiTok := first(spec.CanaryToken, secret)
		safeName := sanitizeSingleLine(name)
		jdbcURL := fmt.Sprintf("jdbc:mysql://%s:%s/prod_core?useSSL=true&serverTimezone=UTC", host, port)
		return []byte(fmt.Sprintf(
			"# %s\nspring:\n  application:\n    name: core-billing-api\n  profiles:\n    active: prod\n  datasource:\n    url: %s\n    username: %s\n    password: %s\n    driver-class-name: com.mysql.cj.jdbc.Driver\n  data:\n    redis:\n      host: %s\n      port: 6379\n      password: %s\n      database: 0\n  cloud:\n    nacos:\n      discovery:\n        server-addr: %s\n        namespace: prod\n        username: %s\n        password: %s\nsecurity:\n  jwt:\n    issuer: core-billing-api\n    secret: %s\n    expiration-seconds: 3600\n",
			safeName,
			yamlScalar(jdbcURL),
			yamlScalar(user),
			yamlScalar(secret),
			yamlScalar(host),
			yamlScalar(secret),
			yamlScalar(host+":8848"),
			yamlScalar(user),
			yamlScalar(secret),
			yamlScalar(apiTok),
		))
	case KindShellHistory:
		port := first(spec.CanaryPort, "3306")
		apiTok := first(spec.CanaryToken, secret)
		return []byte(fmt.Sprintf(
			"ls -la /opt/app\nssh -p 22 %s@%s\nmysql -h %s -P %s -u %s -p%s prod_core -e 'SHOW TABLES;'\ncurl -sS -H %s https://%s/api/v1/health\nkubectl --server=https://%s:6443 --token %s get pods -n prod\nexit\n",
			shellQuote(user),
			shellQuote(host),
			shellQuote(host),
			shellQuote(port),
			shellQuote(user),
			shellQuote(secret),
			shellQuote("Authorization: Bearer "+apiTok),
			host,
			host,
			shellQuote(apiTok),
		))
	case KindNPMRC:
		port := first(spec.CanaryPort, "443")
		hostPort := host + ":" + port
		apiTok := first(spec.CanaryToken, secret)
		safeName := sanitizeSingleLine(name)
		return []byte(fmt.Sprintf(
			"# %s\n@corp:registry=https://%s/repository/npm-private/\nregistry=https://registry.npmjs.org/\n//%s/repository/npm-private/:_authToken=%s\n//%s/repository/npm-private/:username=%s\n//%s/repository/npm-private/:always-auth=true\n",
			safeName, hostPort, hostPort, apiTok, hostPort, user, hostPort,
		))
	case KindTerraformTFState:
		portStr := first(spec.CanaryPort, "5432")
		portNum := 5432
		if parsed, err := strconv.Atoi(portStr); err == nil && parsed > 0 && parsed <= 65535 {
			portNum = parsed
		}
		apiTok := first(spec.CanaryToken, secret)
		endpoint := host + ":" + portStr
		type tfOutput struct {
			Value     string `json:"value"`
			Type      string `json:"type"`
			Sensitive bool   `json:"sensitive,omitempty"`
		}
		type tfInstance struct {
			SchemaVersion int            `json:"schema_version"`
			Attributes    map[string]any `json:"attributes"`
		}
		type tfResource struct {
			Mode      string       `json:"mode"`
			Type      string       `json:"type"`
			Name      string       `json:"name"`
			Provider  string       `json:"provider"`
			Instances []tfInstance `json:"instances"`
		}
		state := struct {
			Version          int                 `json:"version"`
			TerraformVersion string              `json:"terraform_version"`
			Serial           int                 `json:"serial"`
			Lineage          string              `json:"lineage"`
			Outputs          map[string]tfOutput `json:"outputs"`
			Resources        []tfResource        `json:"resources"`
		}{
			Version:          4,
			TerraformVersion: "1.9.8",
			Serial:           7,
			Lineage:          deterministicUUID("terraform-lineage:" + shortID),
			Outputs: map[string]tfOutput{
				"api_endpoint": {Value: "https://" + endpoint, Type: "string"},
				"api_token":    {Value: apiTok, Type: "string", Sensitive: true},
				"db_password":  {Value: secret, Type: "string", Sensitive: true},
			},
			Resources: []tfResource{
				{
					Mode:     "managed",
					Type:     "aws_db_instance",
					Name:     "prod_core",
					Provider: `provider["registry.terraform.io/hashicorp/aws"]`,
					Instances: []tfInstance{
						{
							SchemaVersion: 2,
							Attributes: map[string]any{
								"id":       "prod-core-" + sanitizeIDFragment(shortID),
								"address":  host,
								"port":     portNum,
								"db_name":  "prod_core",
								"username": user,
								"password": secret,
								"endpoint": endpoint,
							},
						},
					},
				},
			},
		}
		raw, _ := json.MarshalIndent(state, "", "  ")
		return append(raw, '\n')
	default:
		port := first(spec.CanaryPort, "443")
		apiKey := first(spec.CanaryToken, secret)
		return []byte(fmt.Sprintf("# %s\nendpoint=https://%s:%s\nusername=%s\nsecret=%s\napi_key=%s\n", name, host, port, user, secret, apiKey))
	}
}

func defaultAWSAccessKeyID(shortID string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	sum := sha256.Sum256([]byte("aws-access-key:" + shortID))
	var b strings.Builder
	b.WriteString("AKIA")
	for i := 0; i < 16; i++ {
		b.WriteByte(alphabet[int(sum[i])%len(alphabet)])
	}
	return b.String()
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	// Mark as RFC 4122 version 4 / variant 10xx format deterministically.
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	hx := hex.EncodeToString(sum[:16])
	return hx[0:8] + "-" + hx[8:12] + "-" + hx[12:16] + "-" + hx[16:20] + "-" + hx[20:32]
}

func sanitizeSingleLine(value string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, value)
	return strings.TrimSpace(cleaned)
}

func sanitizeIDFragment(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(value) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "prod01"
	}
	return b.String()
}

func yamlScalar(value string) string {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return strconv.Quote(value)
		}
	}
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	safe := true
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:/@+-", r) {
			continue
		}
		safe = false
		break
	}
	if safe {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func normalize(kind string, spec *Spec) error {
	spec.Path = cleanPortablePath(strings.TrimSpace(spec.Path))
	spec.Marker = strings.TrimSpace(spec.Marker)
	spec.Username = strings.TrimSpace(spec.Username)
	spec.Password = strings.TrimSpace(spec.Password)
	spec.Mode = strings.TrimSpace(spec.Mode)
	spec.Token = strings.TrimSpace(spec.Token)
	spec.Description = strings.TrimSpace(spec.Description)
	spec.CanaryUsername = strings.TrimSpace(spec.CanaryUsername)
	spec.CanarySecret = strings.TrimSpace(spec.CanarySecret)
	spec.CanaryHost = strings.TrimSpace(spec.CanaryHost)
	spec.CanaryPort = strings.TrimSpace(spec.CanaryPort)
	spec.CanaryToken = strings.TrimSpace(spec.CanaryToken)
	if trimmedKey := strings.TrimSpace(strings.ReplaceAll(spec.CanarySSHPrivateKey, "\r\n", "\n")); trimmedKey != "" {
		if len(trimmedKey) > MaxSSHPrivateKeyBytes || strings.ContainsRune(trimmedKey, 0) || !strings.Contains(trimmedKey, "PRIVATE KEY-----") {
			return errors.New("canary_ssh_private_key must be a valid PEM private key within size limits")
		}
		spec.CanarySSHPrivateKey = trimmedKey + "\n"
	} else {
		spec.CanarySSHPrivateKey = ""
	}
	if len(spec.Content) > MaxContentBytes {
		return fmt.Errorf("content exceeds %d bytes", MaxContentBytes)
	}
	if len(spec.Marker) > 128 || len(spec.Username) > 256 || len(spec.Password) > 256 || len(spec.Description) > 512 {
		return errors.New("one or more decoy fields exceed their maximum length")
	}
	for _, field := range []string{spec.CanaryUsername, spec.CanarySecret, spec.CanaryHost, spec.CanaryPort, spec.CanaryToken} {
		if len(field) > 512 || strings.ContainsAny(field, "\r\n\x00") {
			return errors.New("canary config field contains invalid characters or exceeds length limit")
		}
	}
	switch {
	case kind == "file":
		if err := validateFileSpec(spec); err != nil {
			return err
		}
		if spec.Username != "" || spec.Password != "" || spec.Token != "" || spec.Description != "" {
			return errors.New("file decoys do not accept credential or network fields")
		}
		if spec.Mode == "" {
			spec.Mode = "0644"
		}
	case kind == "credential":
		if err := validateFileSpec(spec); err != nil {
			return err
		}
		if spec.Username == "" || spec.Password == "" {
			return errors.New("credential decoys require username and password")
		}
		if spec.Token != "" || spec.Description != "" {
			return errors.New("credential decoys do not accept network fields")
		}
		if spec.Mode == "" {
			spec.Mode = "0600"
		}
	case IsCanaryTemplateKind(kind):
		if err := validateFileSpec(spec); err != nil {
			return err
		}
		if spec.Token != "" || spec.Description != "" {
			return errors.New("canary template decoys do not accept network fields")
		}
		if spec.Mode == "" {
			spec.Mode = "0600"
		}
	case kind == "network":
		if spec.Token == "" || len(spec.Token) < 8 || len(spec.Token) > 128 || !safeToken(spec.Token) {
			return errors.New("network decoys require an 8-128 character token containing only letters, digits, '.', '_', ':' or '-'")
		}
		if spec.Path != "" || spec.Content != "" || spec.Marker != "" || spec.Username != "" || spec.Password != "" || spec.Mode != "" || spec.CreateParent || spec.MonitorExisting || spec.hasCanaryFields() {
			return errors.New("network decoys only accept token and description")
		}
		spec.Path = ""
	default:
		return errors.New("unsupported decoy type")
	}
	if kind != "network" {
		mode, err := FileMode(*spec)
		if err != nil || mode != 0400 && mode != 0440 && mode != 0600 && mode != 0640 && mode != 0644 {
			return errors.New("mode must be one of 0400, 0440, 0600, 0640 or 0644")
		}
	}
	return nil
}

func validateFileSpec(spec *Spec) error {
	if spec.Path == "." || !portableAbsolute(spec.Path) || portableRoot(spec.Path) || len(spec.Path) > 4096 || strings.ContainsRune(spec.Path, 0) {
		return errors.New("path must be a non-root absolute file path")
	}
	return nil
}

func cleanPortablePath(value string) string {
	if strings.HasPrefix(value, "/") {
		return path.Clean(value)
	}
	if windowsAbsolute(value) {
		return strings.ReplaceAll(value, "/", `\`)
	}
	return value
}

func portableAbsolute(value string) bool {
	return strings.HasPrefix(value, "/") || windowsAbsolute(value)
}

func windowsAbsolute(value string) bool {
	if len(value) >= 3 && ((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) && value[1] == ':' && (value[2] == '\\' || value[2] == '/') {
		return true
	}
	return strings.HasPrefix(value, `\\`) && len(strings.FieldsFunc(value[2:], func(char rune) bool { return char == '\\' || char == '/' })) >= 2
}

func portableRoot(value string) bool {
	if value == "/" {
		return true
	}
	if len(value) == 3 && value[1] == ':' && (value[2] == '\\' || value[2] == '/') {
		return true
	}
	if strings.HasPrefix(value, `\\`) {
		parts := strings.FieldsFunc(value[2:], func(char rune) bool { return char == '\\' || char == '/' })
		return len(parts) <= 2
	}
	return false
}

func safeToken(value string) bool {
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("._:-", char) {
			continue
		}
		return false
	}
	return true
}

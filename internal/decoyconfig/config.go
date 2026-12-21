package decoyconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

const (
	MaxConfigBytes  = 128 << 10
	MaxContentBytes = 64 << 10
)

type Spec struct {
	Path            string `json:"path,omitempty"`
	Content         string `json:"content,omitempty"`
	Marker          string `json:"marker,omitempty"`
	Username        string `json:"username,omitempty"`
	Password        string `json:"password,omitempty"`
	Mode            string `json:"mode,omitempty"`
	CreateParent    bool   `json:"create_parent,omitempty"`
	MonitorExisting bool   `json:"monitor_existing,omitempty"`
	Token           string `json:"token,omitempty"`
	Description     string `json:"description,omitempty"`
	CanaryUsername  string `json:"canary_username,omitempty"`
	CanarySecret    string `json:"canary_secret,omitempty"`
	CanaryHost      string `json:"canary_host,omitempty"`
	CanaryPort      string `json:"canary_port,omitempty"`
	CanaryToken     string `json:"canary_token,omitempty"`
}

func IsCanaryTemplateKind(kind string) bool {
	switch kind {
	case "env", "ssh_config", "kubeconfig", "git_credentials", "db_profile", "rdp_profile":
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
	return s.CanaryUsername != "" || s.CanarySecret != "" || s.CanaryHost != "" || s.CanaryPort != "" || s.CanaryToken != ""
}

// RenderCanary renders deterministic synthetic credential bait files matching
// the Agent decoy template renderer.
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
	token := first(spec.CanaryToken, spec.Marker, "hn-canary-"+id)
	user := first(spec.CanaryUsername, spec.Username, "svc_deploy")
	secret := first(spec.CanarySecret, spec.Password, "Tr0ub4dor&"+token)
	host := first(spec.CanaryHost, "192.0.2.40")
	switch kind {
	case "env":
		port := first(spec.CanaryPort, "5432")
		return []byte(fmt.Sprintf("# %s\nAPP_ENV=production\nDB_HOST=%s\nDB_PORT=%s\nDB_USERNAME=%s\nDB_PASSWORD=%s\nAPI_TOKEN=%s\n", name, host, port, user, secret, token))
	case "ssh_config":
		port := first(spec.CanaryPort, "22")
		return []byte(fmt.Sprintf("# %s (%s)\nHost prod-bastion\n    HostName %s\n    Port %s\n    User %s\n    IdentityFile ~/.ssh/id_ed25519_prod\n    ServerAliveInterval 60\n", name, token, host, port, user))
	case "kubeconfig":
		port := first(spec.CanaryPort, "6443")
		return []byte(fmt.Sprintf("apiVersion: v1\nkind: Config\ncurrent-context: prod-cluster\nclusters:\n- name: prod-cluster\n  cluster:\n    server: https://%s:%s\n    insecure-skip-tls-verify: true\ncontexts:\n- name: prod-cluster\n  context:\n    cluster: prod-cluster\n    user: %s\nusers:\n- name: %s\n  user:\n    token: %s\n# %s (%s)\n", host, port, user, user, secret, name, token))
	case "git_credentials":
		hostPort := host
		if spec.CanaryPort != "" && spec.CanaryPort != "443" {
			hostPort = host + ":" + spec.CanaryPort
		}
		return []byte(fmt.Sprintf("https://%s:%s@%s/%s\n", user, secret, hostPort, token))
	case "db_profile":
		port := first(spec.CanaryPort, "5432")
		return []byte(fmt.Sprintf("# %s (%s)\n[production]\nhost = %s\nport = %s\nuser = %s\npassword = %s\ndatabase = prod_core\nsslmode = require\n", name, token, host, port, user, secret))
	case "rdp_profile":
		port := first(spec.CanaryPort, "3389")
		return []byte(fmt.Sprintf("full address:s:%s:%s\nusername:s:%s\nprompt for credentials:i:0\nauthentication level:i:2\nscreen mode id:i:2\n# %s token=%s\n", host, port, user, name, token))
	default:
		port := first(spec.CanaryPort, "443")
		return []byte(fmt.Sprintf("# %s\nendpoint=https://%s:%s\nusername=%s\nsecret=%s\ncanary_token=%s\n", name, host, port, user, secret, token))
	}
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

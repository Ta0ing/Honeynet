package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
)

const maxPotConfigBytes = 32 << 10

func normalizePotConfig(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	if len(raw) > maxPotConfigBytes {
		return nil, errors.New("pot config exceeds 32 KiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var config map[string]any
	if err := decoder.Decode(&config); err != nil || config == nil {
		return nil, errors.New("pot config must be a JSON object")
	}
	if value, exists := config["bind"]; exists {
		bind, ok := value.(string)
		if !ok {
			return nil, errors.New("pot bind must be an IP address")
		}
		bind = strings.TrimSpace(bind)
		address := strings.Trim(bind, "[]")
		if zone := strings.LastIndex(address, "%"); zone > 0 {
			address = address[:zone]
		}
		ip := net.ParseIP(address)
		if ip == nil {
			return nil, errors.New("pot bind must be a valid IPv4 or IPv6 address")
		}
		config["bind"] = ip.String()
	}
	if value, exists := config[protocol.PotConfigTLSProfile]; exists && value != nil {
		profile, ok := value.(string)
		if !ok {
			return nil, errors.New("tls_profile must be a string")
		}
		profile = strings.TrimSpace(profile)
		if profile == "" {
			delete(config, protocol.PotConfigTLSProfile)
		} else if !protocol.ValidateTLSProfile(profile) {
			return nil, errors.New("unsupported tls_profile")
		} else {
			config[protocol.PotConfigTLSProfile] = profile
		}
	}
	if value, exists := config[protocol.PotConfigSSHBanner]; exists && value != nil {
		banner, ok := value.(string)
		if !ok {
			return nil, errors.New("ssh_banner must be a string")
		}
		banner = strings.TrimSpace(banner)
		if banner == "" {
			delete(config, protocol.PotConfigSSHBanner)
		} else {
			if len(banner) > 253 || !strings.HasPrefix(banner, "SSH-2.0-") || len(banner) == len("SSH-2.0-") || strings.ContainsAny(banner, "\r\n\x00") {
				return nil, errors.New("ssh_banner must start with SSH-2.0-<softwareversion>, be at most 253 bytes, and contain no line breaks")
			}
			for i := 0; i < len(banner); i++ {
				if banner[i] < 0x20 || banner[i] > 0x7e {
					return nil, errors.New("ssh_banner must be printable ASCII")
				}
			}
			config[protocol.PotConfigSSHBanner] = banner
		}
	}
	if value, exists := config[protocol.PotConfigServerHeader]; exists && value != nil {
		hdr, ok := value.(string)
		if !ok || len(hdr) > 255 || strings.ContainsAny(hdr, "\r\n\x00") {
			return nil, errors.New("server_header must be a single-line string up to 255 bytes")
		}
		hdr = strings.TrimSpace(hdr)
		if hdr == "" {
			delete(config, protocol.PotConfigServerHeader)
		} else {
			config[protocol.PotConfigServerHeader] = hdr
		}
	}
	if value, exists := config[protocol.PotConfigStatefulSandbox]; exists && value != nil {
		if _, ok := value.(bool); !ok {
			return nil, errors.New("stateful_sandbox must be a boolean")
		}
	}
	if value, exists := config["web_bundle_sha256"]; exists && value != nil {
		shaStr, ok := value.(string)
		if !ok {
			return nil, errors.New("web_bundle_sha256 must be a string")
		}
		shaStr = strings.TrimSpace(shaStr)
		if shaStr == "" {
			delete(config, "web_bundle_sha256")
		} else {
			norm, err := vault.ValidateSHA256(shaStr)
			if err != nil {
				return nil, errors.New("web_bundle_sha256 must be a canonical 64-hex SHA-256 digest")
			}
			config["web_bundle_sha256"] = norm
		}
	}
	if value, exists := config["scenario_group"]; exists && value != nil {
		grp, ok := value.(string)
		if !ok {
			return nil, errors.New("scenario_group must be a string")
		}
		grp = strings.TrimSpace(grp)
		if grp == "" {
			delete(config, "scenario_group")
		} else {
			if len([]rune(grp)) > 64 {
				return nil, errors.New("scenario_group must be at most 64 characters")
			}
			for _, r := range grp {
				if r < 0x20 || r == 0x7f {
					return nil, errors.New("scenario_group must not contain control characters")
				}
			}
			config["scenario_group"] = grp
		}
	}
	for key := range config {
		key = strings.ToLower(key)
		if strings.HasPrefix(key, "ai_interaction_") || strings.HasPrefix(key, "ai_chat_") ||
			strings.HasPrefix(key, "ai_terminal_") || strings.HasPrefix(key, "decoy_model") {
			return nil, errors.New("the interaction model is configured only on the Agent")
		}
	}
	return config, nil
}

func (a *API) checkedPotConfig(c *gin.Context, node store.Node, service string, raw json.RawMessage) (json.RawMessage, bool) {
	config, err := normalizePotConfig(raw)
	if err != nil {
		fail(c, 400, "INVALID_CONFIG", "配置须为 32 KiB 以内的对象。bind 须为 IP，AI 开关须为布尔值，交互模型只可在节点本地配置")
		return nil, false
	}
	if !a.checkInteractionFeatures(c, node, service, config) {
		return nil, false
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		fail(c, 400, "INVALID_CONFIG", "蜜罐配置必须为有效对象")
		return nil, false
	}
	return encoded, true
}

func (a *API) checkInteractionFeatures(c *gin.Context, node store.Node, service string, config map[string]any) bool {
	if protocol.ValidateInteraction(service, config) != nil {
		fail(c, 400, "INVALID_CONFIG", "开关须为布尔值。HTTP 或 HTTPS 需依次开启 AI 防御、动态业务交互和业务对话，模拟终端只适用于 SSH 或 Telnet")
		return false
	}
	if config["ai_defense"] != true && config["ai_terminal"] != true {
		return true
	}
	if config["ai_defense"] == true && !store.IsWebPotService(service) {
		fail(c, 400, "INVALID_CONFIG", "只有 Web 蜜罐支持 ai_defense")
		return false
	}
	if len(node.Capabilities) == 0 && a.db.Select("capabilities").First(&node, "id = ?", node.ID).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return false
	}
	for _, feature := range []struct{ flag, capability, label string }{
		{"ai_defense", protocol.AIDefenseCapability, "AI 防御"},
		{"ai_interaction", protocol.AIInteractionCapability, "动态业务交互"},
		{"ai_chat", protocol.AIChatCapability, "业务对话"},
		{"ai_terminal", protocol.AITerminalCapability, "模拟终端"},
	} {
		if config[feature.flag] != true {
			continue
		}
		if _, supported := nodeSupportsCapability(node, feature.capability); !supported {
			fail(c, 409, strings.ToUpper(feature.flag)+"_UNSUPPORTED", "节点尚未上报"+feature.label+"能力，请升级 Agent 并等待节点上线")
			return false
		}
	}
	return true
}

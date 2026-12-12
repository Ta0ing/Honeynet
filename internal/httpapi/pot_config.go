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

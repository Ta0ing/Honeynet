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
	for _, key := range []string{"ai_defense", "ai_interaction"} {
		if value, exists := config[key]; exists {
			if _, ok := value.(bool); !ok {
				return nil, errors.New("pot " + key + " must be a boolean")
			}
		}
	}
	for key := range config {
		if strings.HasPrefix(strings.ToLower(key), "ai_interaction_") || strings.HasPrefix(strings.ToLower(key), "decoy_model") {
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
	if !a.checkWebFeatures(c, node, service, config) {
		return nil, false
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		fail(c, 400, "INVALID_CONFIG", "蜜罐配置必须为有效对象")
		return nil, false
	}
	return encoded, true
}

func (a *API) checkWebFeatures(c *gin.Context, node store.Node, service string, config map[string]any) bool {
	interactive := config["ai_interaction"] == true
	if interactive && (config["ai_defense"] != true || service != "http" && service != "https") {
		fail(c, 400, "INVALID_CONFIG", "动态业务交互只适用于已开启 AI 防御的通用 HTTP 或 HTTPS 蜜罐")
		return false
	}
	if config["ai_defense"] != true {
		return true
	}
	if !store.IsWebPotService(service) {
		fail(c, 400, "INVALID_CONFIG", "只有 Web 蜜罐支持 ai_defense")
		return false
	}
	if len(node.Capabilities) == 0 && a.db.Select("capabilities").First(&node, "id = ?", node.ID).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return false
	}
	if _, supported := nodeSupportsCapability(node, protocol.AIDefenseCapability); !supported {
		fail(c, 409, "AI_DEFENSE_UNSUPPORTED", "节点尚未上报 web.ai_defense 能力，请升级 Agent 并等待节点上线")
		return false
	}
	if _, supported := nodeSupportsCapability(node, protocol.AIInteractionCapability); interactive && !supported {
		fail(c, 409, "AI_INTERACTION_UNSUPPORTED", "节点尚未上报动态业务交互能力，请升级 Agent 并等待节点上线")
		return false
	}
	return true
}

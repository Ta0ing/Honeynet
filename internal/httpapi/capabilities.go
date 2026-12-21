package httpapi

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

const maxNodeCapabilities = 256

func normalizeCapabilities(values []string) datatypes.JSON {
	return reportedCapabilities(values, true)
}

// Model configuration describes one heartbeat. Never reuse it from an older
// session or assume a positive state when a report contradicts itself.
func reportedCapabilities(values []string, heartbeat bool) datatypes.JSON {
	seen := make(map[string]struct{}, min(len(values), maxNodeCapabilities))
	normalized := make([]string, 0, min(len(values), maxNodeCapabilities))
	model := ""
	for _, value := range values {
		value = strings.TrimSpace(strings.ToLower(value))
		if strings.HasPrefix(value, "decoy.model.") {
			switch value {
			case protocol.DecoyModelConfigured, protocol.DecoyModelUnconfigured, protocol.DecoyModelInvalid:
				if model != "" && model != value {
					heartbeat = false
				}
				model = value
			default:
				heartbeat = false
			}
			continue
		}
		if len(normalized) == maxNodeCapabilities {
			continue
		}
		if value == "" || len(value) > 128 || !validCapability(value) {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		normalized = append(normalized, value)
	}
	if heartbeat && model != "" && len(normalized) < maxNodeCapabilities {
		normalized = append(normalized, model)
	}
	sort.Strings(normalized)
	raw, _ := json.Marshal(normalized)
	return datatypes.JSON(raw)
}

func validCapability(value string) bool {
	for _, char := range value {
		if unicode.IsLower(char) || unicode.IsDigit(char) || char == '.' || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func nodeSupportsService(node store.Node, serviceCode string) (known, supported bool) {
	return nodeSupportsCapability(node, "pot."+strings.ToLower(strings.TrimSpace(serviceCode)))
}

func nodeSupportsCapability(node store.Node, wanted string) (known, supported bool) {
	if len(node.Capabilities) == 0 {
		return false, false
	}
	var values []string
	if json.Unmarshal(node.Capabilities, &values) != nil {
		return false, false
	}
	for _, value := range values {
		if value == wanted {
			return true, true
		}
	}
	return true, false
}

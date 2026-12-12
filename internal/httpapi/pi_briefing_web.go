package httpapi

import (
	"encoding/json"
	"slices"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

func (n *nodePosture) readPiCapabilities(raw []byte) {
	// nodeView sets ObservedAt only for the current session. A fresh
	// heartbeat can report model configuration before a deployment receipt.
	if n.Health.ObservedAt == nil || n.Health.Reason == "stale_heartbeat" {
		return
	}
	var caps []string
	if json.Unmarshal(raw, &caps) != nil {
		return
	}
	if n.Coverage == "confirmed" {
		n.webDefense = slices.Contains(caps, protocol.AIDefenseCapability)
		n.webInteraction = slices.Contains(caps, protocol.AIInteractionCapability)
		n.webChat = slices.Contains(caps, protocol.AIChatCapability)
		n.aiTerminal = slices.Contains(caps, protocol.AITerminalCapability)
	}
	for _, c := range caps {
		switch c {
		case protocol.DecoyModelConfigured, protocol.DecoyModelUnconfigured, protocol.DecoyModelInvalid:
			if n.decoyModel != "" && n.decoyModel != c {
				n.decoyModel = ""
				return
			}
			n.decoyModel = c
		}
	}
}

// Select strict boolean flags alongside the bind in the existing listener
// scan. Never load the full pot config, including template text or credentials.
func piInteractionColumns(mysql bool) string {
	enabled := func(key string) string {
		path := "'$." + key + "'"
		test := "json_type(config, " + path + ") = 'true'"
		if mysql {
			value := "JSON_EXTRACT(config, " + path + ")"
			test = "JSON_TYPE(" + value + ") = 'BOOLEAN' AND JSON_UNQUOTE(" + value + ") = 'true'"
		}
		return ", CASE WHEN JSON_VALID(config) THEN COALESCE(" + test + ", 0) ELSE 0 END"
	}
	return ", id, service_code" + enabled("ai_defense") + enabled("ai_interaction") + enabled("ai_chat") + enabled("ai_terminal")
}

type piInteractionTarget struct {
	id, service                          string
	defense, interaction, chat, terminal bool
}

type piDeployment struct {
	Configured int `json:"configured"`
	Applied    int `json:"applied"`
}

func (d *piDeployment) observe(verified bool) {
	d.Configured++
	if verified {
		d.Applied++
	}
}

// One count per opted-in instance. Chat shares its Web instance.
type piModelConfig struct {
	Configured   int `json:"configured"`
	Unconfigured int `json:"unconfigured"`
	Invalid      int `json:"invalid"`
	Unverified   int `json:"unverified"`
}

func (c *piModelConfig) observe(state string) {
	switch state {
	case protocol.DecoyModelConfigured:
		c.Configured++
	case protocol.DecoyModelUnconfigured:
		c.Unconfigured++
	case protocol.DecoyModelInvalid:
		c.Invalid++
	default:
		c.Unverified++
	}
}

type piInteractionCoverage struct {
	Web         piDeployment                   `json:"web"`
	Chat        piDeployment                   `json:"chat"`
	Terminal    piDeployment                   `json:"terminal"`
	ModelConfig piModelConfig                  `json:"model_config"`
	Activity    *analytics.InteractionActivity `json:"activity,omitempty"`

	running int
	defense piDeployment
	scope   string // local digest of opted-in instances, never returned
}

func (w *piInteractionCoverage) enabled() bool {
	return w != nil && (w.Web.Configured > 0 || w.Terminal.Configured > 0)
}

// Only desired running instances reach this method. The receipt and live
// heartbeat verify deployment, never a particular visit or inference.
// Return a local scope key only for instances with an interaction enabled.
func (w *piInteractionCoverage) observe(node *nodePosture, target piInteractionTarget, verified bool) string {
	key := node.ID + "/" + target.id + "/" + target.service
	if target.terminal {
		if target.service != "ssh" && target.service != "telnet" || target.defense || target.interaction || target.chat {
			return ""
		}
		w.Terminal.observe(verified && node.aiTerminal)
		w.ModelConfig.observe(node.decoyModel)
		return key
	}
	if !store.IsWebPotService(target.service) {
		return ""
	}
	if verified {
		w.running++
	}
	if !target.defense {
		return ""
	}
	w.defense.observe(verified && node.webDefense)
	if !target.interaction || target.service != "http" && target.service != "https" {
		return ""
	}
	applied := verified && node.webDefense && node.webInteraction
	w.Web.observe(applied)
	w.ModelConfig.observe(node.decoyModel)
	if target.chat {
		w.Chat.observe(applied && node.webChat)
		key += "/chat"
	}
	return key
}

// Preserve the original coverage evidence for existing consoles. Interaction
// review is attached to the completed report only, never to provider inputs.
func (r *piRun) evidenceMetrics(topic string) []piMetric {
	values := r.totals.metrics(topic)
	w := r.totals.interactions
	if topic != "coverage" || r.totals.addresses == nil || w == nil {
		return values
	}
	return append(values,
		piMetric{Label: "运行已核实 Web 蜜罐", Value: int64(w.running)},
		piMetric{Label: "AI 探测防护已配置", Value: int64(w.defense.Configured)},
		piMetric{Label: "动态业务交互已配置", Value: int64(w.Web.Configured)},
		piMetric{Label: "AI 探测防护已生效", Value: int64(w.defense.Applied)},
		piMetric{Label: "动态业务交互已生效", Value: int64(w.Web.Applied)},
		piMetric{Label: "AI 探测防护待核实", Value: int64(w.defense.Configured - w.defense.Applied)},
		piMetric{Label: "动态业务交互待核实", Value: int64(w.Web.Configured - w.Web.Applied)},
	)
}

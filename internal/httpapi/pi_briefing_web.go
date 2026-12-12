package httpapi

import "github.com/honeynet/honeynet/internal/store"

// Select two strict boolean flags alongside the bind in the existing listener
// scan. Never load the full pot config, including template text or credentials.
func piWebColumns(mysql bool) string {
	enabled := func(key string) string {
		path := "'$." + key + "'"
		test := "json_type(config, " + path + ") = 'true'"
		if mysql {
			value := "JSON_EXTRACT(config, " + path + ")"
			test = "JSON_TYPE(" + value + ") = 'BOOLEAN' AND JSON_UNQUOTE(" + value + ") = 'true'"
		}
		return ", CASE WHEN JSON_VALID(config) THEN COALESCE(" + test + ", 0) ELSE 0 END"
	}
	return ", service_code" + enabled("ai_defense") + enabled("ai_interaction")
}

type piWebCoverage struct {
	running              int
	defense, interaction struct{ configured, applied int }
}

// Only desired running instances reach this method. The receipt and live
// heartbeat verify the deployment, never a particular visit or inference.
func (w *piWebCoverage) observe(node *nodePosture, service string, verified, defense, interaction bool) {
	if !store.IsWebPotService(service) {
		return
	}
	if verified {
		w.running++
	}
	if !defense {
		return
	}
	w.defense.configured++
	if verified && node.webDefense {
		w.defense.applied++
	}
	if interaction && (service == "http" || service == "https") {
		w.interaction.configured++
		if verified && node.webDefense && node.webInteraction {
			w.interaction.applied++
		}
	}
}

// The console can inspect deployment counters even without a model. Keep
// them out of provider rankings, health decisions and follow-up baselines.
func (r *piRun) evidenceMetrics(topic string) []piMetric {
	values := r.totals.metrics(topic)
	if topic != "coverage" || r.totals.addresses == nil {
		return values
	}
	w := r.web
	return append(values,
		piMetric{Label: "运行已核实 Web 蜜罐", Value: int64(w.running)},
		piMetric{Label: "AI 探测防护已配置", Value: int64(w.defense.configured)},
		piMetric{Label: "动态业务交互已配置", Value: int64(w.interaction.configured)},
		piMetric{Label: "AI 探测防护已生效", Value: int64(w.defense.applied)},
		piMetric{Label: "动态业务交互已生效", Value: int64(w.interaction.applied)},
		piMetric{Label: "AI 探测防护待核实", Value: int64(w.defense.configured - w.defense.applied)},
		piMetric{Label: "动态业务交互待核实", Value: int64(w.interaction.configured - w.interaction.applied)},
	)
}

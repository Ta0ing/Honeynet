package protocol

import "slices"

// ProbePattern describes evidence in a single source window. It is not an
// identity, a probability or a reason to widen enforcement. Recompute it from
// the finite signal sets at the read boundary instead of trusting a label.
func ProbePattern(hits int, current, prior []string) string {
	valid := func(set []string) bool {
		if len(set) > 4 {
			return false
		}
		for i, item := range set {
			switch item {
			case "model_endpoint", "agent_discovery", "prompt_override", "tool_protocol":
			default:
				return false
			}
			if slices.Contains(set[:i], item) {
				return false
			}
		}
		return true
	}
	if hits < 1 || hits > 3 || len(current) == 0 || !valid(current) || !valid(prior) || (hits == 1) != (len(prior) == 0) {
		return ""
	}
	if hits == 1 {
		return "single"
	}
	// A protocol request can also carry its own discovery signal. Replaying
	// the same envelope is not evidence of a newly observed protocol.
	repeated := len(prior) == len(current)
	for _, signal := range current {
		if slices.Contains(prior, signal) {
			continue
		}
		if (signal == "model_endpoint" || signal == "tool_protocol") && slices.Contains(prior, "agent_discovery") {
			return "discovery_then_protocol"
		}
		repeated = false
	}
	if repeated {
		return "repeated"
	}
	return "combined"
}

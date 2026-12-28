package correlation

import (
	"net/netip"
	"strings"
)

var stageRankMap = map[string]int{
	StageRecon:            1,
	StageProbing:          2,
	StageCredentialAccess: 3,
	StageLateralPivot:     4,
	StagePayloadStaging:   5,
}

var stageBaseScore = map[string]int{
	StageRecon:            15,
	StageProbing:          30,
	StageCredentialAccess: 50,
	StageLateralPivot:     85,
	StagePayloadStaging:   90,
}

// Built-in allowlist of ubiquitous/empty hashes that must never act as rare_artifact pivots.
var defaultCommonScannerHashes = map[string]struct{}{
	// SHA-256 of empty payload "".
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {},
	// SHA-256 of single newline "\n".
	"01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b": {},
	// SHA-256 of CRLF "\r\n".
	"7eb70257593da06f682a3ddda54a9d260d4fc514f645237f5ca74b08f8da61a6": {},
}

// StageRank returns the monotonic rank for a kill-chain stage (0 for unknown/closed).
func StageRank(stage string) int {
	return stageRankMap[strings.ToLower(strings.TrimSpace(stage))]
}

// MaxStage returns the higher of two kill-chain stages monotonically.
func MaxStage(a, b string) string {
	if StageRank(b) > StageRank(a) {
		return b
	}
	if StageRank(a) == 0 {
		return StageRecon
	}
	return a
}

// ComputeRiskScore computes the deterministic 0..100 risk score:
// StageBase + IngressBonus (+10) + HumanBonus (+10), floored at 92 on canary-pivot.
func ComputeRiskScore(stage string, ingressModes []string, canaryPivot bool, actorClass string) int {
	return ComputeRiskScoreWithSignals(stage, ingressModes, canaryPivot, actorClass, nil, nil)
}

// ComputeRiskScoreWithSignals computes the deterministic 0..100 risk score
// incorporating detection severity tiers (critical +20, high +10, idempotent
// per tier) and ordered kill-chain sequence hits (+15, floored at >= 85).
func ComputeRiskScoreWithSignals(stage string, ingressModes []string, canaryPivot bool, actorClass string, detectionSeverities []string, sequenceHits []string) int {
	score := stageBaseScore[stage]
	if score == 0 {
		score = stageBaseScore[StageRecon]
	}
	if hasSteeringIngress(ingressModes) {
		score += 10
	}
	if isHumanActor(actorClass) {
		score += 10
	}
	if hasAnyExact(detectionSeverities, "critical") {
		score += 20
	}
	if hasAnyExact(detectionSeverities, "high") {
		score += 10
	}
	if len(sequenceHits) > 0 {
		score += 15
		if score < 85 {
			score = 85
		}
	}
	if canaryPivot && score < 92 {
		score = 92
	}
	if score > 100 {
		return 100
	}
	if score < 0 {
		return 0
	}
	return score
}

func hasSteeringIngress(modes []string) bool {
	for _, m := range modes {
		switch strings.ToLower(strings.TrimSpace(m)) {
		case "darkip_migration", "waf_traction", "edge_forward":
			return true
		}
	}
	return false
}

func isHumanActor(class string) bool {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case ActorInteractiveHuman, ActorHuman:
		return true
	default:
		return false
	}
}

func normalizeIngressMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "darkip_migration", "darkip-migration", "dark_ip", "darkip":
		return "darkip_migration"
	case "waf_traction", "waf-traction":
		return "waf_traction"
	case "edge_forward", "edge-forward":
		return "edge_forward"
	case "", "direct":
		return "direct"
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func classifyEventStage(ev Event, distinctServices int) string {
	et := strings.ToLower(strings.TrimSpace(ev.EventType))

	// Payload staging signals (highest stage: RCE, persistence, webshell, exfil, C2, evasion, impact).
	if len(ev.ArtifactSHA256s) > 0 ||
		containsAny(et, "payload", "staging", "malware", "upload", "drop", "cow_persist", "ransom", "shell.exec", "cmd.exec", "command_exec") ||
		hasTag(ev.Tags, "payload-staging", "payload_staging", "malware") ||
		hasAnyExact(ev.DetectionCategories, "http_cmdi", "reverse_shell", "persistence", "defense_evasion", "c2_dns_tunnel", "cryptominer", "ics_ot") ||
		hasAnyExact(ev.DetectionSeverities, "critical") ||
		hasMITREPrefix(ev.MITRETechniques,
			"T1059", "T1105", "T1505", "T1053", "T1543", "T1547", "T1574", "T1098", "T1136", "T1548",
			"T1041", "T1048", "T1071", "T1090", "T1095", "T1572", "T1573",
			"T1485", "T1486", "T1489", "T1490", "T1496", "T1499", "T1561", "T1565",
			"T1562", "T1070", "T1564", "T1222",
		) {
		return StagePayloadStaging
	}

	// Lateral pivot signals (canary credentials, decoy /proc attribution, or lateral/escape MITRE hits).
	if ev.CanaryPivot || len(ev.CanaryIDs) > 0 || ev.DecoyProcActor ||
		containsAny(et, "canary", "decoy", "lateral", "pivot") ||
		hasTag(ev.Tags, "canary-pivot", "canary_pivot", "decoy-hit") ||
		hasMITREPrefix(ev.MITRETechniques, "T1021", "T1210", "T1611") {
		return StageLateralPivot
	}

	// Credential access signals.
	if ev.SSHKeyFP != "" ||
		containsAny(et, "auth", "login", "password", "passwd", "brute", "spray", "credential", "cred", "ssh_key", "ntlm", "kerberos") ||
		hasTag(ev.Tags, "auth-attempt", "credential-access", "brute-force") ||
		hasAnyExact(ev.DetectionCategories, "credential_access") ||
		hasMITREPrefix(ev.MITRETechniques, "T1003", "T1110", "T1552") {
		return StageCredentialAccess
	}

	// Probing signals (steered ingress, multi-service enumeration, active protocol request, or exploit probes).
	if et == "darkip_catchall_probe" || strings.HasPrefix(et, "sense.") || containsAny(et, "scan") {
		if hasSteeringIngress([]string{normalizeIngressMode(ev.IngressMode)}) && et != "darkip_catchall_probe" {
			return StageProbing
		}
		if hasAnyExact(ev.DetectionSeverities, "high", "medium") ||
			hasMITREPrefix(ev.MITRETechniques, "T1190", "T1189", "T1595.002", "T1613", "T1082", "T1083", "T1087") {
			return StageProbing
		}
		return StageRecon
	}
	if hasSteeringIngress([]string{normalizeIngressMode(ev.IngressMode)}) ||
		distinctServices >= 2 ||
		containsAny(et, "web.request", "http.request", "probe", "handshake", "banner", "enum", "connect", "discover") ||
		hasAnyExact(ev.DetectionSeverities, "high", "medium") ||
		hasMITREPrefix(ev.MITRETechniques, "T1190", "T1189", "T1595.002", "T1613", "T1082", "T1083", "T1087") {
		return StageProbing
	}

	return StageRecon
}

func hasAnyExact(items []string, wants ...string) bool {
	for _, item := range items {
		norm := strings.ToLower(strings.TrimSpace(item))
		for _, w := range wants {
			if norm == w {
				return true
			}
		}
	}
	return false
}

func hasMITREPrefix(techs []string, prefixes ...string) bool {
	for _, t := range techs {
		up := strings.ToUpper(strings.TrimSpace(t))
		for _, p := range prefixes {
			if up == p || strings.HasPrefix(up, p+".") {
				return true
			}
		}
	}
	return false
}

func isWebshellEvent(ev Event) bool {
	et := strings.ToLower(strings.TrimSpace(ev.EventType))
	return containsAny(et, "webshell") ||
		hasTag(ev.Tags, "webshell", "webshell-upload", "webshell_upload") ||
		hasMITREPrefix(ev.MITRETechniques, "T1505")
}

func isRCESignalEvent(ev Event) bool {
	et := strings.ToLower(strings.TrimSpace(ev.EventType))
	return containsAny(et, "shell.exec", "cmd.exec", "command_exec", "rce") ||
		hasTag(ev.Tags, "rce", "command-exec", "command_exec", "reverse-shell", "reverse_shell") ||
		hasAnyExact(ev.DetectionCategories, "http_cmdi", "reverse_shell") ||
		hasMITREPrefix(ev.MITRETechniques, "T1059")
}

func isIntrusionSuccessEvent(ev Event) bool {
	et := strings.ToLower(strings.TrimSpace(ev.EventType))
	return ev.CanaryPivot || ev.DecoyProcActor ||
		containsAny(et, "auth.success", "auth_success", "login.success", "login_success", "intrusion") ||
		hasTag(ev.Tags, "auth-success", "auth_success", "intrusion-success", "intrusion_success", "canary-pivot", "canary_pivot") ||
		hasMITREPrefix(ev.MITRETechniques, "T1505", "T1059") ||
		(hasMITREPrefix(ev.MITRETechniques, "T1190") && hasAnyExact(ev.DetectionSeverities, "critical"))
}

func isExfilSignalEvent(ev Event) bool {
	et := strings.ToLower(strings.TrimSpace(ev.EventType))
	return containsAny(et, "exfil", "data_transfer", "dump") ||
		hasTag(ev.Tags, "exfil", "exfiltration", "data-exfil", "data_exfil") ||
		hasMITREPrefix(ev.MITRETechniques, "T1041", "T1048", "T1005", "T1560")
}

func isC2SignalEvent(ev Event) bool {
	et := strings.ToLower(strings.TrimSpace(ev.EventType))
	return containsAny(et, "c2", "beacon", "dns.exfil", "tunnel") ||
		hasTag(ev.Tags, "c2", "beacon", "c2-beacon", "c2_beacon") ||
		hasAnyExact(ev.DetectionCategories, "c2_dns_tunnel") ||
		hasMITREPrefix(ev.MITRETechniques, "T1071", "T1090", "T1095", "T1572", "T1573")
}

func defaultMITREForStage(stage string) []string {
	switch stage {
	case StageRecon:
		return []string{"T1046"}
	case StageProbing:
		return []string{"T1595"}
	case StageCredentialAccess:
		return []string{"T1110", "T1078"}
	case StageLateralPivot:
		return []string{"T1078", "T1021"}
	case StagePayloadStaging:
		return []string{"T1105", "T1059"}
	default:
		return nil
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasTag(tags []string, wants ...string) bool {
	for _, t := range tags {
		tl := strings.ToLower(strings.TrimSpace(t))
		for _, w := range wants {
			if tl == w {
				return true
			}
		}
	}
	return false
}

func canonicalIP(raw string) (netip.Addr, string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, "", false
	}
	addr = addr.Unmap()
	return addr, addr.String(), true
}

func softPrefixKey(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	if addr.Is4() {
		p, err := addr.Prefix(24)
		if err != nil {
			return ""
		}
		return "prefix:" + p.Masked().String()
	}
	p, err := addr.Prefix(48)
	if err != nil {
		return ""
	}
	return "prefix:" + p.Masked().String()
}

func actorPriority(class string) int {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case ActorInteractiveHuman, ActorHuman:
		return 5
	case ActorHeadlessBrowser:
		return 4
	case ActorAutonomousCrawler:
		return 3
	case ActorSpoofedTool:
		return 2
	case ActorMassScanner:
		return 1
	default:
		return 0
	}
}

func pickActorClass(current, incoming string) string {
	inc := strings.ToLower(strings.TrimSpace(incoming))
	if inc == "" {
		if current == "" {
			return ActorUnknown
		}
		return current
	}
	if inc == ActorHuman {
		inc = ActorInteractiveHuman
	}
	if actorPriority(inc) >= actorPriority(current) {
		return inc
	}
	return current
}

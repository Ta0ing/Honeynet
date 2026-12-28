package correlation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

// Kill-chain stages in monotonic order.
const (
	StageRecon            = "recon"
	StageProbing          = "probing"
	StageCredentialAccess = "credential_access"
	StageLateralPivot     = "lateral_pivot"
	StagePayloadStaging   = "payload_staging"
	StageClosed           = "closed"
)

// AttackEpisode statuses.
const (
	StatusActive           = "active"
	StatusClosed           = "closed"
	StatusPromotedIncident = "promoted_incident"
)

// AttackerDossier statuses.
const (
	DossierTracking  = "tracking"
	DossierConfirmed = "confirmed"
	DossierArchived  = "archived"
)

// Actor classification labels aligned with passive telemetry.
const (
	ActorUnknown           = "unknown"
	ActorMassScanner       = "mass_scanner"
	ActorSpoofedTool       = "spoofed_tool"
	ActorAutonomousCrawler = "autonomous_crawler"
	ActorHeadlessBrowser   = "headless_browser"
	ActorInteractiveHuman  = "interactive_human"
	ActorHuman             = "human"
)

// Default engine guardrails and window parameters.
const (
	DefaultMaxCacheEntries        = 16384
	DefaultIdleWindowStandard     = 30 * time.Minute
	DefaultIdleWindowElevated     = 2 * time.Hour
	DefaultMaxLifetime            = 24 * time.Hour
	DefaultLateEventGrace         = 5 * time.Minute
	DefaultMaxObservedIPs         = 64
	DefaultRareArtifactMaxSources = 5

	DefaultDomainID = "default"

	FlagMassBotnetSuspected = "mass_botnet_suspected"

	// Ordered kill-chain sequence rule IDs and correlation windows.
	SeqWebshellToRCE    = "seq:webshell_to_rce"
	SeqIntrusionToExfil = "seq:intrusion_to_exfil"
	SeqWebshellToC2     = "seq:webshell_to_c2"

	WindowWebshellToRCE    = 24 * time.Hour
	WindowIntrusionToExfil = 6 * time.Hour
	WindowWebshellToC2     = 48 * time.Hour

	maxTrackedItemsPerSlice = 64
	maxSoftIndexPerKey      = 32
	maxSequenceTimestamps   = 16
)

// StructuralPayloadHash computes the normalized polymorphic payload hash via
// detection.ComputeStructuralPayloadHash for clustering similar attack payloads.
func StructuralPayloadHash(raw string) string {
	return detection.ComputeStructuralPayloadHash(raw)
}

// Event is the normalized input event consumed by an in-shard Engine.
type Event struct {
	EventID             string
	NetworkDomainID     string
	NodeID              string
	SourceIP            string
	SourceNodeID        string
	TargetID            string
	Service             string
	EventType           string
	Timestamp           time.Time
	IngressMode         string
	Tags                []string
	AlertCount          int
	ClientFPs           []string
	StackHint           string
	ASN                 string
	ActorClass          string
	CanaryIDs           []string
	CanaryPivot         bool
	DecoyProcActor      bool
	TractSIDHash        string
	SSHKeyFP            string
	ArtifactSHA256s     []string
	MITRETechniques     []string
	DetectionSeverities []string
	DetectionCategories []string
	PayloadHash         string
}

// EventFromProtocol adapts a wire protocol.Event into a correlation.Event.
func EventFromProtocol(domainID, nodeID string, ev protocol.Event) Event {
	out := Event{
		EventID:         strings.TrimSpace(ev.EventID),
		NetworkDomainID: strings.TrimSpace(domainID),
		NodeID:          strings.TrimSpace(nodeID),
		SourceIP:        strings.TrimSpace(ev.Src.IP),
		TargetID:        strings.TrimSpace(ev.PotID),
		Service:         strings.ToLower(strings.TrimSpace(ev.Service)),
		EventType:       strings.ToLower(strings.TrimSpace(ev.EventType)),
		Tags:            append([]string(nil), ev.Tags...),
	}
	if ev.TS > 0 {
		out.Timestamp = time.Unix(ev.TS, 0).UTC()
	}
	if out.TargetID == "" {
		out.TargetID = strings.TrimSpace(ev.DecoyID)
	}
	if out.TargetID == "" && ev.Dst.IP != "" {
		out.TargetID = ev.Dst.IP
	}
	if len(ev.Detections) > 0 {
		out.AlertCount = len(ev.Detections)
		for _, hit := range ev.Detections {
			if sev := normalizeDetectionSeverity(hit.Severity); sev != "" {
				out.DetectionSeverities = append(out.DetectionSeverities, sev)
			}
			if cat := strings.ToLower(strings.TrimSpace(hit.Category)); cat != "" {
				out.DetectionCategories = append(out.DetectionCategories, cat)
			}
			out.MITRETechniques = append(out.MITRETechniques, hit.MITRETechniques...)
		}
	}

	prov := protocol.ReadProvenance(ev.Payload, ev.Tags)
	if out.NetworkDomainID == "" {
		out.NetworkDomainID = strings.TrimSpace(prov.DomainID)
	}
	if prov.IngressMode != "" && prov.IngressMode != protocol.IngressDirect {
		out.IngressMode = prov.IngressMode
	}
	for _, t := range ev.Tags {
		tl := strings.ToLower(strings.TrimSpace(t))
		if tl == protocol.TagCanaryPivot {
			out.CanaryPivot = true
		}
		if out.IngressMode == "" {
			switch tl {
			case protocol.TagDarkIPMigration:
				out.IngressMode = protocol.IngressDarkIPMigration
			case protocol.TagWAFTraction:
				out.IngressMode = protocol.IngressWAFTraction
			case "edge-forward", "edge_forward":
				out.IngressMode = "edge_forward"
			}
		}
	}

	if attr, ok := protocol.ReadCanaryAttribution(ev.Payload); ok {
		out.CanaryPivot = true
		if attr.BreadcrumbID != "" {
			out.CanaryIDs = append(out.CanaryIDs, attr.BreadcrumbID)
		}
		if attr.SourceNodeID != "" {
			out.SourceNodeID = attr.SourceNodeID
		}
	}
	if auth, ok := protocol.ReadAuthAttempt(ev.Payload); ok && auth.SSHKeyFingerprint != "" {
		out.SSHKeyFP = auth.SSHKeyFingerprint
	}

	for _, art := range protocol.ReadArtifacts(ev.Payload) {
		if art.SHA256 != "" {
			out.ArtifactSHA256s = append(out.ArtifactSHA256s, strings.ToLower(art.SHA256))
		}
	}

	if ev.Payload != nil {
		if v, ok := ev.Payload["ingress_mode"].(string); ok && out.IngressMode == "" {
			out.IngressMode = strings.ToLower(strings.TrimSpace(v))
		}
		if fp := extractClientFPValue(ev.Payload["client_fp"]); fp != "" {
			out.ClientFPs = append(out.ClientFPs, fp)
		}
		switch list := ev.Payload["client_fps"].(type) {
		case []string:
			for _, s := range list {
				if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
					out.ClientFPs = append(out.ClientFPs, v)
				}
			}
		case []any:
			for _, elem := range list {
				if fp := extractClientFPValue(elem); fp != "" {
					out.ClientFPs = append(out.ClientFPs, fp)
				}
			}
		}
		if v, ok := ev.Payload["ja3"].(string); ok && strings.TrimSpace(v) != "" {
			out.ClientFPs = append(out.ClientFPs, "ja3:"+strings.ToLower(strings.TrimSpace(v)))
		}
		if v, ok := ev.Payload["hassh"].(string); ok && strings.TrimSpace(v) != "" {
			out.ClientFPs = append(out.ClientFPs, "hassh:"+strings.ToLower(strings.TrimSpace(v)))
		}
		if v, ok := ev.Payload["stack_hint"].(string); ok {
			out.StackHint = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := ev.Payload["asn"].(string); ok {
			out.ASN = strings.TrimSpace(v)
		}
		if v, ok := ev.Payload["tract_sid_hash"].(string); ok {
			out.TractSIDHash = strings.TrimSpace(v)
		}
		// Only extract raw sticky session cookies on verified waf_traction ingress
		// so untrusted direct requests cannot spoof cross-IP dossier merges.
		if out.TractSIDHash == "" && out.IngressMode == protocol.IngressWAFTraction {
			if rawSID := extractTractSID(ev.Payload); rawSID != "" {
				sum := sha256.Sum256([]byte(rawSID))
				out.TractSIDHash = hex.EncodeToString(sum[:])
			}
		}
		if v, ok := ev.Payload["ssh_key_fp"].(string); ok && out.SSHKeyFP == "" {
			out.SSHKeyFP = strings.TrimSpace(v)
		}
		explicitDecoyProc, _ := ev.Payload["decoy_proc_actor"].(bool)
		actorComm, _ := ev.Payload["actor_comm"].(string)
		actorPID := parsePositiveInt64(ev.Payload["actor_pid"])
		maintenanceActor, _ := ev.Payload["maintenance_actor"].(bool)
		if (explicitDecoyProc || strings.TrimSpace(actorComm) != "" || actorPID > 0) && !maintenanceActor {
			out.DecoyProcActor = true
		}
		if assessment, ok := ev.Payload["client_assessment"].(map[string]any); ok {
			if ac, ok := assessment["actor_class"].(string); ok {
				out.ActorClass = strings.ToLower(strings.TrimSpace(ac))
			}
		}
		if out.ActorClass == "" {
			if ac, ok := ev.Payload["actor_class"].(string); ok {
				out.ActorClass = strings.ToLower(strings.TrimSpace(ac))
			}
		}
		extractPayloadDetections(ev.Payload, &out)
		if rawTech, ok := ev.Payload["mitre_techniques"]; ok {
			out.MITRETechniques = append(out.MITRETechniques, extractStringSlice(rawTech)...)
		}
		if ph, ok := ev.Payload["payload_hash"].(string); ok {
			out.PayloadHash = strings.ToLower(strings.TrimSpace(ph))
		}
		if out.PayloadHash == "" {
			if sig := extractPayloadSignatureSource(ev.Payload); sig != "" {
				out.PayloadHash = StructuralPayloadHash(sig)
			}
		}
	}
	out.MITRETechniques = detection.NormalizeTaxonomyTags(out.MITRETechniques)
	out.DetectionSeverities = normalizeUniqueLowerSlice(out.DetectionSeverities)
	out.DetectionCategories = normalizeUniqueLowerSlice(out.DetectionCategories)
	return out
}

func extractPayloadDetections(payload map[string]any, out *Event) {
	raw, ok := payload["detections"]
	if !ok || raw == nil {
		return
	}
	addHitMap := func(m map[string]any) {
		if sev, ok := m["severity"].(string); ok {
			if norm := normalizeDetectionSeverity(sev); norm != "" {
				out.DetectionSeverities = append(out.DetectionSeverities, norm)
			}
		}
		if cat, ok := m["category"].(string); ok {
			if c := strings.ToLower(strings.TrimSpace(cat)); c != "" {
				out.DetectionCategories = append(out.DetectionCategories, c)
			}
		}
		if techs, ok := m["mitre_techniques"]; ok {
			out.MITRETechniques = append(out.MITRETechniques, extractStringSlice(techs)...)
		}
	}
	count := 0
	switch list := raw.(type) {
	case []detection.Hit:
		for _, h := range list {
			count++
			if sev := normalizeDetectionSeverity(h.Severity); sev != "" {
				out.DetectionSeverities = append(out.DetectionSeverities, sev)
			}
			if cat := strings.ToLower(strings.TrimSpace(h.Category)); cat != "" {
				out.DetectionCategories = append(out.DetectionCategories, cat)
			}
			out.MITRETechniques = append(out.MITRETechniques, h.MITRETechniques...)
		}
	case []map[string]any:
		for _, m := range list {
			count++
			addHitMap(m)
		}
	case []any:
		for _, elem := range list {
			if m, ok := elem.(map[string]any); ok {
				count++
				addHitMap(m)
			}
		}
	}
	if out.AlertCount == 0 && count > 0 {
		out.AlertCount = count
	}
}

func extractStringSlice(raw any) []string {
	switch list := raw.(type) {
	case []string:
		return append([]string(nil), list...)
	case []any:
		out := make([]string, 0, len(list))
		for _, elem := range list {
			if s, ok := elem.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(list) == "" {
			return nil
		}
		return []string{list}
	default:
		return nil
	}
}

func extractPayloadSignatureSource(payload map[string]any) string {
	for _, key := range []string{"command", "cmd", "body"} {
		if s, ok := payload[key].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	if p, ok := payload["path"].(string); ok && strings.Contains(p, "?") {
		return p
	}
	return ""
}

func normalizeDetectionSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "严重":
		return "critical"
	case "high", "高危":
		return "high"
	case "medium", "中危":
		return "medium"
	case "low", "低危":
		return "low"
	case "info", "informational", "提示":
		return "info"
	default:
		return ""
	}
}

func normalizeUniqueLowerSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractClientFPValue(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.ToLower(strings.TrimSpace(v))
	case map[string]any:
		kind, _ := v["kind"].(string)
		hash, _ := v["hash"].(string)
		kind = strings.ToLower(strings.TrimSpace(kind))
		hash = strings.ToLower(strings.TrimSpace(hash))
		switch {
		case kind != "" && hash != "":
			return kind + ":" + hash
		case hash != "":
			return hash
		}
	}
	return ""
}

func parsePositiveInt64(raw any) int64 {
	switch v := raw.(type) {
	case int:
		return int64(v)
	case int32:
		return int64(v)
	case int64:
		return v
	case uint:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		if v > (1<<63)-1 {
			return (1 << 63) - 1
		}
		return int64(v)
	case float64:
		return int64(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
	}
	return 0
}

func extractTractSID(payload map[string]any) string {
	if sid, ok := payload["tract_sid"].(string); ok {
		if trimmed := strings.TrimSpace(sid); trimmed != "" {
			return trimmed
		}
	}
	if cookie, ok := payload["cookie"].(string); ok {
		if sid := parseCookieValue(cookie, "hn_tract_sid"); sid != "" {
			return sid
		}
	}
	switch headers := payload["headers"].(type) {
	case map[string]any:
		for k, v := range headers {
			if strings.EqualFold(k, "cookie") {
				if s, ok := v.(string); ok {
					if sid := parseCookieValue(s, "hn_tract_sid"); sid != "" {
						return sid
					}
				} else if list, ok := v.([]any); ok {
					for _, elem := range list {
						if s, ok := elem.(string); ok {
							if sid := parseCookieValue(s, "hn_tract_sid"); sid != "" {
								return sid
							}
						}
					}
				}
			}
		}
	case map[string]string:
		for k, v := range headers {
			if strings.EqualFold(k, "cookie") {
				if sid := parseCookieValue(v, "hn_tract_sid"); sid != "" {
					return sid
				}
			}
		}
	case http.Header:
		for _, v := range headers.Values("Cookie") {
			if sid := parseCookieValue(v, "hn_tract_sid"); sid != "" {
				return sid
			}
		}
	}
	return ""
}

func parseCookieValue(headerVal, name string) string {
	for _, part := range strings.Split(headerVal, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == name {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// Config configures an in-shard correlation Engine.
type Config struct {
	MaxCacheEntries        int
	MaxDossiers            int
	MaxTrackedKeys         int
	IdleWindowStandard     time.Duration
	IdleWindowElevated     time.Duration
	MaxLifetime            time.Duration
	LateEventGrace         time.Duration
	MaxObservedIPs         int
	RareArtifactMaxSources int
	CommonScannerHashes    []string
	IsProtected            func(ip string) bool
	OnEvict                func(EpisodeSnapshot)
	LoadSnapshot           func(domainID, sourceIP string, eventTime time.Time) (*EpisodeSnapshot, bool)
	IDFunc                 func() string
}

// EpisodeState holds the materialized convergence state for one AttackEpisode.
type EpisodeState struct {
	ID               string
	NetworkDomainID  string
	DossierID        string
	SourceIP         string
	Stage            string
	LifecycleStage   string
	Status           string
	RiskScore        int
	ActorClass       string
	RawEventCount    int64
	AlertCount       int
	DistinctServices int
	DistinctTargets  int
	CanaryPivot      bool
	IngressModes     []string
	ClientFPs        []string
	CanaryIDs        []string
	ArtifactSHA256s     []string
	MITRETechniques     []string
	DetectionSeverities []string
	SequenceHits        []string
	FirstSeenAt         time.Time
	LastSeenAt       time.Time
	PromotedIncident string
	Revision         int64
}

// ActiveSlot returns true while the episode is active and nil once closed or promoted.
func (e EpisodeState) ActiveSlot() *bool {
	if e.Status != StatusActive {
		return nil
	}
	v := true
	return &v
}

// ToStoreModel converts EpisodeState into a store.AttackEpisode ready for MySQL persistence.
func (e EpisodeState) ToStoreModel() store.AttackEpisode {
	return store.AttackEpisode{
		Base: store.Base{
			ID:        e.ID,
			CreatedAt: e.FirstSeenAt,
			UpdatedAt: e.LastSeenAt,
		},
		NetworkDomainID:  e.NetworkDomainID,
		DossierID:        e.DossierID,
		SourceIP:         e.SourceIP,
		ActiveSlot:       e.ActiveSlot(),
		Stage:            e.Stage,
		Status:           e.Status,
		RiskScore:        e.RiskScore,
		ActorClass:       e.ActorClass,
		RawEventCount:    e.RawEventCount,
		AlertCount:       e.AlertCount,
		DistinctServices: e.DistinctServices,
		DistinctTargets:  e.DistinctTargets,
		IngressModes:     mustJSONSlice(e.IngressModes),
		ClientFPs:        mustJSONSlice(e.ClientFPs),
		CanaryIDs:        mustJSONSlice(e.CanaryIDs),
		ArtifactSHA256s:  mustJSONSlice(e.ArtifactSHA256s),
		MITRETechniques:  mustJSONSlice(e.MITRETechniques),
		FirstSeenAt:      e.FirstSeenAt,
		LastSeenAt:       e.LastSeenAt,
		PromotedIncident: e.PromotedIncident,
		Revision:         e.Revision,
	}
}

// EpisodeSnapshot captures full internal sets required to restore an evicted
// episode losslessly when a late event arrives within the grace window.
type EpisodeSnapshot struct {
	State    EpisodeState
	Services []string
	Targets  []string
}

// DossierState holds the materialized state for one AttackerDossier.
type DossierState struct {
	ID                  string
	Status              string
	MaxStage            string
	MaxRiskScore        int
	ActorClass          string
	EpisodeCount        int
	TotalEvents         int64
	ObservedIPs         []string
	IdentityAnchors     []string
	ClientFPs           []string
	PatientZeroNodes    []string
	MITRETechniques     []string
	SequenceHits        []string
	FirstSeenAt         time.Time
	LastSeenAt          time.Time
	ConfirmedReason     string
	MassBotnetSuspected bool
	Revision            int64
}

// ToStoreModel converts DossierState into a store.AttackerDossier ready for MySQL persistence.
func (d DossierState) ToStoreModel() store.AttackerDossier {
	reason := d.ConfirmedReason
	if d.MassBotnetSuspected && !strings.Contains(reason, FlagMassBotnetSuspected) {
		if reason == "" {
			reason = FlagMassBotnetSuspected
		} else {
			reason = reason + ";" + FlagMassBotnetSuspected
		}
	}
	return store.AttackerDossier{
		Base: store.Base{
			ID:        d.ID,
			CreatedAt: d.FirstSeenAt,
			UpdatedAt: d.LastSeenAt,
		},
		Status:           d.Status,
		MaxStage:         d.MaxStage,
		MaxRiskScore:     d.MaxRiskScore,
		ActorClass:       d.ActorClass,
		EpisodeCount:     d.EpisodeCount,
		TotalEvents:      d.TotalEvents,
		ObservedIPs:      mustJSONSlice(d.ObservedIPs),
		IdentityAnchors:  mustJSONSlice(d.IdentityAnchors),
		ClientFPs:        mustJSONSlice(d.ClientFPs),
		PatientZeroNodes: mustJSONSlice(d.PatientZeroNodes),
		FirstSeenAt:      d.FirstSeenAt,
		LastSeenAt:       d.LastSeenAt,
		ConfirmedReason:  truncateStr(reason, 255),
		Revision:         d.Revision,
	}
}

// RelatedDossierHint records a soft-signal relationship without triggering a strong merge.
type RelatedDossierHint struct {
	DossierID string
	Reasons   []string
	Score     int
}

// EpisodeUpdate represents an incremental AttackEpisode mutation.
type EpisodeUpdate struct {
	State        EpisodeState
	StoreModel   store.AttackEpisode
	Created      bool
	Closed       bool
	StageChanged bool
	RiskChanged  bool
}

// DossierUpdate represents an incremental AttackerDossier mutation.
type DossierUpdate struct {
	State             DossierState
	StoreModel        store.AttackerDossier
	Created           bool
	MergedDossierIDs  []string
	SplitMassBotnet   bool
	PromotedConfirmed bool
	RelatedDossiers   []RelatedDossierHint
}

// ProcessResult is returned by Engine.ProcessEvent.
type ProcessResult struct {
	Skipped       bool
	SkipReason    string
	Episode       *EpisodeUpdate
	ClosedEpisode *EpisodeUpdate
	Dossier       *DossierUpdate
	Evicted       []EpisodeSnapshot
}

func mustJSONSlice(items []string) datatypes.JSON {
	if len(items) == 0 {
		return datatypes.JSON([]byte("[]"))
	}
	b, err := json.Marshal(items)
	if err != nil {
		return datatypes.JSON([]byte("[]"))
	}
	return datatypes.JSON(b)
}

func decodeJSONStringSlice(raw datatypes.JSON) []string {
	if len(raw) == 0 {
		return nil
	}
	var items []string
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil
	}
	return items
}

// EpisodeSnapshotFromStore converts a persisted store.AttackEpisode into an
// EpisodeSnapshot suitable for RestoreEpisode hydration on restart or cache miss.
func EpisodeSnapshotFromStore(ep store.AttackEpisode) EpisodeSnapshot {
	status := strings.TrimSpace(ep.Status)
	if status == "" {
		status = StatusActive
	}
	stage := strings.TrimSpace(ep.Stage)
	if stage == "" {
		stage = StageRecon
	}
	lifecycle := stage
	if status == StatusClosed {
		lifecycle = StageClosed
	}
	canaries := decodeJSONStringSlice(ep.CanaryIDs)
	return EpisodeSnapshot{
		State: EpisodeState{
			ID:               ep.ID,
			NetworkDomainID:  ep.NetworkDomainID,
			DossierID:        ep.DossierID,
			SourceIP:         ep.SourceIP,
			Stage:            stage,
			LifecycleStage:   lifecycle,
			Status:           status,
			RiskScore:        ep.RiskScore,
			ActorClass:       ep.ActorClass,
			RawEventCount:    ep.RawEventCount,
			AlertCount:       ep.AlertCount,
			DistinctServices: ep.DistinctServices,
			DistinctTargets:  ep.DistinctTargets,
			CanaryPivot:      len(canaries) > 0,
			IngressModes:     decodeJSONStringSlice(ep.IngressModes),
			ClientFPs:        decodeJSONStringSlice(ep.ClientFPs),
			CanaryIDs:        canaries,
			ArtifactSHA256s:  decodeJSONStringSlice(ep.ArtifactSHA256s),
			MITRETechniques:  decodeJSONStringSlice(ep.MITRETechniques),
			FirstSeenAt:      ep.FirstSeenAt.UTC(),
			LastSeenAt:       ep.LastSeenAt.UTC(),
			PromotedIncident: ep.PromotedIncident,
			Revision:         ep.Revision,
		},
	}
}

// DossierStateFromStore converts a persisted store.AttackerDossier into a
// DossierState suitable for RestoreDossier hydration on restart.
func DossierStateFromStore(d store.AttackerDossier) DossierState {
	status := strings.TrimSpace(d.Status)
	if status == "" {
		status = DossierTracking
	}
	stage := strings.TrimSpace(d.MaxStage)
	if stage == "" {
		stage = StageRecon
	}
	return DossierState{
		ID:                  d.ID,
		Status:              status,
		MaxStage:            stage,
		MaxRiskScore:        d.MaxRiskScore,
		ActorClass:          d.ActorClass,
		EpisodeCount:        d.EpisodeCount,
		TotalEvents:         d.TotalEvents,
		ObservedIPs:         decodeJSONStringSlice(d.ObservedIPs),
		IdentityAnchors:     decodeJSONStringSlice(d.IdentityAnchors),
		ClientFPs:           decodeJSONStringSlice(d.ClientFPs),
		PatientZeroNodes:    decodeJSONStringSlice(d.PatientZeroNodes),
		FirstSeenAt:         d.FirstSeenAt.UTC(),
		LastSeenAt:          d.LastSeenAt.UTC(),
		ConfirmedReason:     d.ConfirmedReason,
		MassBotnetSuspected: strings.Contains(d.ConfirmedReason, FlagMassBotnetSuspected),
		Revision:            d.Revision,
	}
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

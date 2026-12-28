package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const maxEpisodeMergedJSONItems = 64

// EpisodeStageRank returns the monotonic rank for an AttackEpisode kill-chain stage.
func EpisodeStageRank(stage string) int {
	switch strings.ToLower(strings.TrimSpace(stage)) {
	case "recon":
		return 1
	case "probing":
		return 2
	case "credential_access":
		return 3
	case "lateral_pivot":
		return 4
	case "payload_staging":
		return 5
	default:
		return 0
	}
}

func episodeActorRank(actor string) int {
	switch strings.ToLower(strings.TrimSpace(actor)) {
	case "interactive_human", "human":
		return 5
	case "headless_browser":
		return 4
	case "autonomous_crawler":
		return 3
	case "spoofed_tool":
		return 2
	case "mass_scanner":
		return 1
	default:
		return 0
	}
}

// MergeJSONStringSlices unions two JSON string arrays into a sorted,
// deduplicated JSON array capped at limit elements (when limit > 0).
func MergeJSONStringSlices(a, b datatypes.JSON, limit int) datatypes.JSON {
	seen := make(map[string]struct{})
	addJSON := func(raw datatypes.JSON) {
		if len(raw) == 0 {
			return
		}
		var items []string
		if err := json.Unmarshal(raw, &items); err != nil {
			return
		}
		for _, item := range items {
			if s := strings.TrimSpace(item); s != "" {
				seen[s] = struct{}{}
			}
		}
	}
	addJSON(a)
	addJSON(b)
	if len(seen) == 0 {
		return datatypes.JSON([]byte("[]"))
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return datatypes.JSON([]byte("[]"))
	}
	return datatypes.JSON(encoded)
}

func isDuplicateKeyErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "error 1062")
}

// UpsertAttackEpisodeMonotonic creates or monotonically merges an AttackEpisode
// so restarts, LRU evictions, or concurrent HA replicas never regress stage,
// risk_score, actor_class, counters, or evidence sets. On update, ep is mutated
// in place with the canonical merged fields (including the existing row ID).
func UpsertAttackEpisodeMonotonic(tx *gorm.DB, ep *AttackEpisode) error {
	if tx == nil || ep == nil {
		return nil
	}
	if strings.TrimSpace(ep.ID) == "" {
		ep.ID = NewBase().ID
	}
	if strings.TrimSpace(ep.Stage) == "" {
		ep.Stage = "recon"
	}
	if strings.TrimSpace(ep.Status) == "" {
		ep.Status = "active"
	}
	if ep.Status == "active" {
		active := true
		ep.ActiveSlot = &active
	} else {
		ep.ActiveSlot = nil
	}

	findExisting := func() (*AttackEpisode, bool, error) {
		var existing AttackEpisode
		q := tx
		if tx.Dialector != nil && tx.Dialector.Name() == "mysql" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		err := q.Where("network_domain_id = ? AND source_ip = ? AND active_slot IS NOT NULL", ep.NetworkDomainID, ep.SourceIP).
			First(&existing).Error
		if err == nil {
			return &existing, true, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, false, err
		}
		err = q.Where("id = ?", ep.ID).First(&existing).Error
		if err == nil {
			return &existing, true, nil
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}

	existing, found, err := findExisting()
	if err != nil {
		return err
	}
	if !found {
		if err := tx.Create(ep).Error; err == nil {
			return nil
		} else if !isDuplicateKeyErr(err) {
			return err
		}
		existing, found, err = findExisting()
		if err != nil {
			return err
		}
		if !found {
			return errors.New("concurrent attack_episode conflict could not locate existing row")
		}
	}

	// Merge incoming state monotonically onto existing row.
	ep.ID = existing.ID
	ep.CreatedAt = existing.CreatedAt
	if existing.DossierID != "" {
		ep.DossierID = existing.DossierID
	}
	if EpisodeStageRank(existing.Stage) > EpisodeStageRank(ep.Stage) {
		ep.Stage = existing.Stage
	}
	if existing.Status == "promoted_incident" || ep.Status == "promoted_incident" {
		ep.Status = "promoted_incident"
	} else if existing.Status == "closed" || ep.Status == "closed" {
		ep.Status = "closed"
	} else {
		ep.Status = "active"
	}
	if ep.Status == "active" {
		active := true
		ep.ActiveSlot = &active
	} else {
		ep.ActiveSlot = nil
	}
	if existing.RiskScore > ep.RiskScore {
		ep.RiskScore = existing.RiskScore
	}
	if episodeActorRank(existing.ActorClass) > episodeActorRank(ep.ActorClass) {
		ep.ActorClass = existing.ActorClass
	} else if strings.TrimSpace(ep.ActorClass) == "" {
		ep.ActorClass = existing.ActorClass
	}
	if existing.RawEventCount > ep.RawEventCount {
		ep.RawEventCount = existing.RawEventCount
	}
	if existing.AlertCount > ep.AlertCount {
		ep.AlertCount = existing.AlertCount
	}
	if existing.DistinctServices > ep.DistinctServices {
		ep.DistinctServices = existing.DistinctServices
	}
	if existing.DistinctTargets > ep.DistinctTargets {
		ep.DistinctTargets = existing.DistinctTargets
	}
	ep.IngressModes = MergeJSONStringSlices(existing.IngressModes, ep.IngressModes, maxEpisodeMergedJSONItems)
	ep.ClientFPs = MergeJSONStringSlices(existing.ClientFPs, ep.ClientFPs, maxEpisodeMergedJSONItems)
	ep.CanaryIDs = MergeJSONStringSlices(existing.CanaryIDs, ep.CanaryIDs, maxEpisodeMergedJSONItems)
	ep.ArtifactSHA256s = MergeJSONStringSlices(existing.ArtifactSHA256s, ep.ArtifactSHA256s, maxEpisodeMergedJSONItems)
	ep.MITRETechniques = MergeJSONStringSlices(existing.MITRETechniques, ep.MITRETechniques, maxEpisodeMergedJSONItems)
	ep.SequenceHits = MergeJSONStringSlices(existing.SequenceHits, ep.SequenceHits, maxEpisodeMergedJSONItems)
	if !existing.FirstSeenAt.IsZero() && (ep.FirstSeenAt.IsZero() || existing.FirstSeenAt.Before(ep.FirstSeenAt)) {
		ep.FirstSeenAt = existing.FirstSeenAt
	}
	if !existing.LastSeenAt.IsZero() && (ep.LastSeenAt.IsZero() || existing.LastSeenAt.After(ep.LastSeenAt)) {
		ep.LastSeenAt = existing.LastSeenAt
	}
	if existing.PromotedIncident != "" && ep.PromotedIncident == "" {
		ep.PromotedIncident = existing.PromotedIncident
	}
	if ep.Revision <= existing.Revision {
		ep.Revision = existing.Revision + 1
	}
	if !existing.UpdatedAt.IsZero() && (ep.UpdatedAt.IsZero() || existing.UpdatedAt.After(ep.UpdatedAt)) {
		ep.UpdatedAt = existing.UpdatedAt
	}

	// Use GORM's struct field mapping via Select("*").Omit(...) so column names
	// always match AutoMigrate (e.g. client_f_ps / canary_i_ds) and nil
	// ActiveSlot writes SQL NULL to release the active unique slot.
	return tx.Model(&AttackEpisode{}).
		Where("id = ?", existing.ID).
		Select("*").
		Omit("id", "created_at", "deleted_at", "network_domain_id", "source_ip").
		Updates(ep).Error
}

// AttackEpisode tracks a converged multi-stage kill-chain campaign for one
// (network_domain_id, source_ip). ActiveSlot is true while active and set to
// NULL upon closure so MySQL 8 enforces a single active episode without locks
// or external caches.
type AttackEpisode struct {
	Base
	NetworkDomainID  string         `json:"network_domain_id" gorm:"type:char(36);size:36;not null;uniqueIndex:idx_active_attack_episode,priority:1;index:idx_ep_domain_src,priority:1;index:idx_ep_domain_status_last,priority:1"`
	DossierID        string         `json:"dossier_id" gorm:"type:char(36);size:36;not null;index"`
	SourceIP         string         `json:"source_ip" gorm:"size:64;not null;uniqueIndex:idx_active_attack_episode,priority:2;index:idx_ep_domain_src,priority:2"`
	ActiveSlot       *bool          `json:"-" gorm:"uniqueIndex:idx_active_attack_episode,priority:3"`
	Stage            string         `json:"stage" gorm:"size:32;not null;index"`
	Status           string         `json:"status" gorm:"size:24;not null;index;index:idx_ep_domain_status_last,priority:2;index:idx_ep_status_risk,priority:1"`
	RiskScore        int            `json:"risk_score" gorm:"not null;index;index:idx_ep_status_risk,priority:2"`
	ActorClass       string         `json:"actor_class" gorm:"size:32;not null"`
	RawEventCount    int64          `json:"raw_event_count" gorm:"not null"`
	AlertCount       int            `json:"alert_count" gorm:"not null"`
	DistinctServices int            `json:"distinct_services" gorm:"not null"`
	DistinctTargets  int            `json:"distinct_targets" gorm:"not null"`
	IngressModes     datatypes.JSON `json:"ingress_modes" gorm:"type:json"`
	ClientFPs        datatypes.JSON `json:"client_fps" gorm:"type:json"`
	CanaryIDs        datatypes.JSON `json:"canary_ids" gorm:"type:json"`
	ArtifactSHA256s  datatypes.JSON `json:"artifact_sha256s" gorm:"type:json"`
	MITRETechniques  datatypes.JSON `json:"mitre_techniques" gorm:"type:json"`
	SequenceHits     datatypes.JSON `json:"sequence_hits" gorm:"type:json"`
	FirstSeenAt      time.Time      `json:"first_seen_at" gorm:"not null;index"`
	LastSeenAt       time.Time      `json:"last_seen_at" gorm:"not null;index;index:idx_ep_domain_status_last,priority:3"`
	PromotedIncident string         `json:"promoted_incident_id,omitempty" gorm:"type:char(36);size:36"`
	Revision         int64          `json:"revision" gorm:"not null;default:1"`
}

// AttackerDossier links one or more AttackEpisodes across rotating source IPs
// via hard deterministic identity pivots (canary breadcrumbs, sticky session
// cookies, SSH key fingerprints, or rare artifacts).
type AttackerDossier struct {
	Base
	Status           string         `json:"status" gorm:"size:24;not null;index;index:idx_dos_status_last,priority:1;index:idx_dos_status_risk,priority:1"`
	MaxStage         string         `json:"max_stage" gorm:"size:32;not null"`
	MaxRiskScore     int            `json:"max_risk_score" gorm:"not null;index;index:idx_dos_status_risk,priority:2"`
	ActorClass       string         `json:"actor_class" gorm:"size:32;not null"`
	EpisodeCount     int            `json:"episode_count" gorm:"not null"`
	TotalEvents      int64          `json:"total_events" gorm:"not null"`
	ObservedIPs      datatypes.JSON `json:"observed_ips" gorm:"type:json"`
	IdentityAnchors  datatypes.JSON `json:"identity_anchors" gorm:"type:json"`
	ClientFPs        datatypes.JSON `json:"client_fps" gorm:"type:json"`
	PatientZeroNodes datatypes.JSON `json:"patient_zero_nodes" gorm:"type:json"`
	MITRETechniques  datatypes.JSON `json:"mitre_techniques" gorm:"type:json"`
	SequenceHits     datatypes.JSON `json:"sequence_hits" gorm:"type:json"`
	FirstSeenAt      time.Time      `json:"first_seen_at" gorm:"not null"`
	LastSeenAt       time.Time      `json:"last_seen_at" gorm:"not null;index;index:idx_dos_status_last,priority:2"`
	ConfirmedReason  string         `json:"confirmed_reason,omitempty" gorm:"size:255"`
	Revision         int64          `json:"revision" gorm:"not null;default:1"`
}

// WebBundle stores metadata for a Pure-Go cloned or imported CAS web decoy bundle.
type WebBundle struct {
	Base
	SHA256        string         `json:"sha256" gorm:"column:sha256;type:char(64);size:64;not null;uniqueIndex"`
	Name          string         `json:"name" gorm:"size:128;not null"`
	SourceURL     string         `json:"source_url" gorm:"size:1024;not null;default:''"`
	FaviconMMH3   int32          `json:"favicon_mmh3" gorm:"column:favicon_mmh3;not null;default:0"`
	CaptureFields datatypes.JSON `json:"capture_fields" gorm:"type:json"`
	ErrorProfile  datatypes.JSON `json:"error_profile" gorm:"type:json"`
	FileCount     int            `json:"file_count" gorm:"not null;default:0"`
	TotalBytes    int64          `json:"total_bytes" gorm:"not null;default:0"`
	Revision      int64          `json:"revision" gorm:"not null;default:1"`
}

// ResponseLease tracks a finite-TTL, single-host active response fence
// (block_ingress, rate_limit, or capture_pcap) assigned to a node.
// ActiveSlot is true while active and NULL on terminal states to release the unique slot.
type ResponseLease struct {
	Base
	NodeID          string     `json:"node_id" gorm:"type:char(36);size:36;not null;uniqueIndex:idx_active_response_lease,priority:1;index"`
	NetworkDomainID string     `json:"network_domain_id" gorm:"type:char(36);size:36;not null;index"`
	EpisodeID       string     `json:"episode_id,omitempty" gorm:"type:char(36);size:36;index"`
	AttackerIP      string     `json:"attacker_ip" gorm:"size:64;not null;uniqueIndex:idx_active_response_lease,priority:2;index"`
	Action          string     `json:"action" gorm:"size:32;not null;uniqueIndex:idx_active_response_lease,priority:3;index"`
	ActiveSlot      *bool      `json:"-" gorm:"uniqueIndex:idx_active_response_lease,priority:4"`
	Status          string     `json:"status" gorm:"size:24;not null;default:'active';index"`
	RatePerSec      int        `json:"rate_per_sec" gorm:"not null;default:0"`
	Burst           int        `json:"burst" gorm:"not null;default:0"`
	PCAPMaxBytes    int64      `json:"pcap_max_bytes" gorm:"not null;default:0"`
	PCAPArtifactSHA string     `json:"pcap_artifact_sha256,omitempty" gorm:"column:pcap_artifact_sha;type:char(64);size:64;not null;default:''"`
	ExpiresAt       time.Time  `json:"expires_at" gorm:"not null;index"`
	AppliedDigest   string     `json:"applied_digest,omitempty" gorm:"size:64;not null;default:''"`
	Revision        int64      `json:"revision" gorm:"not null;default:1"`
}

package store

import (
	"time"

	"gorm.io/datatypes"
)

// TractionConnector represents an upstream WAF / L7 gateway integration for
// inbound diversion triggers, pull feeds, and/or signed push webhooks.
type TractionConnector struct {
	Base
	Name              string         `json:"name" gorm:"size:128;not null"`
	DomainID          string         `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;index"`
	Kind              string         `json:"kind" gorm:"size:32;not null"`
	SyncMode          string         `json:"sync_mode" gorm:"size:16;not null;default:pull"`
	Enabled           bool           `json:"enabled" gorm:"not null;default:false"`
	TrustedProxyCIDRs datatypes.JSON `json:"trusted_proxy_cidrs" gorm:"column:trusted_proxy_cidrs;type:json;not null"`
	RequireSignature  bool           `json:"require_signature" gorm:"not null;default:true"`
	TargetPotID       *string        `json:"target_pot_id,omitempty" gorm:"type:char(36);index"`
	TargetUpstream    string         `json:"target_upstream" gorm:"size:255;not null"`
	Config            datatypes.JSON `json:"-" gorm:"type:json;not null"`
	FeedRevision      int64          `json:"feed_revision" gorm:"not null;default:1"`
	KillSwitch        bool           `json:"kill_switch" gorm:"not null;default:false"`
	LastPullAt        *time.Time     `json:"last_pull_at,omitempty"`
	LastPullIP        string         `json:"last_pull_ip,omitempty" gorm:"column:last_pull_ip;size:64"`
	Revision          int64          `json:"revision" gorm:"not null;default:1"`
}

// TractionPolicy defines when an inbound WAF signal or internal Honeynet
// detection creates or extends an L7 attacker diversion lease.
type TractionPolicy struct {
	Base
	Name            string         `json:"name" gorm:"size:128;not null"`
	Enabled         bool           `json:"enabled" gorm:"not null;default:false"`
	DomainID        string         `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;index"`
	ConnectorID     *string        `json:"connector_id,omitempty" gorm:"type:char(36);index"`
	TriggerSource   string         `json:"trigger_source" gorm:"size:32;not null"`
	MatchConditions datatypes.JSON `json:"match_conditions" gorm:"type:json;not null"`
	TargetPotID     *string        `json:"target_pot_id,omitempty" gorm:"type:char(36);index"`
	TargetUpstream  string         `json:"target_upstream" gorm:"size:255;not null"`
	TTLSeconds      int            `json:"ttl_seconds" gorm:"column:ttl_seconds;not null;default:3600"`
	Revision        int64          `json:"revision" gorm:"not null;default:1"`
}

// TractionLease is a time-bounded L7 diversion of one single attacker host IP
// within a network domain. Setting ActiveSlot to NULL on terminal states frees
// the unique active slot in both SQLite and MySQL 8 while retaining history.
type TractionLease struct {
	Base
	DomainID       string     `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;uniqueIndex:idx_active_traction_lease,priority:1;index"`
	AttackerIP     string     `json:"attacker_ip" gorm:"size:64;not null;uniqueIndex:idx_active_traction_lease,priority:2;index"`
	ActiveSlot     *bool      `json:"-" gorm:"uniqueIndex:idx_active_traction_lease,priority:3"`
	PolicyID       *string    `json:"policy_id,omitempty" gorm:"type:char(36);index"`
	ConnectorID    *string    `json:"connector_id,omitempty" gorm:"type:char(36);index"`
	TargetPotID    *string    `json:"target_pot_id,omitempty" gorm:"type:char(36);index"`
	TargetUpstream string     `json:"target_upstream" gorm:"size:255;not null"`
	SourceWAF      string     `json:"source_waf" gorm:"column:source_waf;size:128;not null"`
	TriggerEventID string     `json:"trigger_event_id,omitempty" gorm:"column:trigger_event_id;size:128;index"`
	Reason         string     `json:"reason" gorm:"size:512;not null"`
	Status         string     `json:"status" gorm:"size:32;not null;index"`
	TTLSeconds     int        `json:"ttl_seconds" gorm:"column:ttl_seconds;not null"`
	ExpiresAt      time.Time  `json:"expires_at" gorm:"not null;index"`
	HitCount       int64      `json:"hit_count" gorm:"not null;default:0"`
	LastHitAt      *time.Time `json:"last_hit_at,omitempty"`
	RevokedBy      string     `json:"revoked_by,omitempty" gorm:"type:char(36)"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokeReason   string     `json:"revoke_reason,omitempty" gorm:"size:512"`
	Revision       int64      `json:"revision" gorm:"not null;default:1"`
}

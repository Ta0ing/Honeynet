package store

import "time"

// ResponsePolicy duration bounds (seconds).
const (
	MinResponsePolicyDurationSec = 60
	MaxResponsePolicyDurationSec = 86400
)

// ResponsePolicy defines an automated, AttackEpisode-driven active response
// escalation rule (capture_pcap, rate_limit, or block_ingress).
type ResponsePolicy struct {
	Base
	Name            string     `json:"name" gorm:"size:128;not null"`
	Enabled         bool       `json:"enabled" gorm:"not null;default:true;index"`
	NetworkDomainID string     `json:"network_domain_id" gorm:"type:char(36);size:36;not null;default:'';index"`
	TriggerStage    string     `json:"trigger_stage" gorm:"size:32;not null;index"`
	MinRiskScore    int        `json:"min_risk_score" gorm:"not null;default:85"`
	Action          string     `json:"action" gorm:"size:32;not null"`
	DurationSec     int        `json:"duration_sec" gorm:"not null;default:600"`
	RatePerSec      int        `json:"rate_per_sec" gorm:"not null;default:0"`
	Burst           int        `json:"burst" gorm:"not null;default:0"`
	NodeID          string     `json:"node_id,omitempty" gorm:"type:char(36);size:36;not null;default:''"`
	PCAPMaxBytes    int64      `json:"pcap_max_bytes" gorm:"not null;default:0"`
	LastTriggeredAt *time.Time `json:"last_triggered_at,omitempty"`
}

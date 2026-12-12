package store

import "time"

// Incident records an operator's selection. Archiving it never acknowledges
// the source alerts. No event payload or rule/channel configuration is copied.
type Incident struct {
	Base
	AnchorID   string     `json:"anchor_id" gorm:"type:char(36);not null"`
	SourceIP   string     `json:"source_ip" gorm:"size:64;not null"`
	Service    string     `json:"service" gorm:"size:64;not null"`
	AlertCount int        `json:"alert_count" gorm:"not null"`
	EventCount int        `json:"event_count" gorm:"not null"`
	FirstAt    time.Time  `json:"first_at" gorm:"not null"`
	LastAt     time.Time  `json:"last_at" gorm:"not null"`
	CreatedBy  string     `json:"-" gorm:"type:char(36);not null"`
	ArchivedBy string     `json:"-" gorm:"type:char(36)"`
	ArchivedAt *time.Time `json:"archived_at,omitempty" gorm:"index"`
}

// An alert belongs to at most one incident, even across concurrent requests.
// Preserve identifiers and time after the alert or its rule leaves retention.
type IncidentAlert struct {
	AlertID     string    `json:"alert_id" gorm:"type:char(36);primaryKey"`
	IncidentID  string    `json:"-" gorm:"type:char(36);not null;index"`
	EventID     string    `json:"event_id" gorm:"type:char(36);not null"`
	RuleID      string    `json:"rule_id,omitempty" gorm:"type:char(36)"`
	Level       string    `json:"level" gorm:"size:32;not null"`
	TriggeredAt time.Time `json:"triggered_at" gorm:"not null"`
}

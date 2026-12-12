package store

import "time"

// AssetMarker contains only a synthetic inventory label. It has no cloud
// connection, account credentials, network endpoint or deployment target.
type AssetMarker struct {
	Base
	Label       string     `json:"label" gorm:"size:32;not null;uniqueIndex"`
	Kind        string     `json:"kind" gorm:"size:16;not null"`
	Enabled     bool       `json:"enabled" gorm:"not null"`
	ActiveSince *time.Time `json:"active_since"`
	Revision    int64      `json:"revision" gorm:"not null;default:1"`
	HitCount    int64      `json:"hit_count" gorm:"not null;default:0"`
	LastHitAt   *time.Time `json:"last_hit_at"`
}

// AssetMarkerHit is a manually imported match. RecordID is the stable UUID
// supplied by the operator for replay protection, independent of the alert.
type AssetMarkerHit struct {
	Base
	RecordID   string    `json:"record_id" gorm:"type:char(36);not null;uniqueIndex"`
	MarkerID   string    `json:"marker_id" gorm:"type:char(36);not null;index:idx_marker_observations,priority:1"`
	ObservedAt time.Time `json:"observed_at" gorm:"not null;index:idx_marker_observations,priority:2"`
	Action     string    `json:"action" gorm:"size:32;not null"`
	AlertID    string    `json:"alert_id" gorm:"type:char(36);not null;uniqueIndex"`
	OperatorID string    `json:"-" gorm:"type:char(36);not null"`
}

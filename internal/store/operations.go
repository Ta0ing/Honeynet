package store

import (
	"time"

	"gorm.io/datatypes"
)

// OperationFollowup is a user-initiated comparison, never an instruction to
// change a node. NULL on completed rows frees the unique active topic slot.
type OperationFollowup struct {
	Base
	OwnerID       string         `gorm:"type:char(36);not null;uniqueIndex:idx_active_followup,priority:1"`
	Topic         string         `gorm:"size:16;not null;uniqueIndex:idx_active_followup,priority:2;uniqueIndex:idx_followup_suggestion,priority:2"`
	Active        *bool          `gorm:"uniqueIndex:idx_active_followup,priority:3"`
	RunID         *string        `gorm:"type:char(36);uniqueIndex:idx_followup_suggestion,priority:1"`
	Baseline      datatypes.JSON `gorm:"type:json;not null"`
	CurrentSample datatypes.JSON `gorm:"type:json;not null"`
	Checks        int            `gorm:"not null;default:0"`
	NextCheckAt   *time.Time     `gorm:"index"`
	FinishedAt    *time.Time
}

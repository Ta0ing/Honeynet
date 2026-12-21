package store

import (
	"time"

	"gorm.io/datatypes"
)

// SteeringDelivery is the durable outbound webhook delivery queue shared by
// WAF Traction Push connectors and Network Device webhook connectors.
type SteeringDelivery struct {
	Base
	Kind           string         `json:"kind" gorm:"size:32;not null;index"`
	ConnectorType  string         `json:"connector_type" gorm:"size:16;not null;index"`
	ConnectorID    string         `json:"connector_id" gorm:"type:char(36);not null;index"`
	ConnectorName  string         `json:"connector_name" gorm:"size:128"`
	LeaseID        string         `json:"lease_id,omitempty" gorm:"type:char(36);index"`
	LeaseRevision  int64          `json:"lease_revision" gorm:"not null;default:1"`
	IdempotencyKey string         `json:"idempotency_key" gorm:"size:64;not null;uniqueIndex"`
	Payload        datatypes.JSON `json:"-" gorm:"type:json;not null"`
	Status         string         `json:"status" gorm:"size:32;not null;index;default:pending"`
	Attempt        int            `json:"attempt" gorm:"not null;default:0"`
	HTTPStatus     int            `json:"http_status,omitempty" gorm:"not null;default:0"`
	ReceiptDigest  string         `json:"receipt_digest,omitempty" gorm:"size:64"`
	LastError      string         `json:"last_error,omitempty" gorm:"size:1024"`
	NextAttempt    time.Time      `json:"next_attempt" gorm:"index"`
	LastAttempt    *time.Time     `json:"last_attempt,omitempty"`
	DeliveredAt    *time.Time     `json:"delivered_at,omitempty"`
}

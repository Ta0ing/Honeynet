package store

import (
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// NetworkDevice defines a declarative router/switch/PBR profile for Dark-IP
// sinkhole routing or policy-based redirection, with optional webhook linkage.
type NetworkDevice struct {
	Base
	Name          string         `json:"name" gorm:"size:128;not null"`
	DomainID      string         `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;index"`
	Vendor        string         `json:"vendor" gorm:"size:32;not null"`
	Mode          string         `json:"mode" gorm:"size:32;not null"`
	Enabled       bool           `json:"enabled" gorm:"not null;default:false"`
	DeviceMeta    datatypes.JSON `json:"device_meta" gorm:"type:json;not null"`
	ConnectorMode string         `json:"connector_mode" gorm:"size:16;not null;default:manual"`
	Config        datatypes.JSON `json:"-" gorm:"type:json;not null"`
	Revision      int64          `json:"revision" gorm:"not null;default:1"`
}

// DarkIPLease tracks the guarded migration of an unused IP in a network domain
// to a target Honeynet node (candidate -> active -> conflict_yielded / revoked / expired).
// Setting ActiveSlot to NULL on terminal states frees the unique active slot.
type DarkIPLease struct {
	Base
	DomainID            string     `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;uniqueIndex:idx_active_darkip_lease,priority:1;index"`
	DarkIP              string     `json:"dark_ip" gorm:"size:64;not null;uniqueIndex:idx_active_darkip_lease,priority:2;index"`
	ActiveSlot          *bool      `json:"-" gorm:"uniqueIndex:idx_active_darkip_lease,priority:3"`
	DeviceID            *string    `json:"device_id,omitempty" gorm:"type:char(36);index"`
	TargetNodeID        string     `json:"target_node_id" gorm:"type:char(36);not null;index"`
	NextHopIP           string     `json:"next_hop_ip" gorm:"size:64;not null"`
	InterfaceName       string     `json:"interface_name,omitempty" gorm:"size:64"`
	Mode                string     `json:"mode" gorm:"size:32;not null"`
	Status              string     `json:"status" gorm:"size:32;not null;index"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty" gorm:"index"`
	ApplyDigest         string     `json:"apply_digest" gorm:"size:64"`
	RollbackDigest      string     `json:"rollback_digest" gorm:"size:64"`
	NodeAppliedRevision int64      `json:"node_applied_revision" gorm:"not null;default:0"`
	NodeSyncStatus      string     `json:"node_sync_status" gorm:"size:16;not null;default:pending"`
	DeviceReceiptStatus string     `json:"device_receipt_status" gorm:"size:32;not null;default:pending"`
	DeviceReceiptAt     *time.Time `json:"device_receipt_at,omitempty"`
	DeviceReceiptBy     string     `json:"-" gorm:"type:char(36)"`
	DeviceReceiptNote   string     `json:"device_receipt_note,omitempty" gorm:"size:512"`
	YieldReason         string     `json:"yield_reason,omitempty" gorm:"size:512"`
	YieldedAt           *time.Time `json:"yielded_at,omitempty"`
	CatchAllPorts       bool       `json:"catch_all_ports" gorm:"not null;default:false"`
	CatchAllBanner      string     `json:"catch_all_banner,omitempty" gorm:"size:256"`
	Revision            int64      `json:"revision" gorm:"not null;default:1"`
}

// AdvanceDarkIPRevision increments the target node's monotonic Dark-IP
// snapshot revision inside the caller's transaction.
func AdvanceDarkIPRevision(tx *gorm.DB, nodeID string) error {
	result := tx.Model(&Node{}).Where("id = ?", nodeID).Updates(map[string]any{
		"dark_ip_revision":    gorm.Expr("dark_ip_revision + 1"),
		"dark_ip_sync_status": "pending",
		"dark_ip_sync_error":  "",
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

package store

import (
	"time"

	"gorm.io/datatypes"
)

// ActionProposal status constants.
const (
	ProposalStatusPendingConfirm = "pending_confirm"
	ProposalStatusExecuting      = "executing"
	ProposalStatusExecuted       = "executed"
	ProposalStatusFailed         = "failed"
	ProposalStatusRejected       = "rejected"
	ProposalStatusCancelled      = "cancelled"
	ProposalStatusExpired        = "expired"
)

// ActionProposal represents a dry-run, human-confirmed control-plane change
// proposed via MCP or the AI assistant. Execution requires an interactive human
// session JWT plus explicit confirm=true and matching ProposalSHA256.
type ActionProposal struct {
	Base
	ProposerUserID  string         `json:"proposer_user_id" gorm:"type:char(36);size:36;not null;index"`
	DelegationID    string         `json:"delegation_id,omitempty" gorm:"type:char(36);size:36"`
	ActionKind      string         `json:"action_kind" gorm:"size:48;not null"`
	NetworkDomainID string         `json:"network_domain_id" gorm:"type:char(36);size:36;not null"`
	CanonicalParams datatypes.JSON `json:"canonical_params" gorm:"type:json"`
	ProposalSHA256  string         `json:"proposal_sha256" gorm:"column:proposal_sha256;type:char(64);size:64;not null;uniqueIndex"`
	ProtectedCheck  string         `json:"protected_check" gorm:"size:32;not null"`
	BlastRadius     datatypes.JSON `json:"blast_radius" gorm:"type:json"`
	RollbackPreview string         `json:"rollback_preview" gorm:"size:512"`
	Status          string         `json:"status" gorm:"size:24;not null;index"`
	RejectReason    string         `json:"reject_reason,omitempty" gorm:"size:255;not null;default:''"`
	ExpiresAt       time.Time      `json:"expires_at" gorm:"not null;index"`
	ConfirmedBy     string         `json:"confirmed_by,omitempty" gorm:"type:char(36);size:36"`
	ConfirmedAt     *time.Time     `json:"confirmed_at,omitempty"`
}

// DelegationToken stores a short-lived, hashed RBAC-bounded token used by
// external MCP clients for redacted investigation reads and dry-run proposals.
type DelegationToken struct {
	Base
	UserID           string         `json:"user_id" gorm:"type:char(36);size:36;not null;index"`
	UserTokenVersion uint64         `json:"-" gorm:"not null;default:0"`
	MaxRole          string         `json:"max_role" gorm:"size:32;not null"`
	NetworkDomainID  string         `json:"network_domain_id" gorm:"type:char(36);size:36;not null;index"`
	Scopes           datatypes.JSON `json:"scopes" gorm:"type:json"`
	TokenHash        string         `json:"-" gorm:"type:char(64);size:64;not null;uniqueIndex"`
	TokenPrefix      string         `json:"token_prefix" gorm:"size:12;not null"`
	ExpiresAt        time.Time      `json:"expires_at" gorm:"not null;index"`
	RevokedAt        *time.Time     `json:"revoked_at,omitempty"`
	LastUsedAt       *time.Time     `json:"last_used_at,omitempty"`
}

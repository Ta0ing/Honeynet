package store

import "time"

// CanaryBreadcrumb tracks a synthetic node-bound credential or token planted
// inside a decoy file and correlates lateral-movement authentication attempts
// back to the compromised Patient-Zero host. Plaintext secrets are never
// persisted; matching uses SHA-256 SecretHash, SSHKeyFingerprint, URLPath, or
// unique synthetic Username.
type CanaryBreadcrumb struct {
	Base
	Name              string     `json:"name" gorm:"size:128;not null"`
	DomainID          string     `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;index"`
	TokenKind         string     `json:"token_kind" gorm:"size:32;not null;index"`
	TemplateFormat    string     `json:"template_format,omitempty" gorm:"size:32"`
	Username          string     `json:"username" gorm:"size:256;index"`
	SecretHash        string     `json:"token_sha256" gorm:"column:secret_hash;size:64;not null;index"`
	TokenPrefix       string     `json:"token_prefix" gorm:"size:16"`
	SSHKeyFingerprint string     `json:"ssh_key_fp,omitempty" gorm:"column:ssh_key_fingerprint;size:128;index"`
	URLPath           string     `json:"url_path,omitempty" gorm:"size:256;index"`
	DecoyID           string     `json:"decoy_id,omitempty" gorm:"type:char(36);index"`
	SourceNodeID      string     `json:"source_node_id,omitempty" gorm:"type:char(36);index"`
	SourceNodeName    string     `json:"source_node_name,omitempty" gorm:"size:128"`
	SourceIP          string     `json:"source_ip,omitempty" gorm:"size:64"`
	TargetPotID       string     `json:"target_pot_id,omitempty" gorm:"type:char(36);index"`
	TargetHost        string     `json:"target_host,omitempty" gorm:"size:128"`
	TargetPort        int        `json:"target_port,omitempty"`
	TargetService     string     `json:"target_service,omitempty" gorm:"size:64"`
	DeployedPath      string     `json:"deployed_path,omitempty" gorm:"size:1024"`
	Status            string     `json:"status" gorm:"size:32;not null;default:active;index"`
	HitCount          int64      `json:"hit_count" gorm:"not null;default:0"`
	FirstTriggeredAt  *time.Time `json:"first_triggered_at,omitempty"`
	LastTriggeredAt   *time.Time `json:"last_triggered_at,omitempty"`
	LastAttackerIP    string     `json:"last_attacker_ip,omitempty" gorm:"size:64"`
	LastEventID       string     `json:"last_event_id,omitempty" gorm:"type:char(36)"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty" gorm:"index"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokedBy         string     `json:"revoked_by,omitempty" gorm:"type:char(36)"`
	RevokeReason      string     `json:"revoke_reason,omitempty" gorm:"size:512"`
	Notes             string     `json:"notes,omitempty" gorm:"size:512"`
	Revision          int64      `json:"revision" gorm:"not null;default:1"`
}
